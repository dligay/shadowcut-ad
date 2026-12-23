"""Budgeted attack-path interdiction heuristics, exact MILP solver, and structural node features for BloodHound-style AD graphs."""

from collections import Counter, deque
import time
import networkx as nx
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import coo_array

# Bounds of path enumeration, so that large real graphs cannot hang it
MAX_PATH_LENGTH = 15  # edges
MAX_PATHS = 5000
MAX_SEARCH_STEPS = 200_000  # edges examined, which also bounds dead-end exploration
# Above this node betweenness is estimated from a sample of nodes
MAX_EXACT_BETWEENNESS_NODES = 1000
MILP_TIME_LIMIT = 10.0  # seconds


def build_sample_ad_graph() -> nx.DiGraph:
    g = nx.DiGraph()
    edges = [
        ("user_1", "grp_helpdesk", "MemberOf", 1.0),
        ("user_2", "grp_helpdesk", "MemberOf", 1.0),
        ("user_3", "grp_helpdesk", "MemberOf", 1.0),
        ("user_4", "srv_app01", "CanRDP", 2.0),
        ("grp_helpdesk", "srv_app01", "GenericAll", 2.5),
        ("grp_helpdesk", "srv_file01", "WriteDACL", 2.0),
        ("srv_app01", "grp_backup_ops", "HasSession", 3.0),
        ("srv_file01", "grp_backup_ops", "AllowedToDelegate", 3.5),
        ("grp_backup_ops", "dc_01", "WriteDACL", 4.0),
        ("dc_01", "DOMAIN_ADMINS", "DCSync", 5.0),
        ("user_5", "dc_01", "GenericAll", 4.5),
    ]
    for src, dst, rel, cost in edges:
        g.add_edge(src, dst, relation=rel, cost=cost)
    g.nodes["user_1"]["owned"] = True
    return g


class AttackPaths(list):
    """
    Attack paths. `truncated`: some may be missing. `capped`: the path count or search budget
    ran out, as opposed to paths being longer than the length limit.
    """

    truncated = False
    capped = False


def get_all_simple_paths_to_target(
    g: nx.DiGraph,
    target: str,
    sources: list[str] | None = None,
    cutoff: int | None = None,
    max_paths: int | None = None,
) -> AttackPaths:
    """
    Simple paths within the limits above, in the order of nx.all_simple_paths.

    If the search budget or MAX_PATHS runs out, shortest paths come first instead.
    """
    found = AttackPaths()
    if target not in g:
        return found
    cutoff = MAX_PATH_LENGTH if cutoff is None else min(cutoff, MAX_PATH_LENGTH)
    limit = MAX_PATHS if max_paths is None else max_paths
    # Distance to the target: never enter a node from which it cannot be reached in time
    distance = nx.single_source_shortest_path_length(g.reverse(copy=False), target)
    sources = [
        node
        for node in dict.fromkeys(g.nodes() if sources is None else sources)
        if node != target and node in distance
    ]
    steps_left = confirm_left = MAX_SEARCH_STEPS
    too_long = out_of_budget = False

    def search() -> None:
        nonlocal steps_left, confirm_left, too_long, out_of_budget
        for source in sources:
            if distance[source] > cutoff:
                too_long = True
                continue
            path = {source: None}  # an ordered set
            stack = [iter(g[source])]
            while stack:
                child = next(stack[-1], None)
                if child is None:
                    stack.pop()
                    path.popitem()
                    continue
                if steps_left <= 0:
                    out_of_budget = found.capped = True
                    return
                steps_left -= 1
                if child in path or child not in distance:
                    continue
                if len(path) + distance[child] > cutoff:
                    # Something is missed only if the target is reachable without this path
                    if not too_long:
                        too_long, confirm_left = _reaches(g, child, target, path, confirm_left)
                elif child == target:
                    if len(found) >= limit:
                        found.capped = True
                        return
                    found.append([*path, child])
                else:
                    path[child] = None
                    stack.append(iter(g[child]))

    search()
    # A caller's own max_paths asks for the first paths of the search, so keep those
    if out_of_budget or (found.capped and max_paths is None):
        short = _shortest_paths(g, target, sources, distance, cutoff, limit)
        seen = {tuple(path) for path in short}
        short += [path for path in found if tuple(path) not in seen]
        found[:] = short[:limit]
    found.truncated = found.capped or too_long
    return found


def _reaches(
    g: nx.DiGraph, start: str, target: str, blocked: dict, budget: int
) -> tuple[bool, int]:
    """Whether `target` is reachable from `start` avoiding `blocked`; True if the budget ends."""
    queue, seen = [start], {start}
    for node in queue:
        for child in g[node]:
            if budget <= 0 or child == target:
                return True, budget
            budget -= 1
            if child not in seen and child not in blocked:
                seen.add(child)
                queue.append(child)
    return False, budget


def _shortest_paths(
    g: nx.DiGraph, target: str, sources: list[str], distance: dict, cutoff: int, limit: int
) -> list[list[str]]:
    """Best-first search, so that direct paths are found before the budget goes on deep ones."""
    # Partial paths, bucketed by the shortest full length they can still have
    buckets = [deque() for _ in range(cutoff + 1)]
    for source in sources:
        if distance[source] <= cutoff:
            buckets[distance[source]].append((source,))
    found: list[list[str]] = []
    steps_left = MAX_SEARCH_STEPS
    for bucket in buckets:
        while bucket:
            path = bucket.popleft()
            for child in g[path[-1]]:
                if steps_left <= 0:
                    return found
                steps_left -= 1
                if child in path or child not in distance:
                    continue
                length = len(path) + distance[child]
                if length > cutoff:
                    continue
                if child != target:
                    buckets[length].append((*path, child))
                elif len(found) < limit:
                    found.append([*path, child])
                else:
                    return found
    return found


def is_fixed(g: nx.DiGraph, edge: tuple[str, str]) -> bool:
    """An edge marked as one that cannot be removed: no strategy may cut it."""
    return bool(g.edges[edge].get("immutable") or g.edges[edge].get("protected"))


def _without(paths: list[list[str]], edge: tuple[str, str]) -> list[list[str]]:
    """
    The paths that survive cutting `edge`.

    Strategies filter one initial set instead of searching again: a new search on a truncated
    graph could turn up other paths and make the number of open paths go up.
    """
    return [path for path in paths if edge not in zip(path, path[1:])]


find_attack_paths = get_all_simple_paths_to_target


def find_best_edges_to_cut(
    g: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    steps: int = 3,
    sources: list[str] | None = None,
) -> list[dict]:
    work_graph = g.copy()
    recommendations = []

    paths = get_all_simple_paths_to_target(g, target, sources=sources)

    for step in range(1, steps + 1):
        if not paths:
            break

        edge_hit_count = Counter()
        for path in paths:
            for i in range(len(path) - 1):
                edge = (path[i], path[i + 1])
                edge_hit_count[edge] += 1

        best_edge = None
        best_score = -1.0
        best_hits = 0

        for edge, hits in edge_hit_count.items():
            if is_fixed(work_graph, edge):
                continue
            cost = work_graph.edges[edge].get("cost", 1.0)
            score = hits / cost
            if score > best_score:
                best_score = score
                best_edge = edge
                best_hits = hits

        if best_edge is None:
            break

        rel = work_graph.edges[best_edge].get("relation", "Unknown")
        cost = work_graph.edges[best_edge].get("cost", 1.0)
        work_graph.remove_edge(*best_edge)

        paths = _without(paths, best_edge)
        remaining_paths = len(paths)
        recommendations.append(
            {
                "step": step,
                "edge": f"{best_edge[0]} -> {best_edge[1]}",
                "relation": rel,
                "cost": cost,
                "paths_broken_now": best_hits,
                "efficiency_score": round(best_score, 2),
                "remaining_paths_after_cut": remaining_paths,
            }
        )

    return recommendations


def find_edges_greedy_unweighted(
    g: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    max_steps: int = 10,
    sources: list[str] | None = None,
) -> list[dict]:
    """Baseline: выбирает ребро только по числу путей (без учёта cost)."""
    work_graph = g.copy()
    steps_log = []

    paths = get_all_simple_paths_to_target(g, target, sources=sources)

    for step in range(1, max_steps + 1):
        if not paths:
            break

        edge_hit_count = Counter()
        for path in paths:
            for i in range(len(path) - 1):
                edge_hit_count[(path[i], path[i + 1])] += 1

        best = next(
            (item for item in edge_hit_count.most_common() if not is_fixed(work_graph, item[0])), None
        )
        if best is None:
            break
        best_edge, best_hits = best
        cost = work_graph.edges[best_edge].get("cost", 1.0)
        work_graph.remove_edge(*best_edge)

        paths = _without(paths, best_edge)
        remaining_paths = len(paths)
        steps_log.append(
            {
                "step": step,
                "edge": f"{best_edge[0]} -> {best_edge[1]}",
                "cost": cost,
                "paths_broken_now": best_hits,
                "remaining_paths_after_cut": remaining_paths,
            }
        )

    return steps_log


def find_edges_cheapest_first(
    g: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    max_steps: int = 10,
    sources: list[str] | None = None,
) -> list[dict]:
    """Baseline №2: выбирает ребро с минимальным cost среди участвующих в путях."""
    work_graph = g.copy()
    steps_log = []

    paths = get_all_simple_paths_to_target(g, target, sources=sources)

    for step in range(1, max_steps + 1):
        if not paths:
            break

        edge_hit_count = Counter()
        for path in paths:
            for i in range(len(path) - 1):
                edge_hit_count[(path[i], path[i + 1])] += 1

        cuttable = [item for item in edge_hit_count.items() if not is_fixed(work_graph, item[0])]
        if not cuttable:
            break
        best_edge, best_hits = min(
            cuttable,
            key=lambda item: (
                work_graph.edges[item[0]].get("cost", 1.0),
                -item[1],
            ),
        )
        cost = work_graph.edges[best_edge].get("cost", 1.0)
        work_graph.remove_edge(*best_edge)

        paths = _without(paths, best_edge)
        remaining_paths = len(paths)
        steps_log.append(
            {
                "step": step,
                "edge": f"{best_edge[0]} -> {best_edge[1]}",
                "cost": cost,
                "paths_broken_now": best_hits,
                "remaining_paths_after_cut": remaining_paths,
            }
        )

    return steps_log


def find_edges_choke_points(
    g: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    steps: int = 3,
    sources: list[str] | None = None,
    max_budget: float | None = None,
    max_length: int | None = None,
) -> list[dict]:
    """
    Choke-point heuristic: isolate the node on the most open paths by cutting its out-edges
    on those paths, for up to `steps` nodes. A node that does not fit `max_budget` is skipped.
    """
    paths = get_all_simple_paths_to_target(g, target, sources=sources, cutoff=max_length)
    plan: list[dict] = []
    spent = 0.0

    for _ in range(steps):
        counts = Counter(node for path in paths for node in path[:-1])
        for node, _hits in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            edges = sorted(
                {(u, v) for path in paths for u, v in zip(path, path[1:]) if u == node}
            )
            edges = [
                edge
                for edge in edges
                if not (g.edges[edge].get("immutable") or g.edges[edge].get("protected"))
            ]
            costs = [float(g.edges[edge].get("cost", 1.0)) for edge in edges]
            total = spent + sum(costs)
            if edges and (max_budget is None or round(total, 6) <= round(max_budget, 6)):
                break
        else:
            break

        spent = total
        for edge, cost in zip(edges, costs):
            paths = _without(paths, edge)
            plan.append(
                {
                    "edge": f"{edge[0]} -> {edge[1]}",
                    "cost": cost,
                    "remaining_paths_after_cut": len(paths),
                }
            )

    return plan


def find_best_edges_within_budget(
    g: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    max_budget: float = 10.0,
    max_steps: int = 10,
    sources: list[str] | None = None,
    max_length: int | None = None,
    rank: str = "ratio",
) -> list[dict]:
    """
    Жадный выбор с ограничением суммарной стоимости ремедиации.

    rank: "ratio" (hits/cost), "hits" (most paths) or "cheapest" (lowest cost).
    Immutable and protected edges are never cut.
    """
    rankers = {
        "ratio": lambda hits, cost: (hits / cost, hits, -cost),
        "hits": lambda hits, cost: (hits, -cost),
        "cheapest": lambda hits, cost: (-cost, hits),
    }
    if rank not in rankers:
        raise ValueError(f"Unknown rank: {rank!r}")
    work_graph = g.copy()
    steps_log = []
    spent = 0.0

    paths = get_all_simple_paths_to_target(g, target, sources=sources, cutoff=max_length)

    for step in range(1, max_steps + 1):
        if not paths:
            break

        edge_hit_count = Counter()
        for path in paths:
            for i in range(len(path) - 1):
                edge_hit_count[(path[i], path[i + 1])] += 1

        candidates = []
        for edge, hits in edge_hit_count.items():
            data = work_graph.edges[edge]
            if data.get("immutable") or data.get("protected"):
                continue
            cost = float(data.get("cost", 1.0))
            if cost <= 0:
                cost = 0.1
            if round(spent + cost, 6) <= round(max_budget, 6):
                candidates.append((rankers[rank](hits, cost), edge, cost, hits))

        if not candidates:
            break

        _, best_edge, cost, best_hits = max(candidates)
        best_score = best_hits / cost
        relation = work_graph.edges[best_edge].get("relation", "Unknown")
        spent = round(spent + cost, 2)
        work_graph.remove_edge(*best_edge)

        paths = _without(paths, best_edge)
        remaining_paths = len(paths)
        steps_log.append(
            {
                "step": step,
                "edge": f"{best_edge[0]} -> {best_edge[1]}",
                "relation": relation,
                "cost": cost,
                "spent_total": spent,
                "paths_broken_now": best_hits,
                "efficiency_score": round(best_score, 2),
                "remaining_paths_after_cut": remaining_paths,
            }
        )

    return steps_log


def compute_node_risk_features(g: nx.DiGraph) -> list[dict]:
    """Вычисляет базовые графовые признаки узлов для будущего ML/ранжирования."""
    sample = 50 if len(g) > MAX_EXACT_BETWEENNESS_NODES else None
    betweenness = nx.betweenness_centrality(g, k=sample, normalized=True, seed=42)
    features = []

    for node in g.nodes():
        in_deg = g.in_degree(node)
        out_deg = g.out_degree(node)
        bc = round(float(betweenness.get(node, 0.0)), 4)
        risk_score = round((in_deg * 0.4 + out_deg * 0.6) + bc * 10.0, 3)
        features.append(
            {
                "node": node,
                "role": g.nodes[node].get("role", "entity"),
                "in_degree": in_deg,
                "out_degree": out_deg,
                "betweenness": bc,
                "structural_risk_score": risk_score,
            }
        )
        

    features.sort(key=lambda row: row["structural_risk_score"], reverse=True)
    return features
def find_choke_points(
    graph: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    sources: list[str] | None = None,
    top_n: int = 8,
) -> list[dict]:
    """Rank intermediate/source nodes by how many attack paths to target pass through them."""
    paths = get_all_simple_paths_to_target(graph, target=target, sources=sources)
    total_paths = len(paths)
    if total_paths == 0 or top_n <= 0:
        return []

    node_path_counts: dict[str, int] = {}
    for path in paths:
        # Exclude target node itself; count unique appearances per path
        for node in set(path[:-1]):
            node_path_counts[node] = node_path_counts.get(node, 0) + 1

    ranked = sorted(
        node_path_counts.items(),
        key=lambda kv: (-kv[1], kv[0]),
    )[:top_n]

    rows: list[dict] = []
    for rank, (node, hit_count) in enumerate(ranked, start=1):
        remaining_if_isolated = total_paths - hit_count
        share_pct = round((hit_count / total_paths) * 100.0, 1)
        rows.append(
            {
                "rank": rank,
                "node": node,
                "role": graph.nodes[node].get("role", "unknown"),
                "paths_through_node": hit_count,
                "path_share_pct": share_pct,
                "remaining_paths_if_isolated": remaining_if_isolated,
            }
        )
    return rows

def _collect_simple_paths(
    G: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    max_steps: int | None = 6,
    sources: list[str] | set[str] | None = None,
    max_paths: int = 512,
) -> list[list[tuple[str, str]]]:
    """
    Enumerate directed simple edge-paths of up to max_steps edges (None: MAX_PATH_LENGTH).

    `truncated` is set when a limit dropped paths; a shorter max_steps is the caller's own scope.
    """
    node_paths = get_all_simple_paths_to_target(
        G,
        target,
        sources=None if sources is None else list(sources),
        cutoff=max_steps,
        max_paths=max_paths,
    )
    paths = AttackPaths(list(zip(path, path[1:])) for path in node_paths)
    paths.truncated = node_paths.capped or (
        node_paths.truncated and (max_steps is None or max_steps >= MAX_PATH_LENGTH)
    )
    return paths


def find_optimal_milp_cuts(
    G: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    max_budget: float | None = 5.0,
    max_steps: int | None = 6,
    sources: list[str] | set[str] | None = None,
    max_paths: int = 512,
    max_cuts: int | None = None,
) -> dict:
    """
    Exact Mixed-Integer Linear Programming (MILP) solver for budgeted attack-path interdiction.

    max_steps limits the length of the considered paths; max_cuts limits the number of cut edges.
    "optimal" is False if the solver failed or ran out of time: there are then no cuts.
    """
    paths = _collect_simple_paths(
        G,
        target=target,
        max_steps=max_steps,
        sources=sources,
        max_paths=max_paths,
    )
    total_paths = len(paths)

    if total_paths == 0 or (max_budget is not None and max_budget <= 0):
        return {
            "strategy": "Exact MILP (Optimum)",
            "cut_edges": [],
            "paths_before": total_paths,
            "paths_after": total_paths,
            "paths_cut": 0,
            "total_cost": 0.0,
            "budget": max_budget,
            "solver_status": "trivial",
            "optimal": True,
            "truncated": paths.truncated,
        }

    candidate_edges: list[tuple[str, str]] = []
    edge_to_idx: dict[tuple[str, str], int] = {}
    for path in paths:
        for u, v in path:
            if (u, v) not in edge_to_idx:
                edge_data = G.get_edge_data(u, v, default={})
                if edge_data.get("immutable", False) or edge_data.get("protected", False):
                    continue
                edge_to_idx[(u, v)] = len(candidate_edges)
                candidate_edges.append((u, v))

    num_edges = len(candidate_edges)
    num_paths = total_paths
    num_vars = num_edges + num_paths

    if num_edges == 0:
        return {
            "strategy": "Exact MILP (Optimum)",
            "cut_edges": [],
            "paths_before": total_paths,
            "paths_after": total_paths,
            "paths_cut": 0,
            "total_cost": 0.0,
            "budget": max_budget,
            "solver_status": "no_cuttable_edges",
            "optimal": True,
            "truncated": paths.truncated,
        }

    edge_costs = np.array(
        [float(G.get_edge_data(u, v, default={}).get("cost", 1.0)) for u, v in candidate_edges],
        dtype=float,
    )

    eps = 1e-4 / max(float(np.sum(edge_costs)) + 1.0, 1.0)

    c_obj = np.zeros(num_vars, dtype=float)
    c_obj[:num_edges] = eps * edge_costs
    c_obj[num_edges:] = -1.0

    integrality = np.ones(num_vars, dtype=int)
    bounds = Bounds(lb=np.zeros(num_vars, dtype=float), ub=np.ones(num_vars, dtype=float))

    constraints = []

    path_rows = []
    path_lbs = []
    path_ubs = []
    for p_idx, path in enumerate(paths):
        row = np.zeros(num_vars, dtype=float)
        has_cuttable = False
        for u, v in path:
            e_idx = edge_to_idx.get((u, v))
            if e_idx is not None:
                row[e_idx] = 1.0
                has_cuttable = True
        if has_cuttable:
            row[num_edges + p_idx] = -1.0
            path_rows.append(row)
            path_lbs.append(0.0)
            path_ubs.append(np.inf)

    if path_rows:
        constraints.append(LinearConstraint(np.vstack(path_rows), lb=path_lbs, ub=path_ubs))

    if max_budget is not None:
        budget_row = np.zeros(num_vars, dtype=float)
        budget_row[:num_edges] = edge_costs
        constraints.append(LinearConstraint(budget_row, lb=-np.inf, ub=float(max_budget)))

    if max_cuts is not None:
        cuts_row = np.zeros(num_vars, dtype=float)
        cuts_row[:num_edges] = 1.0
        constraints.append(LinearConstraint(cuts_row, lb=-np.inf, ub=float(max_cuts)))

    res = milp(
        c=c_obj,
        integrality=integrality,
        bounds=bounds,
        constraints=constraints,
        options={"time_limit": MILP_TIME_LIMIT},
    )

    cut_edges: list[tuple[str, str]] = []
    total_cost = 0.0
    if res.success and res.x is not None:  # a time-out may still carry a non-optimal x
        x_sol = res.x[:num_edges]
        for idx, (u, v) in enumerate(candidate_edges):
            if x_sol[idx] > 0.5:
                cut_edges.append((u, v))
                total_cost += edge_costs[idx]

    cut_set = set(cut_edges)
    remaining_paths = sum(
        1 for path in paths if not any((u, v) in cut_set for u, v in path)
    )
    paths_cut = total_paths - remaining_paths

    return {
        "strategy": "Exact MILP (Optimum)",
        "cut_edges": cut_edges,
        "paths_before": total_paths,
        "paths_after": remaining_paths,
        "paths_cut": paths_cut,
        "total_cost": round(float(total_cost), 4),
        "budget": max_budget,
        "solver_status": getattr(res, "message", str(res.status)),
        "optimal": bool(res.success),
        "truncated": paths.truncated,  # the optimum covers only part of the paths
    }


def count_reaching(g: nx.DiGraph, sources, target: str, cut=()) -> int:
    """How many of `sources` still reach `target` once the edges in `cut` are removed."""
    if target not in g:
        return 0
    cut = set(cut)
    kept = nx.subgraph_view(g, filter_edge=lambda u, v: (u, v) not in cut)
    return len(nx.ancestors(kept, target).intersection(sources))


def order_cuts_by_exposure(
    g: nx.DiGraph, sources, target: str, cuts: list[tuple[str, str]]
) -> list[tuple[str, str]]:
    """
    Order a set of cuts so that each step cuts off as many sources per unit of cost as it can,
    and drop the cuts that change nothing: the solver stops early and may keep a spare one.
    """
    left = list(dict.fromkeys(cuts))
    best = count_reaching(g, sources, target, left)
    for edge in sorted(left, key=lambda e: -g.edges[e].get("cost", 1.0)):
        rest = [other for other in left if other != edge]
        if count_reaching(g, sources, target, rest) == best:
            left = rest
    ordered: list[tuple[str, str]] = []
    open_now = count_reaching(g, sources, target)
    while left:
        after = {e: count_reaching(g, sources, target, [*ordered, e]) for e in left}
        chosen = max(
            left,
            key=lambda e: ((open_now - after[e]) / max(g.edges[e].get("cost", 1.0), 1e-9), -g.edges[e].get("cost", 1.0)),
        )
        ordered.append(chosen)
        left.remove(chosen)
        open_now = after[chosen]
    return ordered


def find_reachability_milp_cuts(
    g: nx.DiGraph,
    sources: list[str],
    target: str = "DOMAIN_ADMINS",
    max_budget: float | None = 10.0,
    time_limit: float = MILP_TIME_LIMIT,
    max_cuts: int | None = None,
) -> dict:
    """
    Exact budgeted edge blocking: minimise the number of `sources` that still reach `target`.

    Reachability formulation, without path enumeration, so no path limit applies:
    r[t] = 1, r[u] >= r[v] - x[u,v], sum(cost * x) <= budget, x binary, r in [0, 1].
    `max_budget` and `max_cuts` (the number of cut edges) are limits; None means no limit.
    Immutable and protected edges get no x. Cheaper plans are preferred among equal ones, but
    only the number of open sources is proven optimal: proving the cost too can take far longer.
    "optimal" means the number of open sources is proven minimal, even if the time ran out
    before the solver stopped by itself. Otherwise there are no cuts: a plan found so far is in
    "incumbent_edges", and "bound" is the solver's lower bound on the objective.
    """
    started = time.perf_counter()
    result = {
        "cut_edges": [], "total_cost": 0.0, "optimal": True, "solver_status": "trivial",
        "incumbent_edges": [], "bound": None, "mip_gap": None,
        "build_seconds": 0.0, "solve_seconds": 0.0,
    }
    if target not in g:
        return result
    # Only nodes that can reach the target matter
    nodes = list(nx.single_source_shortest_path_length(g.reverse(copy=False), target))
    node_index = {node: i for i, node in enumerate(nodes)}
    edges = [(u, v) for u, v in g.edges() if u in node_index and v in node_index and u != v]
    cuttable = [
        e for e in edges if not (g.edges[e].get("immutable") or g.edges[e].get("protected"))
    ]
    if not cuttable or (max_budget is not None and max_budget <= 0):
        return result

    edge_index = {edge: i for i, edge in enumerate(cuttable)}
    num_x = len(cuttable)
    num_vars = num_x + len(nodes)
    costs = np.array([float(g.edges[e].get("cost", 1.0)) for e in cuttable])

    objective = np.zeros(num_vars)
    objective[:num_x] = costs * (1e-3 / (costs.sum() + 1.0))  # tie-break, never worth a source
    open_sources = [s for s in set(sources) if s in node_index and s != target]
    for source in open_sources:
        objective[num_x + node_index[source]] = 1.0

    rows, cols, values = [], [], []
    for row, (u, v) in enumerate(edges):
        rows += [row, row]
        cols += [num_x + node_index[u], num_x + node_index[v]]
        values += [1.0, -1.0]
        if (u, v) in edge_index:
            rows.append(row)
            cols.append(edge_index[(u, v)])
            values.append(1.0)
    reach = coo_array((values, (rows, cols)), shape=(len(edges), num_vars)).tocsr()
    budget_row = np.zeros(num_vars)
    budget_row[:num_x] = costs

    lower = np.zeros(num_vars)
    lower[num_x + node_index[target]] = 1.0
    integrality = np.zeros(num_vars)
    integrality[:num_x] = 1

    constraints = [LinearConstraint(reach, lb=0.0, ub=np.inf)]
    if max_budget is not None:
        constraints.append(LinearConstraint(budget_row, lb=-np.inf, ub=float(max_budget) + 1e-9))
    if max_cuts is not None:
        cuts_row = np.zeros(num_vars)
        cuts_row[:num_x] = 1.0
        constraints.append(LinearConstraint(cuts_row, lb=-np.inf, ub=float(max_cuts)))

    solving = time.perf_counter()
    result["build_seconds"] = solving - started
    res = milp(
        c=objective,
        integrality=integrality,
        bounds=Bounds(lb=lower, ub=np.ones(num_vars)),
        constraints=constraints,
        # an absolute gap under one source, which proves a whole number of sources minimal
        options={"time_limit": time_limit, "mip_rel_gap": 0.99 / max(len(open_sources), 1)},
    )
    result["solve_seconds"] = time.perf_counter() - solving
    result["solver_status"] = res.message
    result["optimal"] = bool(res.success)
    result["bound"] = getattr(res, "mip_dual_bound", None)
    result["mip_gap"] = getattr(res, "mip_gap", None)
    if res.x is not None:
        chosen = [i for i in range(num_x) if res.x[i] > 0.5]
        result["incumbent_edges"] = [cuttable[i] for i in chosen]
        if not res.success and result["bound"] is not None and np.isfinite(result["bound"]):
            cut = set(result["incumbent_edges"])
            kept = nx.subgraph_view(g, filter_edge=lambda u, v: (u, v) not in cut)
            still_open = len(nx.ancestors(kept, target).intersection(open_sources))
            affordable = max_budget is None or costs[chosen].sum() <= max_budget + 1e-6
            affordable = affordable and (max_cuts is None or len(chosen) <= max_cuts)
            # the tie-break adds less than 0.001 to the objective
            result["optimal"] = bool(affordable and np.ceil(result["bound"] - 2e-3) >= still_open)
        if result["optimal"]:
            result["cut_edges"] = result["incumbent_edges"]
            result["total_cost"] = round(float(costs[chosen].sum()), 4)
    return result


if __name__ == "__main__":
    from src.generator import generate_synthetic_ad_graph

    ad_graph = build_sample_ad_graph()
    initial_paths = len(get_all_simple_paths_to_target(ad_graph, "DOMAIN_ADMINS"))
    print(f"[Ручной граф] Путей до DOMAIN_ADMINS: {initial_paths}")

    plan = find_best_edges_to_cut(ad_graph, target="DOMAIN_ADMINS", steps=4)
    for item in plan:
        print(
            f"  Шаг {item['step']}: [{item['edge']}] ({item['relation']}, cost={item['cost']}) "
            f"| закрывает: {item['paths_broken_now']} | score: {item['efficiency_score']} "
            f"| осталось: {item['remaining_paths_after_cut']}"
        )

    syn_graph = generate_synthetic_ad_graph(
        num_users=25, num_groups=5, num_computers=8, extra_edges=15, seed=42
    )
    syn_initial = len(get_all_simple_paths_to_target(syn_graph, "DOMAIN_ADMINS"))
    print(
        f"\n[Синтетический граф] Узлов: {syn_graph.number_of_nodes()}, "
        f"Рёбер: {syn_graph.number_of_edges()}, Путей до DOMAIN_ADMINS: {syn_initial}"
    )

    syn_plan = find_best_edges_to_cut(syn_graph, target="DOMAIN_ADMINS", steps=3)
    for item in syn_plan:
        print(
            f"  Шаг {item['step']}: [{item['edge']}] ({item['relation']}, cost={item['cost']}) "
            f"| закрывает: {item['paths_broken_now']} | score: {item['efficiency_score']} "
            f"| осталось: {item['remaining_paths_after_cut']}"
        )