"""UI-independent analysis entry point shared by Streamlit and any future API or desktop shell."""

from __future__ import annotations

from dataclasses import dataclass, field

import networkx as nx

from src import hardener
from src.benchmark import compute_optimality_gap_pct
from src.hardener import (
    count_reaching,
    find_best_edges_to_cut,
    find_best_edges_within_budget,
    find_choke_points,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    find_optimal_milp_cuts,
    find_reachability_milp_cuts,
    get_all_simple_paths_to_target,
    order_cuts_by_exposure,
)
from src.ml_ranker import find_edges_ml_ranked

# Above this the exact solver would see only a sample, so no optimality gap is reported
MAX_EXACT_PATHS = 1500


@dataclass(frozen=True)
class Analysis:
    target: str
    sources: list[str]
    max_cuts: int
    max_budget: float | None
    initial_paths: list[list[str]]
    plan: list[dict]
    hits_plan: list[dict]
    cheapest_plan: list[dict]
    ml_plan: list[dict]
    milp_plan: dict | None
    milp_steps: list[dict]
    choke_points: list[dict]
    truncated: bool = False  # path limits were hit: every count and share is partial
    milp_failed: bool = False  # the exact solver ran but did not reach an optimum
    accounts: list[str] = field(default_factory=list)  # whose exposure is counted
    privileged: list[str] = field(default_factory=list)  # already in a privileged group
    reach_plan: list[dict] = field(default_factory=list)  # fewest accounts left exposed
    reach_proven: bool = False  # the solver proved that no plan leaves fewer
    exposed_before: int = 0  # accounts that can reach the target
    # by strategy: how many accounts can still reach the target after each of its steps
    exposure: dict[str, list[int]] = field(default_factory=dict)

    @property
    def initial_count(self) -> int:
        return len(self.initial_paths)

    @property
    def remaining_count(self) -> int:
        return self.plan[-1]["remaining_paths_after_cut"] if self.plan else self.initial_count

    @property
    def paths_removed(self) -> int:
        return self.initial_count - self.remaining_count

    @property
    def total_cost(self) -> float:
        return _plan_cost(self.plan)

    @property
    def efficiency(self) -> float:
        return round(self.paths_removed / self.total_cost, 2) if self.total_cost > 0 else 0.0

    @property
    def optimality_gap_pct(self) -> float | None:
        """Share of the optimum ShadowCut missed, or None if the exact solver did not run."""
        if self.milp_plan is None:
            return None
        return compute_optimality_gap_pct(self.milp_plan["paths_cut"], self.paths_removed)

    def exposed_after(self, strategy: str) -> int:
        counts = self.exposure.get(strategy)
        return counts[-1] if counts else self.exposed_before

    @property
    def recommended(self) -> str:
        """The solver's plan only when it leaves fewer accounts exposed than ShadowCut."""
        if self.reach_plan and self.exposed_after("reach") < self.exposed_after("shadowcut"):
            return "reach"
        return "shadowcut"

    def has_plan(self, strategy: str) -> bool:
        if strategy == "milp":
            return self.milp_plan is not None
        return strategy == "shadowcut" or (strategy == "reach" and bool(self.reach_plan))

    def strategies(self) -> list[dict]:
        """All strategies on the same paths and under the same limits, for side-by-side display."""
        plans = {
            "shadowcut": self.plan,
            "hits": self.hits_plan,
            "cheapest": self.cheapest_plan,
            "ml": self.ml_plan,
        }
        rows = []
        for name, plan in plans.items():
            left = plan[-1]["remaining_paths_after_cut"] if plan else self.initial_count
            row = _strategy_row(name, self.initial_count, left, len(plan), _plan_cost(plan))
            rows.append(row | {"accounts_reaching": self.exposed_after(name)})
        if self.milp_plan is not None:
            milp = self.milp_plan
            row = _strategy_row(
                "milp",
                self.initial_count,
                milp["paths_after"],
                len(milp["cut_edges"]),
                round(milp["total_cost"], 2),
            )
            rows.append(row | {"accounts_reaching": self.exposed_after("milp")})
        reach = self.reach_plan
        if reach or self.reach_proven:  # not when the solver ran out of time with nothing
            left = reach[-1]["remaining_paths_after_cut"] if reach else self.initial_count
            row = _strategy_row("reach", self.initial_count, left, len(reach), _plan_cost(reach))
            rows.append(row | {"accounts_reaching": self.exposed_after("reach")})
        return rows

    def steps(self, strategy: str = "shadowcut") -> list[dict]:
        """The plan to export: "shadowcut", or "milp" or "reach" if that solver gave one."""
        if strategy == "shadowcut":
            return self.plan
        if strategy == "reach" and self.reach_plan:
            return self.reach_plan
        if strategy == "milp" and self.milp_plan is not None:
            return self.milp_steps
        raise ValueError(f"No plan to export for strategy: {strategy}")

    def report(self, strategy: str = "shadowcut") -> dict:
        """JSON-serializable summary, the same payload the UI offers for download."""
        milp = self.milp_plan
        plan = self.steps(strategy)
        left = plan[-1]["remaining_paths_after_cut"] if plan else self.initial_count
        cost = _plan_cost(plan)
        return {
            "strategy": strategy,
            "target": self.target,
            "owned_sources": self.sources,
            "max_cuts": self.max_cuts,
            "max_budget": self.max_budget,
            "truncated": self.truncated,
            "path_limits": {
                "max_paths": hardener.MAX_PATHS,
                "max_path_length": hardener.MAX_PATH_LENGTH,
                "max_search_steps": hardener.MAX_SEARCH_STEPS,
            },
            "initial_paths": self.initial_count,
            "remaining_paths": left,
            "total_cost": cost,
            "total_cost_shadowcut": self.total_cost,
            "cost_efficiency": round((self.initial_count - left) / cost, 2) if cost > 0 else 0.0,
            "exact_milp_removed": milp["paths_cut"] if milp else None,
            "exact_milp_cost": round(milp["total_cost"], 2) if milp else None,
            "shadowcut_optimality_gap_pct": self.optimality_gap_pct,
            "accounts": len(self.accounts),
            "accounts_reaching_before": self.exposed_before,
            "accounts_reaching_after": self.exposed_after(strategy),
            "accounts_reaching_is_proven_minimal": strategy == "reach" and self.reach_proven,
            "already_privileged": self.privileged,
            "plan": plan,
            "milp_plan": milp,
        }


def _plan_cost(plan: list[dict]) -> float:
    return round(float(sum(item["cost"] for item in plan)), 2)


def _strategy_row(name: str, total: int, left: int, cuts: int, cost: float) -> dict:
    return {
        "strategy": name,
        "paths_removed": total - left,
        "remaining_paths": left,
        "cuts": cuts,
        "total_cost": cost,
    }


def _steps_from_cuts(
    graph: nx.DiGraph, paths: list[list[str]], cut_edges: list[tuple[str, str]]
) -> list[dict]:
    """Order an unordered set of cuts like ShadowCut does, in the same step format."""
    open_paths = [set(zip(path, path[1:])) for path in paths]
    left = list(cut_edges)
    steps: list[dict] = []
    while left:
        hits = {edge: sum(edge in path for path in open_paths) for edge in left}
        costs = {edge: graph.edges[edge].get("cost", 1.0) for edge in left}
        # A free cut always pays off, so it goes first
        scores = {e: hits[e] / costs[e] if costs[e] > 0 else float("inf") for e in left}
        best = max(left, key=scores.__getitem__)
        left.remove(best)
        open_paths = [path for path in open_paths if best not in path]
        steps.append(
            {
                "step": len(steps) + 1,
                "edge": f"{best[0]} -> {best[1]}",
                "relation": graph.edges[best].get("relation", "Unknown"),
                "cost": costs[best],
                "paths_broken_now": hits[best],
                "efficiency_score": round(hits[best] / costs[best], 2) if costs[best] > 0 else 0.0,
                "remaining_paths_after_cut": len(open_paths),
            }
        )
    return steps


def _steps_in_order(
    graph: nx.DiGraph, paths: list[list[str]], edges: list[tuple[str, str]]
) -> list[dict]:
    """Cuts in the given order, in the same step format as the other plans."""
    open_paths = [set(zip(path, path[1:])) for path in paths]
    steps: list[dict] = []
    for edge in edges:
        hits = sum(edge in path for path in open_paths)
        open_paths = [path for path in open_paths if edge not in path]
        steps.append(
            {
                "step": len(steps) + 1,
                "edge": f"{edge[0]} -> {edge[1]}",
                "relation": graph.edges[edge].get("relation", "Unknown"),
                "cost": graph.edges[edge].get("cost", 1.0),
                "paths_broken_now": hits,
                "remaining_paths_after_cut": len(open_paths),
            }
        )
    return steps


def entry_points(graph: nx.DiGraph, target: str, sources: list[str] | None = None) -> list[str]:
    """
    Whose exposure is counted: the given sources, or else every user and computer (every node
    if the graph does not say what they are), without disabled and already privileged ones.
    """
    if sources:
        return [node for node in sources if node in graph and node != target]
    nodes = [node for node in graph if node != target]
    accounts = [node for node in nodes if graph.nodes[node].get("role") in ("user", "computer")]
    return [node for node in accounts or nodes if _can_be_entry(graph, node)]


def _can_be_entry(graph: nx.DiGraph, node: str) -> bool:
    return graph.nodes[node].get("enabled", True) and not graph.nodes[node].get("privileged")


def _exposure(graph: nx.DiGraph, accounts: list[str], target: str, plan: list[dict]) -> list[int]:
    """How many accounts can still reach the target after each step of `plan`."""
    edges = {f"{u} -> {v}": (u, v) for u, v in graph.edges()}
    accounts, cut, counts = set(accounts), [], []
    for item in plan:
        cut.append(edges[item["edge"]])
        counts.append(count_reaching(graph, accounts, target, cut))
    return counts


def _separating_cut(
    graph: nx.DiGraph,
    accounts: list[str],
    target: str,
    max_budget: float | None,
    max_cuts: int,
) -> list[tuple[str, str]] | None:
    """
    The cheapest cut that leaves no account exposed, if it fits the limits. A maximum flow finds
    it in a moment, so the solver is not needed; None means the solver has to look.
    """
    if target not in graph or not accounts:
        return None
    flow = nx.DiGraph()
    flow.add_nodes_from(graph)
    for u, v, data in graph.edges(data=True):
        fixed = data.get("immutable") or data.get("protected")
        flow.add_edge(u, v, **({} if fixed else {"capacity": data.get("cost", 1.0)}))
    start = object()  # cannot clash with a node name
    flow.add_edges_from((start, account) for account in accounts)
    try:
        _, (near, _) = nx.minimum_cut(flow, start, target)
    except nx.NetworkXUnbounded:  # some account is connected by links that cannot be cut
        return None
    cut = [(u, v) for u in near if u is not start for v in flow[u] if v not in near]
    cost = sum(graph.edges[edge].get("cost", 1.0) for edge in cut)
    if len(cut) > max_cuts or (max_budget is not None and cost > max_budget + 1e-9):
        return None
    return cut


def _without_detours(graph: nx.DiGraph, target: str) -> nx.DiGraph:
    """
    An account that is in the target group is the end of a path: its other rights lead nowhere
    new, and a cut among them would protect nobody.
    """
    if target not in graph:
        return graph
    admins = {node for node in graph.predecessors(target) if graph.nodes[node].get("privileged")}
    if not admins:
        return graph
    return nx.subgraph_view(graph, filter_edge=lambda u, v: u not in admins or v == target).copy()


def _within_budget(plan: list[dict], max_budget: float | None) -> list[dict]:
    """Baselines ignore budgets, so stop each one at the first cut it cannot afford."""
    if max_budget is None:
        return plan
    kept, spent = [], 0.0
    for item in plan:
        spent += item["cost"]
        if round(spent, 6) > max_budget:
            break
        kept.append(item)
    return kept


def analyze(
    graph: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    sources: list[str] | None = None,
    max_cuts: int = 4,
    max_budget: float | None = None,
) -> Analysis:
    """
    Run every strategy on one graph under the same limits.

    `plan` is the ShadowCut plan to act on and always respects max_cuts and max_budget.
    Empty or missing sources means all nodes.
    """
    graph = _without_detours(graph, target)
    scope = sources or None
    if scope is None and not all(_can_be_entry(graph, node) for node in graph):
        scope = [node for node in graph if _can_be_entry(graph, node)]
    paths = get_all_simple_paths_to_target(graph, target, sources=scope)

    if max_budget is None:
        plan = find_best_edges_to_cut(graph, target=target, steps=max_cuts, sources=scope)
    else:
        plan = find_best_edges_within_budget(
            graph, target=target, max_budget=max_budget, max_steps=max_cuts, sources=scope
        )

    milp, milp_failed = None, False
    # An "optimum" over a partial path set would be misleading
    if not paths.truncated and len(paths) <= MAX_EXACT_PATHS:
        milp = find_optimal_milp_cuts(
            graph,
            target=target,
            max_budget=max_budget,
            max_steps=None,
            sources=scope,
            max_paths=MAX_EXACT_PATHS,
            max_cuts=max_cuts,
        )
        if not milp["optimal"]:
            milp, milp_failed = None, True

    hits = find_edges_greedy_unweighted(graph, target=target, max_steps=max_cuts, sources=scope)
    cheapest = find_edges_cheapest_first(graph, target=target, max_steps=max_cuts, sources=scope)
    ml = find_edges_ml_ranked(graph, target=target, steps=max_cuts, sources=scope) if paths else []

    accounts = entry_points(graph, target, sources)
    # Counts reachability itself, not listed paths, so it also works when the list is cut short
    found = _separating_cut(graph, accounts, target, max_budget, max_cuts)
    proven = found is not None
    if found is None:
        reach = find_reachability_milp_cuts(
            graph, accounts, target, max_budget=max_budget, max_cuts=max_cuts
        )
        found, proven = reach["cut_edges"] or reach["incumbent_edges"], reach["optimal"]
    reach_plan = _steps_in_order(graph, paths, order_cuts_by_exposure(graph, accounts, target, found))

    hits_plan = _within_budget(hits, max_budget)
    cheapest_plan = _within_budget(cheapest, max_budget)
    ml_plan = _within_budget(ml, max_budget)
    milp_steps = _steps_from_cuts(graph, paths, milp["cut_edges"]) if milp else []
    plans = {
        "shadowcut": plan, "hits": hits_plan, "cheapest": cheapest_plan,
        "ml": ml_plan, "milp": milp_steps, "reach": reach_plan,
    }  # fmt: skip

    return Analysis(
        target=target,
        sources=list(sources or []),
        max_cuts=max_cuts,
        max_budget=max_budget,
        initial_paths=paths,
        plan=plan,
        hits_plan=hits_plan,
        cheapest_plan=cheapest_plan,
        ml_plan=ml_plan,
        milp_plan=milp,
        milp_steps=milp_steps,
        choke_points=find_choke_points(graph, target=target, sources=scope),
        truncated=paths.truncated,
        milp_failed=milp_failed,
        accounts=accounts,
        privileged=sorted(node for node in graph if graph.nodes[node].get("privileged")),
        reach_plan=reach_plan,
        reach_proven=proven,
        exposed_before=count_reaching(graph, accounts, target),
        exposure={name: _exposure(graph, accounts, target, steps) for name, steps in plans.items()},
    )
