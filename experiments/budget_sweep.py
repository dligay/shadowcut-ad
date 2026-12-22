"""
Budget sweep: budgeted heuristics against the exact reachability MILP, all under one budget.

The budget is alpha times the cost of the full cut (the cheapest cut separating every source
from DOMAIN_ADMINS). Every method is scored by the same independent reachability check:
Z = number of sources that no longer reach the target.

    python -m experiments.budget_sweep --seeds 30 --first-seed 200 --out results.csv

The ML ranker learns which edges the MILP cuts on its own seeds (TRAIN_SEEDS), never on
the evaluated ones.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
import random
from statistics import mean, median
import subprocess
import time

import networkx as nx
import scipy
from sklearn.ensemble import RandomForestClassifier

from experiments.lagrangian import hull_corners
from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    find_best_edges_within_budget,
    find_reachability_milp_cuts,
    get_all_simple_paths_to_target,
)

TARGET = "DOMAIN_ADMINS"
ALPHAS = tuple(round(0.1 * i, 1) for i in range(1, 11))
TRAIN_SEEDS = range(1000, 1030)
# users, groups, computers, extra edges
SIZES = ((25, 5, 8, 15), (50, 10, 16, 30), (100, 20, 32, 60))
HEURISTICS = (
    "greedy_ratio", "greedy_hits", "cheapest", "source_weighted", "portfolio",
    "random", "betweenness", "lagrangian", "lag_portfolio",
)


def build_instance(size: tuple[int, int, int, int], seed: int) -> tuple[nx.DiGraph, list[str]]:
    users, groups, computers, extra = size
    g = generate_synthetic_ad_graph(
        num_users=users, num_groups=groups, num_computers=computers,
        extra_edges=extra, seed=seed, num_owned=0,
    )
    # Otherwise one cut of this edge solves every instance
    g.edges["DC_01", TARGET]["immutable"] = True
    sources = [n for n in g if n.startswith(("user_", "srv_"))]
    return g, sources


def reaching(g: nx.DiGraph, sources: list[str], cut: set) -> int:
    """Sources that still reach the target once the edges in `cut` are removed."""
    kept = nx.subgraph_view(g, filter_edge=lambda u, v: (u, v) not in cut)
    can_reach = nx.ancestors(kept, TARGET)
    return sum(1 for s in sources if s in can_reach)


def full_cut_cost(g: nx.DiGraph, sources: list[str]) -> float:
    """Max-flow value from all sources to the target; uncuttable edges have no capacity limit."""
    flow = nx.DiGraph()
    for u, v, data in g.edges(data=True):
        if data.get("immutable") or data.get("protected"):
            flow.add_edge(u, v)
        else:
            flow.add_edge(u, v, capacity=data["cost"])
    flow.add_edges_from(("__source__", s) for s in sources)
    return round(nx.minimum_cut_value(flow, "__source__", TARGET), 4)


def heuristic_cuts(g, sources, budget, rank) -> set:
    plan = find_best_edges_within_budget(
        g, target=TARGET, max_budget=budget, sources=sources, rank=rank,
        max_steps=g.number_of_edges(),  # only the budget limits the plan
    )
    return {tuple(item["edge"].split(" -> ", 1)) for item in plan}


def plan_cost(g: nx.DiGraph, cut: set) -> float:
    return sum(g.edges[e]["cost"] for e in cut)


def source_weighted_cuts(g, sources, budget) -> set:
    """
    Greedy by weight/cost, where each open path of a source weighs 1 / (open paths of that
    source): a source with a hundred routes counts as much as a source with one.
    """
    paths = get_all_simple_paths_to_target(g, TARGET, sources=sources)
    cut, spent = set(), 0.0
    while paths:
        per_source = Counter(path[0] for path in paths)
        weight = Counter()
        for path in paths:
            for edge in zip(path, path[1:]):
                weight[edge] += 1 / per_source[path[0]]
        candidates = [
            (w / g.edges[e]["cost"], w, e) for e, w in weight.items()
            if not g.edges[e].get("immutable") and spent + g.edges[e]["cost"] <= budget + 1e-6
        ]
        if not candidates:
            break
        edge = max(candidates)[2]
        cut.add(edge)
        spent += g.edges[edge]["cost"]
        paths = [path for path in paths if edge not in zip(path, path[1:])]
    return cut


def prune_and_refill(method, g, sources, budget, rounds: int = 10) -> set:
    """
    Drop cuts that disconnect no source, spend the freed budget with `method` again, repeat.
    Returns the best plan seen, so it is never worse than `method` alone.
    """
    cut = best = method(g, sources, budget)
    for _ in range(rounds):
        kept = set(cut)
        open_now = reaching(g, sources, kept)
        for edge in sorted(cut, key=lambda e: (-g.edges[e]["cost"], e)):
            if reaching(g, sources, kept - {edge}) == open_now:
                kept.remove(edge)
        left = budget - plan_cost(g, kept)
        rest = g.copy()
        rest.remove_edges_from(kept)
        new = kept | method(rest, sources, left) if left > 0 else kept
        if reaching(g, sources, new) < reaching(g, sources, best):
            best = new
        if new == cut:
            break
        cut = new
    return best


def portfolio_cuts(g, sources, budget) -> set:
    """The better of two pruned greedy plans: source-weighted by cost, and plain path hits."""
    plans = [
        prune_and_refill(source_weighted_cuts, g, sources, budget),
        prune_and_refill(lambda *a: heuristic_cuts(*a, "hits"), g, sources, budget),
    ]
    return min(plans, key=lambda cut: (reaching(g, sources, cut), plan_cost(g, cut)))


def lagrangian_cuts(g, sources, budget, fill=None) -> set:
    """The hull corner under the budget; `fill` spends what the corner leaves."""
    cut = hull_corners(g, sources, budget)[0].cut
    left = budget - plan_cost(g, cut)
    if fill is None or left <= 0:
        return cut
    rest = g.copy()
    rest.remove_edges_from(cut)
    return cut | fill(rest, sources, left)


def fill_budget(g, ranked_edges, budget) -> set:
    """Take edges in the given order, skipping immutable ones and those that no longer fit."""
    cut, spent = set(), 0.0
    for edge in ranked_edges:
        data = g.edges[edge]
        if not data.get("immutable") and spent + data["cost"] <= budget + 1e-6:
            cut.add(edge)
            spent += data["cost"]
    return cut


def relevant_edges(g: nx.DiGraph) -> list:
    """Edges that lie on some walk to the target, in a stable order."""
    can_reach = nx.ancestors(g, TARGET) | {TARGET}
    return sorted((u, v) for u, v in g.edges() if u != TARGET and v in can_reach)


def betweenness_order(g, sources) -> list:
    """Static choke-point ranking: edge betweenness on shortest source -> target paths."""
    score = nx.edge_betweenness_centrality_subset(g, sources=sources, targets=[TARGET])
    return sorted(relevant_edges(g), key=lambda e: (-score[e], e))


def edge_features(g, sources, edges, alpha: float) -> list[list[float]]:
    paths = get_all_simple_paths_to_target(g, TARGET, sources=sources)
    per_source = Counter(path[0] for path in paths)
    hits, weight = Counter(), Counter()
    for path in paths:
        for edge in zip(path, path[1:]):
            hits[edge] += 1
            weight[edge] += 1 / per_source[path[0]]
    between = nx.edge_betweenness_centrality_subset(g, sources=sources, targets=[TARGET])
    distance = nx.single_source_shortest_path_length(g.reverse(copy=False), TARGET)
    total = max(len(paths), 1)
    return [
        [
            alpha, g.edges[u, v]["cost"], hits[u, v] / total, weight[u, v] / len(sources),
            weight[u, v] / len(sources) / g.edges[u, v]["cost"], between[u, v],
            g.in_degree(u), g.out_degree(u), g.in_degree(v), distance.get(v, -1),
        ]
        for u, v in edges
    ]


def train_ranker(sizes=SIZES, seeds=TRAIN_SEEDS, alphas=ALPHAS) -> RandomForestClassifier:
    """RandomForest that predicts whether the MILP cuts an edge at a given alpha."""
    features, labels = [], []
    for size in sizes:
        for seed in seeds:
            g, sources = build_instance(size, seed)
            full = full_cut_cost(g, sources)
            edges = [e for e in relevant_edges(g) if not g.edges[e].get("immutable")]
            base = edge_features(g, sources, edges, 0.0)
            for alpha in alphas:
                plan = find_reachability_milp_cuts(g, sources, max_budget=alpha * full)
                chosen = set(plan["cut_edges"])
                features += [[alpha, *row[1:]] for row in base]
                labels += [e in chosen for e in edges]
    model = RandomForestClassifier(n_estimators=100, min_samples_leaf=5, random_state=0, n_jobs=1)
    return model.fit(features, labels)


def ml_cuts(model, g, sources, budget, alpha: float) -> set:
    edges = relevant_edges(g)
    scores = model.predict_proba(edge_features(g, sources, edges, alpha))[:, 1]
    order = sorted(zip(edges, scores), key=lambda item: (-item[1] / g.edges[item[0]]["cost"], item[0]))
    return fill_budget(g, [edge for edge, _ in order], budget)


def heuristic(name: str, g, sources, budget, seed: int = 0) -> set:
    if name == "source_weighted":
        return prune_and_refill(source_weighted_cuts, g, sources, budget)
    if name == "portfolio":
        return portfolio_cuts(g, sources, budget)
    if name == "lagrangian":
        return lagrangian_cuts(g, sources, budget)
    if name == "lag_portfolio":
        return lagrangian_cuts(g, sources, budget, fill=portfolio_cuts)
    if name == "random":
        edges = relevant_edges(g)
        random.Random(seed).shuffle(edges)
        return fill_budget(g, edges, budget)
    if name == "betweenness":
        return fill_budget(g, betweenness_order(g, sources), budget)
    rank = {"greedy_ratio": "ratio", "greedy_hits": "hits", "cheapest": "cheapest"}[name]
    return heuristic_cuts(g, sources, budget, rank)


def git_commit() -> str:
    try:
        run = lambda *args: subprocess.check_output(["git", *args], text=True).strip()
        dirty = "+dirty" if run("status", "--porcelain", "--", "src", "experiments") else ""
        return run("rev-parse", "--short", "HEAD") + dirty
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def run_instance(size, seed: int, alphas=ALPHAS, time_limit: float = 60.0, model=None) -> list[dict]:
    g, sources = build_instance(size, seed)
    before = reaching(g, sources, set())
    full = full_cut_cost(g, sources)
    truncated = get_all_simple_paths_to_target(g, TARGET, sources=sources).truncated
    rows = []
    for alpha in alphas:
        budget = round(alpha * full, 4)
        start = time.perf_counter()
        exact = find_reachability_milp_cuts(
            g, sources, target=TARGET, max_budget=budget, time_limit=time_limit
        )
        runs = [("milp", set(exact["cut_edges"]), time.perf_counter() - start)]
        for name in HEURISTICS:
            start = time.perf_counter()
            cut = heuristic(name, g, sources, budget, seed)
            runs.append((name, cut, time.perf_counter() - start))
        if model is not None:
            start = time.perf_counter()
            cut = ml_cuts(model, g, sources, budget, alpha)
            runs.append(("ml_ranker", cut, time.perf_counter() - start))

        z_exact = None
        for name, cut, seconds in runs:
            cost = round(sum(g.edges[e]["cost"] for e in cut), 4)
            assert cost <= budget + 1e-6, (name, cost, budget)
            z = before - reaching(g, sources, cut)
            if name == "milp" and exact["optimal"]:
                z_exact = z
            gap = None
            if z_exact:
                assert z <= z_exact, (name, z, z_exact)
                gap = round((z_exact - z) / z_exact * 100.0, 4)
            rows.append({
                "nodes": g.number_of_nodes(), "edges": g.number_of_edges(), "seed": seed,
                "sources": before, "alpha": alpha, "budget": budget, "method": name,
                "z": z, "cost": cost, "cuts": len(cut), "gap_pct": gap,
                "milp_optimal": exact["optimal"], "paths_truncated": truncated,
                "seconds": round(seconds, 6),
            })
    return rows


def percentile(values: list[float], p: float) -> float:
    """Linear interpolation between order statistics."""
    ordered = sorted(values)
    position = (len(ordered) - 1) * p / 100
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def summarize(rows: list[dict]) -> str:
    lines = [
        "| alpha | method | gap mean (%) | median [IQR] | p95 | max | gap = 0 | instances |",
        "|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    methods = [m for m in dict.fromkeys(r["method"] for r in rows) if m != "milp"]
    for alpha in sorted({r["alpha"] for r in rows}):
        for method in methods:
            gaps = [
                r["gap_pct"] for r in rows
                if r["alpha"] == alpha and r["method"] == method and r["gap_pct"] is not None
            ]
            if not gaps:
                continue
            exact_share = sum(g == 0 for g in gaps) / len(gaps)
            lines.append(
                f"| {alpha} | {method} | {mean(gaps):.1f} | {median(gaps):.1f} "
                f"[{percentile(gaps, 25):.1f}-{percentile(gaps, 75):.1f}] | {percentile(gaps, 95):.1f} "
                f"| {max(gaps):.1f} | {exact_share:.0%} | {len(gaps)} |"
            )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gap of budgeted heuristics against exact MILP.")
    parser.add_argument("--seeds", type=int, default=30, help="number of seeds per graph size")
    parser.add_argument("--first-seed", type=int, default=0)
    parser.add_argument("--alphas", type=float, nargs="+", default=list(ALPHAS))
    parser.add_argument("--time-limit", type=float, default=60.0)
    parser.add_argument("--out", default="results.csv")
    args = parser.parse_args(argv)

    meta = {"commit": git_commit(), "solver": f"scipy {scipy.__version__} (HiGHS)"}
    evaluated = range(args.first_seed, args.first_seed + args.seeds)
    if set(evaluated) & set(TRAIN_SEEDS):
        parser.error("evaluated seeds overlap the ML training seeds")
    model = train_ranker(alphas=args.alphas)
    rows = []
    for size in SIZES:
        for seed in evaluated:
            rows += run_instance(size, seed, args.alphas, args.time_limit, model)
        print(f"done: size {size}", flush=True)
    if not rows:
        parser.error("nothing to run")

    with open(args.out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=[*rows[0], *meta])
        writer.writeheader()
        writer.writerows({**row, **meta} for row in rows)

    print(summarize(rows))
    print(f"MILP not optimal: {sum(not r['milp_optimal'] for r in rows if r['method'] == 'milp')}")
    print(f"Truncated path search (heuristics): {sum(r['paths_truncated'] for r in rows)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
