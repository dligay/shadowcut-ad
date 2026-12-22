"""
E2: how the gap depends on the structure of the graph. One factor at a time, from a base of
76-78 nodes: density, share of uncuttable edges, cost distribution, share of sources.

    python -m experiments.structure --seeds 30 --out results_e2.csv
"""

from __future__ import annotations

import argparse
import csv
import random
from statistics import mean, median

import networkx as nx
import scipy

from experiments.budget_sweep import (
    TARGET,
    full_cut_cost,
    git_commit,
    heuristic,
    percentile,
    reaching,
)
from src.generator import generate_synthetic_ad_graph
from src.hardener import find_reachability_milp_cuts

METHODS = ("greedy_ratio", "greedy_hits", "betweenness", "portfolio", "lagrangian", "lag_portfolio")
ALPHAS = (0.25, 0.5, 1.0)
BASE = {"density": 1.0, "immutable": 0.0, "costs": "uniform", "sources": 1.0}
LEVELS = {
    "density": (0.0, 0.5, 1.0, 2.0, 4.0),  # multiple of the 30 extra edges
    "immutable": (0.0, 0.1, 0.25, 0.5),  # share of edges besides DC_01 -> target
    "costs": ("unit", "uniform", "lognormal"),
    "sources": (0.1, 0.25, 0.5, 1.0),  # share of users and servers
}


def build(seed: int, density: float, immutable: float, costs: str, sources: float):
    g = generate_synthetic_ad_graph(
        num_users=50, num_groups=10, num_computers=16, extra_edges=round(30 * density),
        seed=seed, num_owned=0,
    )
    rng = random.Random(seed)
    edges = sorted(e for e in g.edges() if e != ("DC_01", TARGET))
    g.edges["DC_01", TARGET]["immutable"] = True
    for edge in rng.sample(edges, round(immutable * len(edges))):
        g.edges[edge]["immutable"] = True
    for edge in sorted(g.edges()):
        if costs == "unit":
            g.edges[edge]["cost"] = 1.0
        elif costs == "lognormal":
            g.edges[edge]["cost"] = round(max(rng.lognormvariate(0.0, 1.5), 0.01), 2)
    entry = sorted(n for n in g if n.startswith(("user_", "srv_")))
    return g, rng.sample(entry, max(1, round(sources * len(entry))))


def run_instance(seed: int, factors: dict, alphas=ALPHAS) -> list[dict]:
    g, sources = build(seed, **factors)
    before = reaching(g, sources, set())
    try:
        full = full_cut_cost(g, sources)
    except nx.NetworkXUnbounded:  # some source is connected by uncuttable edges only
        cuttable = nx.DiGraph((u, v) for u, v, d in g.edges(data=True) if d.get("immutable"))
        stuck = nx.ancestors(cuttable, TARGET) if TARGET in cuttable else set()
        full = full_cut_cost(g, [s for s in sources if s not in stuck])
    lengths = nx.single_source_shortest_path_length(g.reverse(copy=False), TARGET)
    path_length = mean(lengths[s] for s in sources if s in lengths) if before else 0.0

    rows = []
    for alpha in alphas:
        budget = round(alpha * full, 4)
        exact = find_reachability_milp_cuts(g, sources, max_budget=budget, time_limit=60.0)
        z_exact = before - reaching(g, sources, set(exact["cut_edges"]))
        for name in METHODS:
            z = before - reaching(g, sources, heuristic(name, g, sources, budget, seed))
            gap = None
            if exact["optimal"] and z_exact:
                assert z <= z_exact, (name, z, z_exact)
                gap = round((z_exact - z) / z_exact * 100.0, 4)
            rows.append({
                "seed": seed, "nodes": g.number_of_nodes(), "edges": g.number_of_edges(),
                "sources_open": before, "path_length": round(path_length, 3), "alpha": alpha,
                "budget": budget, "method": name, "z": z, "z_milp": z_exact,
                "gap_pct": gap, "milp_optimal": exact["optimal"],
            })
    return rows


def summarize(rows: list[dict]) -> str:
    lines = [
        "| factor | level | path length | alpha | " + " | ".join(METHODS) + " |",
        "|---|---|---:|---:|" + "---:|" * len(METHODS),
    ]
    for factor, levels in LEVELS.items():
        for level in levels:
            for alpha in sorted({r["alpha"] for r in rows}):
                cell = [
                    r for r in rows
                    if r["factor"] == factor and r["level"] == level and r["alpha"] == alpha
                ]
                if not cell:
                    continue
                values = []
                for method in METHODS:
                    gaps = [r["gap_pct"] for r in cell if r["method"] == method and r["gap_pct"] is not None]
                    values.append(
                        f"{mean(gaps):.1f} / {median(gaps):.1f} / {percentile(gaps, 95):.1f}" if gaps else "-"
                    )
                length = mean(r["path_length"] for r in cell)
                lines.append(f"| {factor} | {level} | {length:.2f} | {alpha} | " + " | ".join(values) + " |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gap against graph structure.")
    parser.add_argument("--seeds", type=int, default=30)
    parser.add_argument("--first-seed", type=int, default=200)
    parser.add_argument("--out", default="results_e2.csv")
    args = parser.parse_args(argv)

    meta = {"commit": git_commit(), "solver": f"scipy {scipy.__version__} (HiGHS)"}
    rows = []
    for factor, levels in LEVELS.items():
        for level in levels:
            for seed in range(args.first_seed, args.first_seed + args.seeds):
                factors = {**BASE, factor: level}
                rows += [{"factor": factor, "level": level, **row} for row in run_instance(seed, factors)]
        print(f"done: {factor}", flush=True)
    if not rows:
        parser.error("nothing to run")

    with open(args.out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=[*rows[0], *meta])
        writer.writeheader()
        writer.writerows({**row, **meta} for row in rows)
    print("Gap (%): mean / median / p95")
    print(summarize(rows))
    print(f"MILP not optimal: {sum(not r['milp_optimal'] for r in rows) // len(METHODS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
