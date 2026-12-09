"""Reproducible multi-seed benchmarking for Active Directory attack-path interdiction strategies."""

from __future__ import annotations

import argparse
from statistics import mean, stdev
import time

from src.bh_loader import get_owned_nodes
from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    find_best_edges_to_cut,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    get_all_simple_paths_to_target,
)
from src.ml_ranker import find_edges_ml_ranked

DEFAULT_BENCHMARK_SEEDS: list[int] = [
    42, 7, 13, 21, 99, 101, 202, 303, 404, 505, 606, 707, 808, 909, 1010
]


def _mean_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    m = mean(values)
    s = stdev(values) if len(values) > 1 else 0.0
    return m, s


def run_benchmark(
    seeds: list[int] | None = None,
    steps: int = 4,
    num_users: int = 25,
    num_groups: int = 5,
    num_computers: int = 8,
    extra_edges: int = 15,
    num_owned: int = 2,
    use_owned_sources: bool = False,
    include_ml: bool = False,
) -> list[dict]:
    """
    Evaluate budgeted attack-path interdiction strategies across synthetic AD graphs.

    Compares cost-aware greedy interdiction (`hits/cost`), unweighted path-hit greedy,
    cheapest-edge-first, and optionally the RandomForest surrogate edge ranker.
    """
    if seeds is None:
        seeds = [42, 7, 13, 21, 99]

    strategies = {
        "ShadowCut (hits/cost)": lambda g, src: find_best_edges_to_cut(
            g, target="DOMAIN_ADMINS", steps=steps, sources=src
        ),
        "Baseline Hits (unweighted)": lambda g, src: find_edges_greedy_unweighted(
            g, target="DOMAIN_ADMINS", max_steps=steps, sources=src
        ),
        "Baseline Cheapest (min cost)": lambda g, src: find_edges_cheapest_first(
            g, target="DOMAIN_ADMINS", max_steps=steps, sources=src
        ),
    }
    if include_ml:
        strategies["Surrogate Ranker (RandomForest)"] = (
            lambda g, src: find_edges_ml_ranked(
                g, target="DOMAIN_ADMINS", steps=steps, sources=src
            )
        )

    agg = {
        name: {
            "nodes": [],
            "edges": [],
            "initial_paths": [],
            "remaining_paths": [],
            "total_cost": [],
            "paths_removed": [],
            "reduction_pct": [],
            "efficiency": [],
            "runtime_ms": [],
        }
        for name in strategies
    }

    for seed in seeds:
        g = generate_synthetic_ad_graph(
            num_users=num_users,
            num_groups=num_groups,
            num_computers=num_computers,
            extra_edges=extra_edges,
            seed=seed,
            num_owned=num_owned,
        )
        sources = get_owned_nodes(g, target_label="DOMAIN_ADMINS") if use_owned_sources else None
        init_count = len(get_all_simple_paths_to_target(g, "DOMAIN_ADMINS", sources=sources))

        for name, runner in strategies.items():
            t0 = time.perf_counter()
            plan = runner(g, sources)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            rem = (
                plan[-1]["remaining_paths_after_cut"]
                if plan
                else init_count
            )
            cost = round(sum(item["cost"] for item in plan), 2)
            removed = max(0, init_count - rem)
            red_pct = (removed / init_count * 100.0) if init_count > 0 else 0.0
            eff = (removed / cost) if cost > 0 else 0.0

            agg[name]["nodes"].append(float(g.number_of_nodes()))
            agg[name]["edges"].append(float(g.number_of_edges()))
            agg[name]["initial_paths"].append(float(init_count))
            agg[name]["remaining_paths"].append(float(rem))
            agg[name]["total_cost"].append(float(cost))
            agg[name]["paths_removed"].append(float(removed))
            agg[name]["reduction_pct"].append(red_pct)
            agg[name]["efficiency"].append(eff)
            agg[name]["runtime_ms"].append(elapsed_ms)

    summary = []
    for name, data in agg.items():
        m_init, s_init = _mean_std(data["initial_paths"])
        m_rem, s_rem = _mean_std(data["remaining_paths"])
        m_removed, _ = _mean_std(data["paths_removed"])
        m_red_pct, s_red_pct = _mean_std(data["reduction_pct"])
        m_cost, s_cost = _mean_std(data["total_cost"])
        m_eff, s_eff = _mean_std(data["efficiency"])
        m_rt, s_rt = _mean_std(data["runtime_ms"])

        summary.append(
            {
                "strategy": name,
                "avg_nodes": round(mean(data["nodes"]), 1),
                "avg_edges": round(mean(data["edges"]), 1),
                "avg_initial_paths": round(m_init, 1),
                "std_initial_paths": round(s_init, 1),
                "avg_remaining_paths": round(m_rem, 1),
                "std_remaining_paths": round(s_rem, 1),
                "avg_paths_removed": round(m_removed, 1),
                "path_reduction_pct": round(m_red_pct, 1),
                "std_reduction_pct": round(s_red_pct, 1),
                "avg_total_cost": round(m_cost, 2),
                "std_total_cost": round(s_cost, 2),
                "removed_per_cost": round(m_eff, 3),
                "std_removed_per_cost": round(s_eff, 3),
                "avg_runtime_ms": round(m_rt, 2),
                "std_runtime_ms": round(s_rt, 2),
            }
        )

    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run reproducible multi-seed AD attack-path interdiction benchmarks."
    )
    parser.add_argument("--steps", type=int, default=4)
    parser.add_argument("--num-users", type=int, default=25)
    parser.add_argument("--num-groups", type=int, default=5)
    parser.add_argument("--num-computers", type=int, default=8)
    parser.add_argument("--extra-edges", type=int, default=15)
    parser.add_argument("--num-owned", type=int, default=2)
    parser.add_argument("--owned-only", action="store_true")
    parser.add_argument(
        "--seeds",
        type=int,
        nargs="+",
        default=DEFAULT_BENCHMARK_SEEDS,
    )
    args = parser.parse_args(argv)

    rows = run_benchmark(
        seeds=args.seeds,
        steps=args.steps,
        num_users=args.num_users,
        num_groups=args.num_groups,
        num_computers=args.num_computers,
        extra_edges=args.extra_edges,
        num_owned=args.num_owned,
        use_owned_sources=args.owned_only,
        include_ml=True,
    )
    print(
        f"Config: seeds={len(args.seeds)}, steps={args.steps}, "
        f"users={args.num_users}, groups={args.num_groups}, computers={args.num_computers}, "
        f"extra_edges={args.extra_edges}, num_owned={args.num_owned}, owned_only={args.owned_only}"
    )
    if rows:
        print(
            f"Graph size (mean): {rows[0]['avg_nodes']} nodes, {rows[0]['avg_edges']} edges, "
            f"{rows[0]['avg_initial_paths']} ± {rows[0]['std_initial_paths']} initial paths"
        )
    print(
        "| Strategy | Reduction (%) | Remaining Paths | Total Cost | Efficiency (paths/cost) | Runtime (ms) |"
    )
    print("|---|---:|---:|---:|---:|---:|")
    for r in rows:
        print(
            f"| {r['strategy']} "
            f"| {r['path_reduction_pct']} ± {r['std_reduction_pct']} "
            f"| {r['avg_remaining_paths']} ± {r['std_remaining_paths']} "
            f"| {r['avg_total_cost']} ± {r['std_total_cost']} "
            f"| {r['removed_per_cost']} ± {r['std_removed_per_cost']} "
            f"| {r['avg_runtime_ms']} ± {r['std_runtime_ms']} |"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
