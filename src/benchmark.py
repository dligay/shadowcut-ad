"""Reproducible multi-seed benchmarking for Active Directory attack-path interdiction strategies."""

from __future__ import annotations

import argparse
from statistics import mean, stdev
import time

from src.bh_loader import get_owned_nodes
from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    _collect_simple_paths,
    find_best_edges_to_cut,
    find_best_edges_within_budget,
    find_edges_choke_points,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    find_optimal_milp_cuts,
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


def compute_optimality_gap_pct(exact_paths_cut: int, strategy_paths_cut: int) -> float:
    """
    Relative optimality gap in %:
      0.0%  -> strategy matches exact MILP optimum
      >0.0% -> percentage of optimal interdiction gain missed by strategy
    """
    if exact_paths_cut <= 0:
        return 0.0
    gap = max(0.0, (exact_paths_cut - strategy_paths_cut) / exact_paths_cut) * 100.0
    return round(gap, 2)


def _edges_from_plan_output(out: object) -> set[tuple[str, str]]:
    if isinstance(out, dict):
        raw_edges = out.get("cut_edges", [])
        return {(str(u), str(v)) for u, v in raw_edges}
    if isinstance(out, list):
        edges: set[tuple[str, str]] = set()
        for item in out:
            if isinstance(item, dict) and "edge" in item and " -> " in str(item["edge"]):
                u, v = str(item["edge"]).split(" -> ", 1)
                edges.add((u.strip(), v.strip()))
        return edges
    return set()


def _count_cut_paths(
    paths: list[list[tuple[str, str]]],
    cut_edges: set[tuple[str, str]],
) -> tuple[int, int]:
    if not paths:
        return 0, 0
    if not cut_edges:
        return len(paths), 0
    remaining = sum(1 for path in paths if not any(edge in cut_edges for edge in path))
    cut_count = len(paths) - remaining
    return remaining, cut_count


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
    include_exact: bool = False,
    max_steps: int | None = None,
    include_choke: bool = False,
    budget: float | None = None,
) -> list[dict]:
    """
    Evaluate budgeted attack-path interdiction strategies across synthetic AD graphs.

    When include_exact=True, evaluates all strategies on the same bounded simple-path
    set (_collect_simple_paths up to horizon) and computes optimality gap against
    the exact MILP solver under the reference greedy remediation budget.

    `budget` replaces that reference budget. Only budget-aware strategies run then:
    the others would overspend and their gap would not be comparable.
    """
    if seeds is None:
        seeds = [42, 7, 13, 21, 99]

    horizon = max_steps if max_steps is not None else max(steps * 2, 6)

    strategies: dict[str, object] = {
        "ShadowCut (hits/cost)": lambda g, src, _budget: find_best_edges_to_cut(
            g, target="DOMAIN_ADMINS", steps=steps, sources=src
        ),
        "Baseline Hits (unweighted)": lambda g, src, _budget: find_edges_greedy_unweighted(
            g, target="DOMAIN_ADMINS", max_steps=steps, sources=src
        ),
        "Baseline Cheapest (min cost)": lambda g, src, _budget: find_edges_cheapest_first(
            g, target="DOMAIN_ADMINS", max_steps=steps, sources=src
        ),
    }
    if include_ml:
        strategies["Surrogate Ranker (RandomForest)"] = (
            lambda g, src, _budget: find_edges_ml_ranked(
                g, target="DOMAIN_ADMINS", steps=steps, sources=src
            )
        )
    if include_exact:
        strategies["Exact MILP (Optimum)"] = (
            lambda g, src, budget: find_optimal_milp_cuts(
                g,
                target="DOMAIN_ADMINS",
                max_budget=budget,
                max_steps=horizon,
                sources=src,
            )
        )

    if budget is not None:
        exact = strategies.get("Exact MILP (Optimum)")
        strategies = {
            "Budgeted greedy (hits/cost)": lambda g, src, limit: find_best_edges_within_budget(
                g, target="DOMAIN_ADMINS", max_budget=limit, sources=src,
                max_length=horizon if include_exact else None,
            ),
        }
        if exact:
            strategies["Exact MILP (Optimum)"] = exact
    if include_choke:
        strategies["Choke points"] = lambda g, src, limit: find_edges_choke_points(
            g,
            target="DOMAIN_ADMINS",
            steps=steps,
            sources=src,
            max_budget=limit,
            max_length=horizon if include_exact else None,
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
            "optimality_gap_pct": [],
            "truncated": [],
        }
        for name in strategies
    }

    exact_failed = False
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

        if include_exact:
            bounded_paths = _collect_simple_paths(
                g, target="DOMAIN_ADMINS", max_steps=horizon, sources=sources
            )
            init_count = len(bounded_paths)
            truncated = bounded_paths.truncated
        else:
            bounded_paths = []
            initial = get_all_simple_paths_to_target(g, "DOMAIN_ADMINS", sources=sources)
            init_count = len(initial)
            truncated = initial.truncated

        ref_plan = find_best_edges_to_cut(g, target="DOMAIN_ADMINS", steps=steps, sources=sources)
        ref_budget = round(sum(item["cost"] for item in ref_plan), 4)
        if budget is not None:
            ref_budget = budget

        seed_removed: dict[str, int] = {}
        seed_metrics: dict[str, dict] = {}

        for name, runner in strategies.items():
            t0 = time.perf_counter()
            out = runner(g, sources, ref_budget)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if isinstance(out, dict) and not out.get("optimal", True):
                exact_failed = True
                continue

            if include_exact:
                cut_edges = _edges_from_plan_output(out)
                rem, removed = _count_cut_paths(bounded_paths, cut_edges)
                if isinstance(out, dict):
                    cost = round(float(out.get("total_cost", 0.0)), 2)
                elif isinstance(out, list):
                    cost = round(sum(item["cost"] for item in out), 2)
                else:
                    cost = 0.0
            else:
                if isinstance(out, dict):
                    rem = int(out.get("paths_after", init_count))
                    cost = round(float(out.get("total_cost", 0.0)), 2)
                    removed = int(
                        out.get("paths_removed", out.get("paths_cut", max(0, init_count - rem)))
                    )
                else:
                    rem = out[-1]["remaining_paths_after_cut"] if out else init_count
                    cost = round(sum(item["cost"] for item in out), 2)
                    removed = max(0, init_count - rem)

            red_pct = (removed / init_count * 100.0) if init_count > 0 else 0.0
            eff = (removed / cost) if cost > 0 else 0.0

            seed_removed[name] = removed
            seed_metrics[name] = {
                "nodes": float(g.number_of_nodes()),
                "edges": float(g.number_of_edges()),
                "initial_paths": float(init_count),
                "remaining_paths": float(rem),
                "total_cost": float(cost),
                "paths_removed": float(removed),
                "reduction_pct": red_pct,
                "efficiency": eff,
                "runtime_ms": elapsed_ms,
            }

        # An "optimum" over part of the paths is no optimum, so such seeds get no gap
        exact_cut = None
        if include_exact and not truncated:
            exact_cut = seed_removed.get("Exact MILP (Optimum)")

        for name, m in seed_metrics.items():
            agg[name]["truncated"].append(truncated)
            for key, val in m.items():
                agg[name][key].append(val)
            if exact_cut is not None:
                agg[name]["optimality_gap_pct"].append(
                    compute_optimality_gap_pct(exact_cut, seed_removed[name])
                )

    # An average over only the solved seeds would not be comparable with the other rows
    if exact_failed:
        del agg["Exact MILP (Optimum)"]

    summary = []
    for name, data in agg.items():
        m_init, s_init = _mean_std(data["initial_paths"])
        m_rem, s_rem = _mean_std(data["remaining_paths"])
        m_removed, _ = _mean_std(data["paths_removed"])
        m_red_pct, s_red_pct = _mean_std(data["reduction_pct"])
        m_cost, s_cost = _mean_std(data["total_cost"])
        m_eff, s_eff = _mean_std(data["efficiency"])
        m_rt, s_rt = _mean_std(data["runtime_ms"])
        m_gap, s_gap = _mean_std(data["optimality_gap_pct"])

        row = {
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
            "truncated": any(data["truncated"]),
            "exact_failed": exact_failed,
        }
        if include_exact:
            has_gap = (
                bool(data["optimality_gap_pct"]) and not exact_failed and not any(data["truncated"])
            )
            row["avg_optimality_gap_pct"] = round(m_gap, 2) if has_gap else None
            row["std_optimality_gap_pct"] = round(s_gap, 2) if has_gap else None
        summary.append(row)

    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run reproducible multi-seed AD attack-path interdiction benchmarks."
    )
    parser.add_argument("--steps", type=int, default=4)
    parser.add_argument("--max-steps", type=int, default=None)
    parser.add_argument("--num-users", type=int, default=25)
    parser.add_argument("--num-groups", type=int, default=5)
    parser.add_argument("--num-computers", type=int, default=8)
    parser.add_argument("--extra-edges", type=int, default=15)
    parser.add_argument("--num-owned", type=int, default=2)
    parser.add_argument("--owned-only", action="store_true")
    parser.add_argument("--include-exact", action="store_true")
    parser.add_argument("--include-choke", action="store_true")
    parser.add_argument("--budget", type=float, default=None)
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
        include_exact=args.include_exact,
        max_steps=args.max_steps,
        include_choke=args.include_choke,
        budget=args.budget,
    )
    print(
        f"Config: seeds={len(args.seeds)}, steps={args.steps}, "
        f"users={args.num_users}, groups={args.num_groups}, computers={args.num_computers}, "
        f"extra_edges={args.extra_edges}, num_owned={args.num_owned}, owned_only={args.owned_only}, budget={args.budget}"
    )
    if rows:
        print(
            f"Graph size (mean): {rows[0]['avg_nodes']} nodes, {rows[0]['avg_edges']} edges, "
            f"{rows[0]['avg_initial_paths']} ± {rows[0]['std_initial_paths']} initial paths"
        )
    if any(r["truncated"] for r in rows):
        print("Incomplete: some graphs hit the path limits, percentages cover only part of the paths.")
    has_gap = any("avg_optimality_gap_pct" in r for r in rows)
    if has_gap:
        print(
            "| Strategy | Reduction (%) | Remaining Paths | Total Cost | Efficiency (paths/cost) | Gap (%) | Runtime (ms) |"
        )
        print("|---|---:|---:|---:|---:|---:|---:|")
        for r in rows:
            gap = "n/a"
            if r["avg_optimality_gap_pct"] is not None:
                gap = f"{r['avg_optimality_gap_pct']} ± {r['std_optimality_gap_pct']}"
            print(
                f"| {r['strategy']} "
                f"| {r['path_reduction_pct']} ± {r['std_reduction_pct']} "
                f"| {r['avg_remaining_paths']} ± {r['std_remaining_paths']} "
                f"| {r['avg_total_cost']} ± {r['std_total_cost']} "
                f"| {r['removed_per_cost']} ± {r['std_removed_per_cost']} "
                f"| {gap} "
                f"| {r['avg_runtime_ms']} ± {r['std_runtime_ms']} |"
            )
    else:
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

from src.benchmark import compute_optimality_gap_pct


def test_optimality_gap_pct_calculation():
    assert compute_optimality_gap_pct(10, 10) == 0.0
    assert compute_optimality_gap_pct(0, 0) == 0.0
    assert compute_optimality_gap_pct(10, 0) == 100.0
    assert compute_optimality_gap_pct(8, 6) == 25.0


def test_benchmark_include_exact_and_gap():
    rows = run_benchmark(seeds=[42, 7], steps=2, include_exact=True)
    names = {row["strategy"] for row in rows}
    assert "Exact MILP (Optimum)" in names
    for row in rows:
        assert "avg_optimality_gap_pct" in row
        assert "std_optimality_gap_pct" in row
        assert 0.0 <= row["avg_optimality_gap_pct"] <= 100.0

def test_scalability_stress_owned_and_dense_graphs():
    owned_rows = run_benchmark(
        seeds=[42, 7],
        steps=3,
        max_steps=4,
        num_users=25,
        num_groups=5,
        num_computers=8,
        extra_edges=25,
        use_owned_sources=True,
        include_ml=False,
        include_exact=True,
    )
    assert len(owned_rows) == 4
    milp_owned = next(r for r in owned_rows if r["strategy"] == "Exact MILP (Optimum)")
    assert milp_owned["avg_optimality_gap_pct"] == 0.0
    assert milp_owned["avg_runtime_ms"] < 2000.0

    dense_rows = run_benchmark(
        seeds=[42],
        steps=2,
        max_steps=3,
        num_users=45,
        num_groups=8,
        num_computers=12,
        extra_edges=30,
        use_owned_sources=False,
        include_ml=False,
        include_exact=True,
    )
    assert len(dense_rows) == 4
    for row in dense_rows:
        assert 0.0 <= row["avg_optimality_gap_pct"] <= 100.0
        assert row["avg_runtime_ms"] < 5000.0