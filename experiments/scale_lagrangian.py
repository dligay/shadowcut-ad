"""
E3 companion: the path-free Lagrangian method on the instances of experiments.scale.

    python -m experiments.scale_lagrangian --sizes 100 500 1000 --seeds 30 --out results_e3_lag.csv
"""

from __future__ import annotations

import argparse
import csv
import time

from experiments.budget_sweep import build_instance, full_cut_cost, git_commit, plan_cost, reaching
from experiments.lagrangian import hull_corners, open_lower_bound
from experiments.scale import ALPHAS, size_for


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scalability of the Lagrangian min cut.")
    parser.add_argument("--sizes", type=int, nargs="+", required=True)
    parser.add_argument("--seeds", type=int, default=30)
    parser.add_argument("--first-seed", type=int, default=200)
    parser.add_argument("--out", default="results_e3_lag.csv")
    args = parser.parse_args(argv)

    commit = git_commit()
    with open(args.out, "w", newline="", encoding="utf-8") as handle:
        writer = None
        for nodes in args.sizes:
            for seed in range(args.first_seed, args.first_seed + args.seeds):
                g, sources = build_instance(size_for(nodes), seed)
                before = reaching(g, sources, set())
                full = full_cut_cost(g, sources)
                for alpha in ALPHAS:
                    budget = alpha * full
                    start = time.perf_counter()
                    low, high = hull_corners(g, sources, budget)
                    seconds = time.perf_counter() - start
                    assert plan_cost(g, low.cut) <= budget + 1e-6
                    row = {
                        "size": nodes, "seed": seed, "alpha": alpha, "seconds": round(seconds, 4),
                        "z": before - reaching(g, sources, low.cut),
                        "z_upper": before - open_lower_bound(low, high, budget),
                        "budget_used": round(low.cost / budget, 6), "commit": commit,
                    }
                    if writer is None:
                        writer = csv.DictWriter(handle, fieldnames=list(row))
                        writer.writeheader()
                    writer.writerow(row)
                handle.flush()
            print(f"done: size {nodes}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
