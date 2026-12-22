"""
E3, scalability: MILP time, status and memory as the graph grows.

Every instance runs in its own process, so that the peak memory is its own. Rows are
appended to the CSV as they arrive.

    python -m experiments.scale --seeds 30 --out results_e3.csv
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import json
import math
import os
import subprocess
import sys
import time

import scipy

from experiments.budget_sweep import (
    TARGET,
    build_instance,
    full_cut_cost,
    git_commit,
    heuristic,
    reaching,
)
from src.hardener import find_reachability_milp_cuts, get_all_simple_paths_to_target

SIZES = (100, 500, 1000, 5000, 10_000, 50_000)
ALPHAS = (0.25, 0.5)
PORTFOLIO_LIMIT = 1000  # nodes; its pruning step checks reachability once per cut


def peak_memory_mb() -> float | None:
    """Peak working set of this process."""
    if os.name != "nt":
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024

    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in (
                "peak", "current", "paged_peak", "paged", "nonpaged_peak", "nonpaged",
                "pagefile", "pagefile_peak",
            )
        ]

    kernel32, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    counters = Counters(cb=ctypes.sizeof(Counters))
    if not psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        return None
    return counters.peak / 2**20


def size_for(nodes: int) -> tuple[int, int, int, int]:
    """Same proportions as the 152-node instances; DC_01 and the target are the other two."""
    k = (nodes - 2) / 152
    return round(100 * k), round(20 * k), round(32 * k), round(60 * k)


def run_one(nodes: int, seed: int, alphas, time_limit: float) -> list[dict]:
    g, sources = build_instance(size_for(nodes), seed)
    before = reaching(g, sources, set())
    start = time.perf_counter()
    full = full_cut_cost(g, sources)
    full_seconds = time.perf_counter() - start

    rows = []
    for alpha in alphas:
        budget = alpha * full
        exact = find_reachability_milp_cuts(
            g, sources, max_budget=budget, time_limit=time_limit
        )
        z = upper = None
        if exact["incumbent_edges"]:
            z = before - reaching(g, sources, set(exact["incumbent_edges"]))
        if exact["bound"] is not None and math.isfinite(exact["bound"]):
            # the tie-break adds less than 0.001 to the objective
            upper = before - math.ceil(exact["bound"] - 2e-3)
        rows.append({
            "size": nodes, "nodes": g.number_of_nodes(), "edges": g.number_of_edges(),
            "seed": seed, "sources": before, "alpha": alpha, "budget": round(budget, 4),
            "full_cut_seconds": round(full_seconds, 4), "method": "milp",
            "seconds": round(exact["build_seconds"] + exact["solve_seconds"], 4),
            "build_seconds": round(exact["build_seconds"], 4),
            "solve_seconds": round(exact["solve_seconds"], 4),
            "optimal": exact["optimal"], "status": exact["solver_status"],
            "mip_gap": exact["mip_gap"], "z": z, "z_upper": upper,
            "peak_mb": None, "paths_truncated": None,
        })
    peak = peak_memory_mb()  # before the heuristics, which hold the path list
    for row in rows:
        row["peak_mb"] = round(peak, 1) if peak else None

    methods = ["greedy_ratio", "greedy_hits"]
    if nodes <= PORTFOLIO_LIMIT:
        methods.append("portfolio")
    truncated = get_all_simple_paths_to_target(g, TARGET, sources=sources).truncated
    for exact_row in list(rows):
        for name in methods:
            start = time.perf_counter()
            cut = heuristic(name, g, sources, exact_row["alpha"] * full)
            rows.append({
                **exact_row, "method": name, "seconds": round(time.perf_counter() - start, 4),
                "build_seconds": None, "solve_seconds": None, "optimal": None, "status": None,
                "mip_gap": None,
                "z": before - reaching(g, sources, cut), "z_upper": None, "peak_mb": None,
                "paths_truncated": truncated,
            })
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scalability of the exact MILP.")
    parser.add_argument("--sizes", type=int, nargs="+", default=list(SIZES))
    parser.add_argument("--seeds", type=int, default=30)
    parser.add_argument("--first-seed", type=int, default=200)
    parser.add_argument("--alphas", type=float, nargs="+", default=list(ALPHAS))
    parser.add_argument("--time-limit", type=float, default=60.0)
    parser.add_argument("--out", default="results_e3.csv")
    parser.add_argument("--worker", type=int, nargs=2, metavar=("NODES", "SEED"), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.worker:
        rows = run_one(*args.worker, args.alphas, args.time_limit)
        print("ROWS " + json.dumps(rows))
        return 0

    meta = {"time_limit": args.time_limit, "commit": git_commit(), "solver": f"scipy {scipy.__version__} (HiGHS)"}
    with open(args.out, "w", newline="", encoding="utf-8") as handle:
        writer = None
        for nodes in args.sizes:
            for seed in range(args.first_seed, args.first_seed + args.seeds):
                command = [
                    sys.executable, "-m", "experiments.scale", "--worker", str(nodes), str(seed),
                    "--time-limit", str(args.time_limit), "--alphas", *map(str, args.alphas),
                ]
                try:
                    # generous: graph building, min cut and heuristics come on top of the solver
                    done = subprocess.run(
                        command, capture_output=True, text=True,
                        timeout=args.time_limit * len(args.alphas) + 900,
                    )
                except subprocess.TimeoutExpired:
                    print(f"size {nodes} seed {seed}: process timed out", flush=True)
                    continue
                lines = [line for line in done.stdout.splitlines() if line.startswith("ROWS ")]
                if done.returncode or not lines:
                    print(f"size {nodes} seed {seed}: failed\n{done.stderr[-800:]}", flush=True)
                    continue
                rows = [{**row, **meta} for row in json.loads(lines[-1][5:])]
                if writer is None:
                    writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
                    writer.writeheader()
                writer.writerows(rows)
                handle.flush()
            print(f"done: size {nodes}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
