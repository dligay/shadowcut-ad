"""
Summary table for E3 from the CSV files of experiments.scale and experiments.scale_lagrangian.

    python -m experiments.e3_summary results_e3*.csv

The gap of a method is measured against the MILP where the MILP is proven optimal, and
against the solver's upper bound on Z where it is not.
"""

from __future__ import annotations

import csv
import glob
from statistics import mean, median
import sys


def load(patterns: list[str]) -> tuple[dict, dict]:
    """MILP rows and method rows, both keyed by (size, alpha, seed)."""
    exact, methods = {}, {}
    for path in sorted({p for pattern in patterns for p in glob.glob(pattern)}):
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                key = (int(row["size"]), float(row["alpha"]), int(row["seed"]))
                name = row.get("method") or "lagrangian"
                if name == "milp":
                    exact[key] = row
                else:
                    methods.setdefault(name, {})[key] = row
    return exact, methods


def is_proven(row: dict) -> bool:
    return row["optimal"] == "True" or bool(row["z"]) and row["z"] == row["z_upper"]


def gaps(exact: dict, rows: dict, keys: list) -> list[float]:
    result = []
    for key in keys:
        if key not in rows:
            continue
        milp = exact[key]
        best = int(milp["z"] if is_proven(milp) else milp["z_upper"])
        if best:
            result.append((best - int(rows[key]["z"])) / best * 100)
    return result


def summarize(exact: dict, methods: dict) -> str:
    names = [n for n in ("lagrangian", "greedy_ratio", "greedy_hits", "portfolio") if n in methods]
    lines = [
        "| size | alpha | seeds | MILP s: median / max | proven | peak MB | "
        + " | ".join(f"{n}: gap % / s" for n in names) + " |",
        "|---:|---:|---:|---:|---:|---:|" + "---:|" * len(names),
    ]
    for size, alpha in sorted({(k[0], k[1]) for k in exact}):
        keys = [k for k in exact if k[:2] == (size, alpha)]
        rows = [exact[k] for k in keys]
        seconds = [float(r["seconds"]) for r in rows]
        peaks = [float(r["peak_mb"]) for r in rows if r["peak_mb"]]
        cells = []
        for name in names:
            values = gaps(exact, methods[name], keys)
            times = [float(methods[name][k]["seconds"]) for k in keys if k in methods[name]]
            cells.append(f"{mean(values):.2f} / {median(times):.3g}" if values else "-")
        lines.append(
            f"| {size} | {alpha} | {len(keys)} | {median(seconds):.3g} / {max(seconds):.3g} "
            f"| {sum(map(is_proven, rows))}/{len(rows)} | {median(peaks):.0f} | " + " | ".join(cells) + " |"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    print(summarize(*load(sys.argv[1:] or ["results_e3*.csv"])))
