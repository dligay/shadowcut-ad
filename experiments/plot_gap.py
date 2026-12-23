"""
Chart of the gap to the optimum against the budget, from the CSV of experiments.budget_sweep.

    python -m experiments.plot_gap results_e1.csv docs/gap_vs_budget.png
    python -m experiments.plot_gap results_e1.csv chart_ru.png ru
"""

from __future__ import annotations

import sys

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd

# method, colour (categorical slots in their fixed order), label offset in points
SERIES = (
    ("lag_portfolio", "#257de0", 2),
    ("greedy_ratio", "#f47230", 7),
    ("greedy_hits", "#00b894", 6),
    ("betweenness", "#f2a600", 0),
)
TEXT = {
    "en": {
        "lag_portfolio": "min cut + greedy top-up",
        "greedy_ratio": "paths per unit cost",
        "greedy_hits": "number of paths",
        "betweenness": "most central edges",
        "title": "How far each rule is from the optimum",
        "subtitle": "Mean gap on synthetic graphs of 39–152 nodes; lower is better",
        "budget": "Budget, share of the cost of cutting off every source",
    },
    "ru": {
        "lag_portfolio": "мин. разрез + добор остатка",
        "greedy_ratio": "пути на единицу стоимости",
        "greedy_hits": "просто число путей",
        "betweenness": "«центральные» связи",
        "title": "Насколько каждое правило отстаёт от оптимума",
        "subtitle": "Среднее отставание по синтетическим графам из 39–152 узлов; меньше — лучше",
        "budget": "Бюджет, доля от стоимости полной изоляции",
    },
}
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"


def plot(source: str, target: str, language: str = "en") -> None:
    text = TEXT[language]
    rows = pd.read_csv(source).dropna(subset=["gap_pct"])
    mean = rows.groupby(["method", "alpha"])["gap_pct"].mean()

    figure, axes = plt.subplots(figsize=(8, 5), dpi=200)
    figure.subplots_adjust(left=0.07, right=0.68, top=0.74, bottom=0.12)
    for method, colour, offset in SERIES:
        line = mean[method]
        budget = line.index * 100
        axes.plot(budget, line.values, color=colour, linewidth=2, marker="o", markersize=5,
                  markeredgecolor="white", markeredgewidth=1, clip_on=False, zorder=3,
                  label=text[method])
        axes.annotate(text[method], (budget[-1], line.values[-1]), xytext=(10, offset),
                      textcoords="offset points", va="center", color=INK, fontsize=9,
                      annotation_clip=False)

    axes.set_xlim(10, 100)
    axes.set_ylim(0, 35)
    axes.set_xticks(range(10, 101, 10), [f"{v}%" for v in range(10, 101, 10)])
    axes.set_yticks(range(0, 36, 5), [f"{v}%" for v in range(0, 36, 5)])
    axes.tick_params(colors=MUTED, labelsize=9, length=0)
    axes.grid(axis="y", color=GRID, linewidth=0.8)
    for side in ("top", "right", "left"):
        axes.spines[side].set_visible(False)
    axes.spines["bottom"].set_color("#bbbbbb")
    axes.set_xlabel(text["budget"], color=MUTED, fontsize=9)

    figure.legend(loc="upper left", bbox_to_anchor=(0.008, 0.85), ncols=2, frameon=False,
                  fontsize=9, labelcolor=INK, handlelength=1.6)
    figure.text(0.02, 0.935, text["title"], color=INK, fontsize=13, fontweight="bold")
    figure.text(0.02, 0.875, text["subtitle"], color=MUTED, fontsize=9)
    figure.savefig(target, facecolor="white")
    plt.close(figure)


if __name__ == "__main__":
    plot(*sys.argv[1:4])
