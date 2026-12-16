"""Layered attack-path drawing: entry points on the left, the target on the right."""

from collections import Counter

import networkx as nx
from matplotlib.figure import Figure

SURFACE, NODE, LINE, MUTED = "#0D0D0D", "#1A1A1A", "#525252", "#A3A3A3"
TEXT, RED, RED_DARK = "#F5F5F5", "#EF4444", "#DC2626"
MAX_LABEL = 18


def _short(name: str) -> str:
    """Drop the domain suffix and cap the length so neighbouring labels cannot collide."""
    base = name.split("@", 1)[0] or name
    return base if len(base) <= MAX_LABEL else base[: MAX_LABEL - 1] + "…"


def layered_positions(
    paths: list[list[str]],
    target: str,
    keep: set[str],
    max_per_layer: int = 8,
) -> tuple[dict[str, tuple[float, float]], dict[float, int]]:
    """
    Place nodes in columns by distance to the target.

    Each column shows its busiest nodes, plus every node in `keep`. Returns the positions and
    the number of hidden nodes per column.
    """
    g = nx.DiGraph()
    hits: Counter[str] = Counter()
    for path in paths:
        nx.add_path(g, path)
        hits.update(path)
    if target not in g:
        return {}, {}

    distance = nx.single_source_shortest_path_length(g.reverse(copy=False), target)
    layers: dict[int, list[str]] = {}
    for node, dist in distance.items():
        layers.setdefault(dist, []).append(node)

    positions: dict[str, tuple[float, float]] = {}
    hidden: dict[float, int] = {}
    for dist in sorted(layers):
        ranked = sorted(layers[dist], key=lambda n: (n not in keep, -hits[n], n))
        shown = ranked[: max(max_per_layer, sum(n in keep for n in ranked))]

        # Order by the average height of already placed successors to reduce crossings
        def height(node: str) -> tuple[float, str]:
            ys = [positions[s][1] for s in g.successors(node) if s in positions]
            return (-sum(ys) / len(ys) if ys else 0.0, node)

        shown.sort(key=height)
        for idx, node in enumerate(shown):
            positions[node] = (-float(dist), (len(shown) - 1) / 2 - idx)
        if len(ranked) > len(shown):
            hidden[-float(dist)] = len(ranked) - len(shown)
    return positions, hidden


def render_attack_paths(
    paths: list[list[str]],
    target: str,
    cut_edges: set[str] | None = None,
    owned_nodes: list[str] | None = None,
) -> Figure:
    """Draw only nodes that lie on attack paths. `cut_edges` holds 'src -> dst' labels."""
    cut_edges = cut_edges or set()
    edges = {edge for path in paths for edge in zip(path, path[1:])}
    cut = {edge for edge in edges if f"{edge[0]} -> {edge[1]}" in cut_edges}
    owned = set(owned_nodes or [])
    keep = {node for edge in cut for node in edge} | {target}
    if len(owned) <= 8:
        keep |= owned
    positions, hidden = layered_positions(paths, target, keep)

    rows = max((2 * abs(y) + 1 for _, y in positions.values()), default=1)
    fig = Figure(figsize=(12, max(2.6, 0.62 * rows + 0.5)), facecolor=SURFACE)
    ax = fig.add_axes((0.0, 0.0, 1.0, 1.0), facecolor=SURFACE)
    ax.axis("off")

    for is_cut in (False, True):
        for src, dst in sorted(edges):
            if ((src, dst) in cut) is not is_cut or src not in positions or dst not in positions:
                continue
            same_column = positions[src][0] == positions[dst][0]
            ax.annotate(
                "",
                xy=positions[dst],
                xytext=positions[src],
                arrowprops={
                    "arrowstyle": "-|>",
                    "color": RED if is_cut else LINE,
                    "linewidth": 2.2 if is_cut else 0.9,
                    "linestyle": (0, (4, 2)) if is_cut else "-",
                    "shrinkA": 9,
                    "shrinkB": 9,
                    "connectionstyle": f"arc3,rad={0.35 if same_column else 0.06}",
                },
                zorder=2 if is_cut else 1,
            )

    for node, (x, y) in positions.items():
        is_target, is_owned = node == target, node in owned
        ax.plot(
            x, y, "o",
            markersize=15 if is_target else 11,
            markerfacecolor=RED_DARK if is_target else NODE,
            markeredgecolor=RED if is_target or is_owned else MUTED,
            markeredgewidth=2.2 if is_owned else 1.0,
            zorder=3,
        )  # fmt: skip
        # parse_math=False: computer accounts such as PC$ are not formulas
        ax.annotate(
            _short(node), (x, y), xytext=(0, -11), textcoords="offset points",
            ha="center", va="top", fontsize=9, color=TEXT, parse_math=False, zorder=4,
            bbox={"facecolor": SURFACE, "edgecolor": "none", "pad": 0.6, "alpha": 0.85},
        )  # fmt: skip

    bottom = -rows / 2
    for x, count in hidden.items():
        ax.text(x, bottom - 0.25, f"+{count}", ha="center", color=MUTED, fontsize=9)

    xs = [x for x, _ in positions.values()] or [0.0]
    ax.set_xlim(min(xs) - 0.45, max(xs) + 0.45)
    ax.set_ylim(bottom - 0.45, rows / 2 + 0.1)
    return fig
