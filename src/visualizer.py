import matplotlib.pyplot as plt
import networkx as nx


def render_ad_graph_figure(
    g: nx.DiGraph,
    target_node: str = "DOMAIN_ADMINS",
    cut_edges_labels: list[str] | None = None,
    max_nodes: int = 45,
    owned_nodes: list[str] | set[str] | None = None,
):
    """
    Строит фигуру matplotlib для графа AD.
    Рёбра из плана защиты подсвечиваются красным, остальные — серым.
    Скомпрометированные (owned) узлы выделяются зелёным цветом и жёлтой рамкой.
    """
    owned_set = (
        set(owned_nodes)
        if owned_nodes is not None
        else {n for n, attrs in g.nodes(data=True) if attrs.get("owned")}
    )
    owned_set.discard(target_node)

    cut_set = set()
    for label in cut_edges_labels or []:
        if " -> " in label:
            parts = label.split(" -> ", 1)
            cut_set.add((parts[0].strip(), parts[1].strip()))

    # Если граф большой, берём подграф вокруг цели, owned и ключевых узлов, чтобы рисунок оставался читаемым
    if g.number_of_nodes() > max_nodes:
        nodes_to_keep = {target_node} | owned_set
        for u, v in list(cut_set):
            nodes_to_keep.add(u)
            nodes_to_keep.add(v)
        for n in list(g.nodes()):
            if len(nodes_to_keep) >= max_nodes:
                break
            nodes_to_keep.add(n)
        sub_g = g.subgraph(nodes_to_keep).copy()
    else:
        sub_g = g

    fig, ax = plt.subplots(figsize=(10, 5.5))
    fig.patch.set_facecolor("#0D0D0D")
    ax.set_facecolor("#0D0D0D")

    if sub_g.number_of_nodes() == 0:
        ax.text(0.5, 0.5, "Empty Graph", color="white", ha="center", va="center")
        ax.axis("off")
        return fig

    pos = nx.spring_layout(sub_g, seed=42, k=0.7)

    node_colors = []
    node_edgecolors = []
    node_linewidths = []
    for node in sub_g.nodes():
        if node == target_node:
            node_colors.append("#DC2626")
            node_edgecolors.append("#EF4444")
            node_linewidths.append(2.0)
        elif node in owned_set:
            node_colors.append("#171717")
            node_edgecolors.append("#EF4444")
            node_linewidths.append(2.2)
        elif sub_g.nodes[node].get("role") == "dc":
            node_colors.append("#262626")
            node_edgecolors.append("#8E8E8E")
            node_linewidths.append(1.2)
        else:
            node_colors.append("#1A1A1A")
            node_edgecolors.append("#525252")
            node_linewidths.append(0.9)

    normal_edges = [e for e in sub_g.edges() if e not in cut_set]
    highlighted_edges = [e for e in sub_g.edges() if e in cut_set]

    nx.draw_networkx_nodes(
        sub_g,
        pos,
        ax=ax,
        node_color=node_colors,
        edgecolors=node_edgecolors,
        linewidths=node_linewidths,
        node_size=420,
        alpha=0.95,
    )

    if normal_edges:
        nx.draw_networkx_edges(
            sub_g,
            pos,
            ax=ax,
            edgelist=normal_edges,
            edge_color="#404040",
            arrows=True,
            arrowsize=14,
            alpha=0.65,
            width=1.2,
        )

    if highlighted_edges:
        nx.draw_networkx_edges(
            sub_g,
            pos,
            ax=ax,
            edgelist=highlighted_edges,
            edge_color="#EF4444",
            style="dashed",
            arrows=True,
            arrowsize=18,
            alpha=0.95,
            width=2.6,
        )

    nx.draw_networkx_labels(
        sub_g,
        pos,
        ax=ax,
        font_size=7.5,
        font_color="#F8FAFC",
    )

    ax.set_title(
        "AD Attack Graph — Recommended Edge Cuts (Red Dashed) & Owned Entry Nodes (Red Border)",
        color="#F5F5F5",
        fontsize=10.5,
        pad=14,
    )
    ax.margins(0.14)
    ax.axis("off")
    fig.subplots_adjust(left=0.04, right=0.96, top=0.90, bottom=0.06)
    return fig