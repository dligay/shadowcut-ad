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
    fig.patch.set_facecolor("#0E1117")
    ax.set_facecolor("#0E1117")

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
            node_colors.append("#FF4B4B")  # Цель — красный
            node_edgecolors.append("#FCA5A5")
            node_linewidths.append(2.0)
        elif node in owned_set:
            node_colors.append("#10B981")  # Скомпрометированный (owned) — изумрудный
            node_edgecolors.append("#FACC15")
            node_linewidths.append(2.4)
        elif sub_g.nodes[node].get("role") == "dc":
            node_colors.append("#F59E0B")  # Контроллер домена — янтарный
            node_edgecolors.append("#0E1117")
            node_linewidths.append(0.8)
        else:
            node_colors.append("#38BDF8")  # Остальные узлы — голубой
            node_edgecolors.append("#0E1117")
            node_linewidths.append(0.8)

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
        alpha=0.92,
    )

    if normal_edges:
        nx.draw_networkx_edges(
            sub_g,
            pos,
            ax=ax,
            edgelist=normal_edges,
            edge_color="#64748B",
            arrows=True,
            arrowsize=14,
            alpha=0.55,
            width=1.3,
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
        "AD Attack Graph — Recommended Edge Cuts (Red Dashed) & Owned Entry Nodes (Green)",
        color="#E2E8F0",
        fontsize=10.5,
        pad=14,
    )
    ax.margins(0.14)
    ax.axis("off")
    fig.subplots_adjust(left=0.04, right=0.96, top=0.90, bottom=0.06)
    return fig