import random
import networkx as nx


def generate_synthetic_ad_graph(
    num_users: int = 40,
    num_groups: int = 8,
    num_computers: int = 15,
    extra_edges: int = 35,
    seed: int = 42,
    num_owned: int = 2,
) -> nx.DiGraph:
    """Генерирует синтетический граф Active Directory с путями до DOMAIN_ADMINS."""
    rng = random.Random(seed)
    g = nx.DiGraph()

    target = "DOMAIN_ADMINS"
    dc = "DC_01"
    g.add_node(target, role="target")
    g.add_node(dc, role="dc")

    # Критическое финальное звено: от контроллера домена до Domain Admins
    g.add_edge(dc, target, relation="DCSync", cost=5.0)

    users = [f"user_{i}" for i in range(num_users)]
    groups = [f"grp_{i}" for i in range(num_groups)]
    computers = [f"srv_{i}" for i in range(num_computers)]

    # Пользователи вступают в группы (обычно дешёвое/стандартное изменение)
    for u in users:
        grp = rng.choice(groups)
        g.add_edge(u, grp, relation="MemberOf", cost=round(rng.uniform(1.0, 2.0), 2))

    # Группы получают права над серверами
    relations_to_srv = ["GenericAll", "WriteDACL", "AdminTo", "CanRDP"]
    for grp in groups:
        srv = rng.choice(computers)
        rel = rng.choice(relations_to_srv)
        g.add_edge(grp, srv, relation=rel, cost=round(rng.uniform(1.5, 4.0), 2))

    # От серверов появляются сессии/делегирования к DC или промежуточным узлам
    for srv in computers:
        if rng.random() < 0.65:
            g.add_edge(
                srv,
                dc,
                relation=rng.choice(["HasSession", "AllowedToDelegate"]),
                cost=round(rng.uniform(2.5, 5.0), 2),
            )

    # Дополнительные случайные связки, чтобы усложнить топологию
    all_sources = users + groups + computers
    all_destinations = groups + computers + [dc]
    for _ in range(extra_edges):
        src = rng.choice(all_sources)
        dst = rng.choice(all_destinations)
        if src != dst and not g.has_edge(src, dst):
            g.add_edge(
                src,
                dst,
                relation=rng.choice(["GenericAll", "WriteDACL", "MemberOf"]),
                cost=round(rng.uniform(1.0, 5.0), 2),
            )

    for role, names in (("user", users), ("group", groups), ("computer", computers)):
        for name in names:
            if name in g:  # set after the edges, so the order of nodes stays as it was
                g.nodes[name]["role"] = role

    # Детерминированно помечаем начальные скомпрометированные узлы (owned=True)
    nx.set_node_attributes(g, False, "owned")
    if num_owned > 0:
        candidates = [
            node
            for node in g.nodes()
            if node != target and (node.startswith("user_") or node.startswith("srv_"))
        ]
        if not candidates:
            candidates = [node for node in g.nodes() if node != target]
        count = min(num_owned, len(candidates))
        for owned_node in rng.sample(candidates, count):
            g.nodes[owned_node]["owned"] = True

    return g


if __name__ == "__main__":
    syn_graph = generate_synthetic_ad_graph()
    print(
        f"Узлов: {syn_graph.number_of_nodes()}, "
        f"Рёбер: {syn_graph.number_of_edges()}"
    )