import networkx as nx

from src.benchmark import _edges_from_plan_output, run_benchmark
from src.bh_loader import get_owned_nodes, load_bloodhound_json
from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    _collect_simple_paths,
    build_sample_ad_graph,
    compute_node_risk_features,
    find_best_edges_to_cut,
    find_best_edges_within_budget,
    find_choke_points,
    find_edges_choke_points,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    find_optimal_milp_cuts,
    get_all_simple_paths_to_target,
)
from src.ml_ranker import find_edges_ml_ranked


def test_sample_graph_reduces_attack_paths():
    g = build_sample_ad_graph()
    initial = len(get_all_simple_paths_to_target(g, "DOMAIN_ADMINS"))
    assert initial > 0

    plan = find_best_edges_to_cut(g, target="DOMAIN_ADMINS", steps=4)
    assert len(plan) > 0
    assert plan[-1]["remaining_paths_after_cut"] <= initial


def test_synthetic_graph_reproducible():
    g1 = generate_synthetic_ad_graph(seed=42)
    g2 = generate_synthetic_ad_graph(seed=42)
    assert g1.number_of_nodes() == g2.number_of_nodes()
    assert g1.number_of_edges() == g2.number_of_edges()


def test_strategies_and_features_work():
    g = generate_synthetic_ad_graph(num_users=15, num_groups=4, num_computers=5, seed=7)
    w = find_best_edges_to_cut(g, steps=2)
    u = find_edges_greedy_unweighted(g, max_steps=2)
    c = find_edges_cheapest_first(g, max_steps=2)
    feats = compute_node_risk_features(g)

    assert isinstance(w, list)
    assert isinstance(u, list)
    assert isinstance(c, list)
    assert len(feats) == g.number_of_nodes()


def test_bloodhound_universal_json_loader():
    sample_json = {
        "nodes": [{"id": "u1"}, {"id": "DOMAIN ADMINS@CORP.LOCAL"}],
        "edges": [{"source": "u1", "target": "DOMAIN ADMINS@CORP.LOCAL", "relation": "GenericAll"}],
    }
    g = load_bloodhound_json(sample_json, target_label="DOMAIN_ADMINS")
    paths = get_all_simple_paths_to_target(g, "DOMAIN_ADMINS")
    assert paths == [["u1", "DOMAIN_ADMINS"]]


def test_budget_plan_respects_max_budget():
    g = generate_synthetic_ad_graph(num_users=20, num_groups=4, num_computers=6, seed=42)
    plan = find_best_edges_within_budget(g, max_budget=5.0, max_steps=5)
    total_cost = round(sum(item["cost"] for item in plan), 2)
    assert total_cost <= 5.0


def test_benchmark_returns_three_strategies():
    rows = run_benchmark(seeds=[42, 7], steps=2)
    assert len(rows) == 3


def test_ml_ranker_produces_plan():
    g = build_sample_ad_graph()
    plan = find_edges_ml_ranked(g, target="DOMAIN_ADMINS", steps=2)
    assert len(plan) > 0
    assert "ml_score" in plan[0]


def test_bloodhound_owned_flags_parsed():
    bh_data = {
        "users": [
            {"Properties": {"name": "ALICE@CORP.LOCAL", "owned": True}},
            {"Properties": {"name": "BOB@CORP.LOCAL", "owned": False}},
        ],
        "computers": [
            {"Properties": {"name": "WS01@CORP.LOCAL"}, "owned": True},
        ],
        "groups": [
            {
                "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
                "Members": [{"Properties": {"name": "ALICE@CORP.LOCAL"}}],
            }
        ],
    }
    g = load_bloodhound_json(bh_data, target_label="DOMAIN_ADMINS")
    owned = get_owned_nodes(g, target_label="DOMAIN_ADMINS")
    assert owned == ["ALICE@CORP.LOCAL", "WS01@CORP.LOCAL"]
    assert g.nodes["BOB@CORP.LOCAL"]["owned"] is False


def test_synthetic_graph_marks_owned_nodes_deterministically():
    g1 = generate_synthetic_ad_graph(seed=123, num_owned=3)
    g2 = generate_synthetic_ad_graph(seed=123, num_owned=3)
    owned1 = get_owned_nodes(g1)
    owned2 = get_owned_nodes(g2)
    assert len(owned1) == 3
    assert owned1 == owned2


def test_sources_filtering_restricts_paths_and_cuts():
    g = build_sample_ad_graph()
    all_paths = get_all_simple_paths_to_target(g, "DOMAIN_ADMINS")
    owned_paths = get_all_simple_paths_to_target(g, "DOMAIN_ADMINS", sources=["user_5"])

    assert len(all_paths) > len(owned_paths)
    assert owned_paths == [["user_5", "dc_01", "DOMAIN_ADMINS"]]

    plan = find_best_edges_to_cut(g, target="DOMAIN_ADMINS", steps=3, sources=["user_5"])
    assert len(plan) == 1
    assert plan[0]["edge"] in {"user_5 -> dc_01", "dc_01 -> DOMAIN_ADMINS"}
    assert plan[0]["remaining_paths_after_cut"] == 0

    budget_plan = find_best_edges_within_budget(
        g, target="DOMAIN_ADMINS", max_budget=5.0, max_steps=3, sources=["user_5"]
    )
    assert len(budget_plan) == 1
    assert budget_plan[0]["remaining_paths_after_cut"] == 0


def test_small_synthetic_graph_and_benchmark_no_keyerror():
    for seed in (1, 7, 13, 42, 99):
        g = generate_synthetic_ad_graph(
            num_users=10,
            num_groups=3,
            num_computers=2,
            extra_edges=0,
            num_owned=2,
            seed=seed,
        )
        owned = get_owned_nodes(g)
        assert len(owned) <= 2
        assert all(node in g.nodes() for node in owned)

    rows = run_benchmark(
        seeds=[42, 7, 13],
        steps=2,
        num_users=10,
        num_groups=3,
        num_computers=2,
        extra_edges=0,
    )
    assert len(rows) == 3


def test_milp_respects_budget_and_sources():
    G = nx.DiGraph()
    G.add_edge("src_a", "piv_1", cost=2.0)
    G.add_edge("piv_1", "DOMAIN_ADMINS", cost=2.0)
    G.add_edge("src_b", "piv_2", cost=5.0)
    G.add_edge("piv_2", "DOMAIN_ADMINS", cost=2.0)

    plan = find_optimal_milp_cuts(
        G,
        target="DOMAIN_ADMINS",
        max_budget=2.5,
        max_steps=4,
        sources=["src_a"],
    )
    assert plan["total_cost"] <= 2.5 + 1e-6
    assert plan["paths_after"] == 0
    assert ("piv_2", "DOMAIN_ADMINS") not in plan["cut_edges"]


def test_milp_beats_greedy_on_trap_graph():
    G = nx.DiGraph()
    G.add_edge("a1", "hub", cost=1.0)
    G.add_edge("a2", "hub", cost=1.0)
    G.add_edge("hub", "trap", cost=2.0)
    G.add_edge("trap", "DOMAIN_ADMINS", cost=5.0)

    G.add_edge("b1", "alt1", cost=1.0)
    G.add_edge("b3", "alt1", cost=1.0)
    G.add_edge("alt1", "DOMAIN_ADMINS", cost=1.0)

    G.add_edge("b2", "alt2", cost=1.0)
    G.add_edge("b4", "alt2", cost=1.0)
    G.add_edge("alt2", "DOMAIN_ADMINS", cost=1.0)

    milp_plan = find_optimal_milp_cuts(G, target="DOMAIN_ADMINS", max_budget=2.0, max_steps=5)
    assert milp_plan["total_cost"] <= 2.0 + 1e-6
    assert milp_plan["paths_cut"] >= 4

    greedy_steps = find_best_edges_within_budget(
        G, target="DOMAIN_ADMINS", max_budget=2.0, max_steps=5
    )
    initial_paths = len(_collect_simple_paths(G, target="DOMAIN_ADMINS", max_steps=5))
    greedy_paths_cut = (
        initial_paths - greedy_steps[-1]["remaining_paths_after_cut"]
        if greedy_steps
        else 0
    )
    assert milp_plan["paths_cut"] >= greedy_paths_cut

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


def test_choke_point_strategy_isolates_top_node_within_budget():
    g = nx.DiGraph()
    for u, v, cost in [("a", "hub", 1), ("b", "hub", 1), ("hub", "x", 2), ("hub", "y", 2),
                       ("x", "T", 9), ("y", "T", 9)]:
        g.add_edge(u, v, cost=cost)
    plan = find_edges_choke_points(g, target="T", steps=1, sources=["a", "b"])
    assert _edges_from_plan_output(plan) == {("hub", "x"), ("hub", "y")}
    assert plan[-1]["remaining_paths_after_cut"] == 0

    limited = find_edges_choke_points(g, target="T", sources=["a", "b"], max_budget=2)
    assert sum(item["cost"] for item in limited) <= 2
    assert _edges_from_plan_output(limited) == {("a", "hub"), ("b", "hub")}

    g.edges["hub", "x"]["protected"] = True
    assert ("hub", "x") not in _edges_from_plan_output(
        find_edges_choke_points(g, target="T", sources=["a", "b"])
    )


def test_benchmark_fixed_budget_compares_only_budget_aware_strategies():
    rows = run_benchmark(seeds=[42, 7], include_exact=True, include_choke=True, budget=3.0)
    assert [r["strategy"] for r in rows] == [
        "Budgeted greedy (hits/cost)", "Exact MILP (Optimum)", "Choke points"
    ]
    assert all(r["avg_total_cost"] <= 3.0 for r in rows)


def test_choke_points_sample_graph_ranking():
    rows = find_choke_points(build_sample_ad_graph(), top_n=5)

    # 14 simple paths in total when every node is treated as a source
    assert [
        (r["rank"], r["node"], r["paths_through_node"], r["remaining_paths_if_isolated"])
        for r in rows
    ] == [
        (1, "dc_01", 14, 0),
        (2, "grp_backup_ops", 12, 2),
        (3, "grp_helpdesk", 8, 6),
        (4, "srv_app01", 6, 8),
        (5, "srv_file01", 5, 9),
    ]
    assert [r["path_share_pct"] for r in rows] == [100.0, 85.7, 57.1, 42.9, 35.7]


def test_choke_points_respect_sources_and_break_ties_by_name():
    rows = find_choke_points(build_sample_ad_graph(), sources=["user_1"])
    assert [(r["node"], r["paths_through_node"]) for r in rows] == [
        ("dc_01", 2),
        ("grp_backup_ops", 2),
        ("grp_helpdesk", 2),
        ("user_1", 2),
        ("srv_app01", 1),
        ("srv_file01", 1),
    ]


def test_choke_points_remaining_paths_match_node_removal():
    g = generate_synthetic_ad_graph(num_users=12, num_groups=4, num_computers=5, seed=7)
    nodes_before, edges_before = set(g.nodes), set(g.edges)

    rows = find_choke_points(g, top_n=g.number_of_nodes())
    assert rows
    assert "DOMAIN_ADMINS" not in {r["node"] for r in rows}
    for row in rows:
        isolated = g.copy()
        isolated.remove_node(row["node"])
        remaining = len(get_all_simple_paths_to_target(isolated, "DOMAIN_ADMINS"))
        assert row["remaining_paths_if_isolated"] == remaining

    assert (set(g.nodes), set(g.edges)) == (nodes_before, edges_before)


def test_choke_points_role_and_custom_target():
    g = nx.DiGraph()
    g.add_node("dc", role="dc")
    g.add_edge("u", "dc")
    g.add_edge("dc", "T0")

    rows = find_choke_points(g, target="T0")
    assert {r["node"]: r["role"] for r in rows} == {"dc": "dc", "u": "unknown"}


def test_choke_points_empty_results():
    g = build_sample_ad_graph()
    unreachable = nx.DiGraph([("DOMAIN_ADMINS", "u")])

    assert find_choke_points(nx.DiGraph()) == []
    assert find_choke_points(unreachable) == []
    assert find_choke_points(g, target="missing") == []
    assert find_choke_points(g, sources=[]) == []
    assert find_choke_points(g, sources=["missing", "DOMAIN_ADMINS"]) == []
    assert find_choke_points(g, top_n=0) == []
    assert find_choke_points(g, top_n=-1) == []
