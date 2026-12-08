from src.bh_loader import get_owned_nodes, load_bloodhound_json
from src.ml_ranker import find_edges_ml_ranked
from src.generator import generate_synthetic_ad_graph
from src.benchmark import run_benchmark
from src.hardener import find_best_edges_within_budget
from src.hardener import (
    build_sample_ad_graph,
    compute_node_risk_features,
    find_best_edges_to_cut,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    get_all_simple_paths_to_target,
)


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
    from src.benchmark import run_benchmark
from src.hardener import find_best_edges_within_budget


def test_budget_plan_respects_max_budget():
    g = generate_synthetic_ad_graph(num_users=20, num_groups=4, num_computers=6, seed=42)
    plan = find_best_edges_within_budget(g, max_budget=5.0, max_steps=5)
    total_cost = round(sum(item["cost"] for item in plan), 2)
    assert total_cost <= 5.0


def test_benchmark_returns_three_strategies():
    rows = run_benchmark(seeds=[42, 7], steps=2)
    assert len(rows) == 3
    from src.ml_ranker import find_edges_ml_ranked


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