from src.bh_loader import load_bloodhound_json
from src.generator import generate_synthetic_ad_graph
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