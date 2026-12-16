import json

from src.hardener import build_sample_ad_graph, find_best_edges_to_cut
from src.i18n import TRANSLATIONS
from src.service import analyze


def test_analyze_matches_underlying_strategies_and_report_is_json():
    g = build_sample_ad_graph()
    result = analyze(g, sources=["user_1"], steps=3, max_budget=5.0)

    assert result.initial_count == 2
    assert result.weighted_plan == find_best_edges_to_cut(g, steps=3, sources=["user_1"])
    assert result.paths_removed == result.initial_count - result.remaining_count
    assert sum(row["cost"] for row in result.budget_plan) <= 5.0
    assert result.choke_points[0]["node"] == "dc_01"

    report = json.loads(json.dumps(result.report()))
    assert report["owned_sources"] == ["user_1"]
    assert report["initial_paths"] == 2


def test_analyze_handles_missing_target_and_empty_sources():
    g = build_sample_ad_graph()
    empty = analyze(g, target="missing")
    assert (empty.initial_count, empty.remaining_count, empty.efficiency) == (0, 0, 0.0)
    assert empty.weighted_plan == empty.choke_points == empty.budget_plan == []

    assert analyze(g, sources=[]).initial_count == analyze(g).initial_count == 14


def test_translations_have_the_same_keys():
    assert TRANSLATIONS["en"].keys() == TRANSLATIONS["ru"].keys()
