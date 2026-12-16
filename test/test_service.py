import json

import pytest

from src import service
from src.hardener import build_sample_ad_graph, find_best_edges_to_cut
from src.i18n import TRANSLATIONS
from src.service import analyze


def test_analyze_without_budget_matches_shadowcut_and_report_is_json():
    g = build_sample_ad_graph()
    result = analyze(g, sources=["user_1"], max_cuts=3)

    assert result.initial_count == 2
    assert result.plan == find_best_edges_to_cut(g, steps=3, sources=["user_1"])
    assert result.choke_points[0]["node"] == "dc_01"

    report = json.loads(json.dumps(result.report()))
    assert report["owned_sources"] == ["user_1"]
    assert report["initial_paths"] == 2


@pytest.mark.parametrize("budget", [0.5, 1.0, 4.0, 9.0])
def test_every_strategy_respects_the_same_limits(budget):
    result = analyze(build_sample_ad_graph(), max_cuts=2, max_budget=budget)
    rows = {row["strategy"]: row for row in result.strategies()}
    assert rows.keys() == {"shadowcut", "hits", "cheapest", "ml", "milp"}
    for row in rows.values():
        assert row["cuts"] <= 2
        assert row["total_cost"] <= budget
        assert row["paths_removed"] <= rows["milp"]["paths_removed"]
    assert result.total_cost <= budget
    assert all("relation" in item for item in result.plan)


def test_gap_is_measured_on_all_paths():
    g = build_sample_ad_graph()
    # One cut: ShadowCut closes 12 paths cheaply, the optimum closes all 14
    one_cut = analyze(g, max_cuts=1)
    assert one_cut.milp_plan["paths_before"] == one_cut.initial_count == 14
    assert one_cut.optimality_gap_pct == 14.29
    assert analyze(g).optimality_gap_pct == 0.0


def test_no_gap_is_reported_when_exact_solver_is_skipped(monkeypatch):
    monkeypatch.setattr(service, "MAX_EXACT_PATHS", 5)
    result = analyze(build_sample_ad_graph())
    assert result.milp_plan is None and result.optimality_gap_pct is None
    assert "milp" not in {row["strategy"] for row in result.strategies()}
    json.dumps(result.report())


def test_analyze_handles_missing_target_and_empty_sources():
    g = build_sample_ad_graph()
    empty = analyze(g, target="missing")
    assert (empty.initial_count, empty.remaining_count, empty.efficiency) == (0, 0, 0.0)
    assert empty.plan == empty.choke_points == empty.ml_plan == []

    assert analyze(g, sources=[]).initial_count == analyze(g).initial_count == 14


def test_translations_have_the_same_keys():
    assert TRANSLATIONS["en"].keys() == TRANSLATIONS["ru"].keys()
