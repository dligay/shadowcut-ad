import json

import pytest

from src import service
from src.hardener import (
    build_sample_ad_graph,
    find_best_edges_to_cut,
    get_all_simple_paths_to_target,
)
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


@pytest.mark.parametrize("budget", [None, 1.0, 4.0, 9.0])
@pytest.mark.parametrize("max_cuts", [1, 2, 4])
def test_milp_steps_replay_the_exact_cuts(budget, max_cuts):
    g = build_sample_ad_graph()
    result = analyze(g, max_cuts=max_cuts, max_budget=budget)
    milp = result.milp_plan
    steps = result.steps("milp")

    assert {s["edge"] for s in steps} == {f"{u} -> {v}" for u, v in milp["cut_edges"]}
    assert [s["step"] for s in steps] == list(range(1, len(steps) + 1))
    for s in steps:
        u, v = s["edge"].split(" -> ")
        assert s["relation"] == g.edges[u, v]["relation"]
        assert s["cost"] == g.edges[u, v]["cost"]
    assert sum(s["cost"] for s in steps) == pytest.approx(milp["total_cost"], abs=0.01)

    prev = result.initial_count
    for s in steps:
        assert s["remaining_paths_after_cut"] < prev
        assert prev - s["remaining_paths_after_cut"] == s["paths_broken_now"]
        prev = s["remaining_paths_after_cut"]
    assert prev == milp["paths_after"]

    cut = g.copy()
    cut.remove_edges_from(milp["cut_edges"])
    assert len(get_all_simple_paths_to_target(cut, "DOMAIN_ADMINS")) == prev


def test_report_exports_the_milp_plan():
    # Sources cleared: ShadowCut leaves 2 of 14 paths with one cut, the optimum leaves 0
    result = analyze(build_sample_ad_graph(), sources=[], max_cuts=1)
    plan = result.steps("milp")

    report = json.loads(json.dumps(result.report("milp")))
    assert report["strategy"] == "milp"
    assert report["plan"] == plan
    assert report["total_cost"] == pytest.approx(result.milp_plan["total_cost"])
    assert report["remaining_paths"] == plan[-1]["remaining_paths_after_cut"] == 0

    default = result.report()
    assert default["strategy"] == "shadowcut"
    assert default["plan"] == result.plan
    assert default["remaining_paths"] == 2


def test_milp_plan_is_unavailable_past_the_path_limit(monkeypatch):
    monkeypatch.setattr(service, "MAX_EXACT_PATHS", 5)
    result = analyze(build_sample_ad_graph(), max_cuts=2)
    assert result.milp_plan is None
    with pytest.raises(ValueError):
        result.steps("milp")
    with pytest.raises(ValueError):
        result.report("milp")
    with pytest.raises(ValueError):
        result.steps("hits")
