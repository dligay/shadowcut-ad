import json

import networkx as nx
import pytest

from src import hardener, service
from src.hardener import (
    build_sample_ad_graph,
    count_reaching,
    find_best_edges_to_cut,
    get_all_simple_paths_to_target,
    order_cuts_by_exposure,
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
    assert rows.keys() == {"shadowcut", "hits", "cheapest", "ml", "milp", "reach"}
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


def test_solver_plan_is_recommended_only_when_it_exposes_fewer_accounts():
    g = build_sample_ad_graph()
    one_cut = analyze(g, max_cuts=1)
    # The solver's single cut is the way into the target; ShadowCut's leaves accounts exposed
    assert [s["edge"] for s in one_cut.reach_plan] == ["dc_01 -> DOMAIN_ADMINS"]
    assert one_cut.exposed_after("reach") == 0 < one_cut.exposed_after("shadowcut")
    assert one_cut.recommended == "reach" and one_cut.reach_proven
    report = json.loads(json.dumps(one_cut.report("reach")))
    assert report["plan"] == one_cut.reach_plan
    assert report["accounts_reaching_before"] == report["accounts"] == one_cut.exposed_before
    assert report["accounts_reaching_after"] == 0 and report["accounts_reaching_is_proven_minimal"]
    # With nothing to gain the plan the app always had stays the default
    assert analyze(g, sources=["user_1"], max_cuts=3).recommended == "shadowcut"


@pytest.mark.parametrize("budget", [None, 6.0])
def test_exposure_is_exact_when_the_path_list_is_cut_short(budget, monkeypatch):
    monkeypatch.setattr(hardener, "MAX_PATHS", 3)
    result = analyze(build_sample_ad_graph(), max_cuts=2, max_budget=budget)
    assert result.truncated and result.milp_plan is None
    assert result.exposed_before == len(result.accounts) == 10
    cut = build_sample_ad_graph()
    cut.remove_edges_from(tuple(s["edge"].split(" -> ")) for s in result.reach_plan)
    assert result.exposed_after("reach") == len(nx.ancestors(cut, "DOMAIN_ADMINS"))
    assert result.exposed_after("reach") <= result.exposed_after("shadowcut")


def test_cuts_that_change_nothing_are_dropped_and_the_rest_ordered():
    g = nx.DiGraph()
    g.add_edges_from([("a", "h"), ("b", "h"), ("c", "d")], cost=1.0)
    g.add_edges_from([("h", "T"), ("d", "T")], cost=1.0)
    cuts = [("c", "d"), ("a", "h"), ("h", "T")]  # ("a", "h") adds nothing once ("h", "T") is cut
    assert order_cuts_by_exposure(g, ["a", "b", "c"], "T", cuts) == [("h", "T"), ("c", "d")]
    assert count_reaching(g, ["a", "b", "c"], "T", [("h", "T")]) == 1


@pytest.mark.parametrize("cuts, budget, expected", [
    (2, None, [("h", "T")]),
    (1, 0.5, None),  # the cut costs more than the budget
])
def test_a_cheap_full_cut_needs_no_solver(cuts, budget, expected):
    g = nx.DiGraph()
    g.add_edges_from([("a", "h"), ("b", "h"), ("h", "T")], cost=1.0)
    assert service._separating_cut(g, ["a", "b"], "T", budget, cuts) == expected


def test_no_full_cut_where_a_link_cannot_be_cut():
    g = nx.DiGraph()
    g.add_edge("a", "T", cost=1.0, protected=True)
    assert service._separating_cut(g, ["a"], "T", None, 4) is None


def test_a_solver_that_found_nothing_is_not_shown_as_a_plan(monkeypatch):
    monkeypatch.setattr(service, "_separating_cut", lambda *args: None)
    monkeypatch.setattr(
        service,
        "find_reachability_milp_cuts",
        lambda *args, **kwargs: {"cut_edges": [], "incumbent_edges": [], "optimal": False},
    )
    result = analyze(build_sample_ad_graph())
    assert result.reach_plan == [] and not result.reach_proven
    assert "reach" not in {row["strategy"] for row in result.strategies()}
    assert result.recommended == "shadowcut"
    json.dumps(result.report())
