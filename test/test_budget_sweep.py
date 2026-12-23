from itertools import combinations

import networkx as nx
import pytest

from experiments.budget_sweep import (
    HEURISTICS,
    build_instance,
    full_cut_cost,
    heuristic,
    ml_cuts,
    percentile,
    plan_cost,
    reaching,
    run_instance,
    train_ranker,
)
from experiments import structure
from src import hardener
from src.hardener import find_best_edges_within_budget, find_reachability_milp_cuts

TARGET = "DOMAIN_ADMINS"


def brute_force(g, sources, budget) -> int:
    """Fewest sources still reaching the target over every affordable set of edges."""
    cuttable = [e for e in g.edges if not g.edges[e].get("immutable")]
    best = reaching(g, sources, set())
    for size in range(1, len(cuttable) + 1):
        for cut in combinations(cuttable, size):
            if sum(g.edges[e]["cost"] for e in cut) <= budget + 1e-6:
                best = min(best, reaching(g, sources, set(cut)))
    return best


@pytest.mark.parametrize("seed", range(12))
def test_reachability_milp_matches_brute_force(seed):
    g, sources = build_instance((5, 2, 3, 3), seed)
    full = full_cut_cost(g, sources)
    for alpha in (0.3, 0.6, 1.0):
        plan = find_reachability_milp_cuts(g, sources, max_budget=alpha * full)
        assert plan["optimal"]
        assert plan["total_cost"] <= alpha * full + 1e-6
        assert reaching(g, sources, set(plan["cut_edges"])) == brute_force(g, sources, alpha * full)


def test_full_cut_budget_separates_every_source():
    g, sources = build_instance((25, 5, 8, 15), 0)
    plan = find_reachability_milp_cuts(g, sources, max_budget=full_cut_cost(g, sources))
    assert reaching(g, sources, set(plan["cut_edges"])) == 0
    assert ("DC_01", TARGET) not in plan["cut_edges"]


@pytest.mark.parametrize("rank", ["ratio", "hits", "cheapest"])
def test_budgeted_greedy_keeps_immutable_edges_and_budget(rank):
    g = nx.DiGraph()
    g.add_edge("a", "b", cost=2.0)
    g.add_edge("b", TARGET, cost=1.0, immutable=True)
    plan = find_best_edges_within_budget(g, max_budget=5.0, sources=["a"], rank=rank)
    assert [item["edge"] for item in plan] == ["a -> b"]


def test_budgeted_greedy_rejects_unknown_rank():
    with pytest.raises(ValueError):
        find_best_edges_within_budget(nx.DiGraph(), rank="random")


def test_run_instance_never_beats_the_exact_optimum():
    rows = run_instance((25, 5, 8, 15), seed=1, alphas=(0.25, 1.0))
    assert len(rows) == 2 * (1 + len(HEURISTICS))
    for row in rows:
        assert row["cost"] <= row["budget"] + 1e-6
        assert row["gap_pct"] is None or 0.0 <= row["gap_pct"] <= 100.0


def test_ratio_greedy_counterexample_and_portfolio():
    """Smallest case: the cheap edge with the best ratio makes the useful one unaffordable."""
    g = nx.DiGraph()
    g.add_edge("a", "h", cost=1.0)
    g.add_edge("h", TARGET, cost=3.0)
    sources = ["a", "h"]
    assert heuristic("greedy_ratio", g, sources, 3.0) == {("a", "h")}
    for name in ("greedy_hits", "portfolio"):
        assert heuristic(name, g, sources, 3.0) == {("h", TARGET)}


@pytest.mark.parametrize("seed", range(5))
def test_portfolio_stays_within_budget_and_is_no_worse_than_hits(seed):
    g, sources = build_instance((25, 5, 8, 15), seed)
    for alpha in (0.25, 1.0):
        budget = alpha * full_cut_cost(g, sources)
        cut = heuristic("portfolio", g, sources, budget)
        assert plan_cost(g, cut) <= budget + 1e-6
        assert reaching(g, sources, cut) <= reaching(g, sources, heuristic("greedy_hits", g, sources, budget))


@pytest.mark.parametrize("name", HEURISTICS)
def test_every_method_keeps_the_budget_and_immutable_edges(name):
    g, sources = build_instance((25, 5, 8, 15), 3)
    budget = 0.5 * full_cut_cost(g, sources)
    cut = heuristic(name, g, sources, budget, seed=3)
    assert plan_cost(g, cut) <= budget + 1e-6
    assert not any(g.edges[e].get("immutable") for e in cut)
    assert cut == heuristic(name, g, sources, budget, seed=3)


def test_ml_ranker_trained_on_other_seeds():
    model = train_ranker(sizes=((10, 3, 4, 6),), seeds=range(1000, 1004), alphas=(0.5,))
    g, sources = build_instance((10, 3, 4, 6), 1)
    budget = 0.5 * full_cut_cost(g, sources)
    cut = ml_cuts(model, g, sources, budget, 0.5)
    assert plan_cost(g, cut) <= budget + 1e-6
    assert not any(g.edges[e].get("immutable") for e in cut)


def test_percentile_interpolates():
    assert percentile([4.0], 95) == 4.0
    assert percentile([0.0, 10.0], 25) == 2.5
    assert percentile([3.0, 1.0, 2.0], 50) == 2.0


def test_time_limited_solve_is_optimal_only_when_the_bound_proves_it(monkeypatch):
    g, sources = build_instance((25, 5, 8, 15), 0)
    budget = 0.5 * full_cut_cost(g, sources)
    real = hardener.milp
    expected = find_reachability_milp_cuts(g, sources, max_budget=budget)
    for bound_shift, proven in ((0.0, True), (-2.0, False)):
        def timed_out(*args, **kwargs):
            res = real(*args, **kwargs)
            res.success, res.mip_dual_bound = False, res.fun + bound_shift
            return res

        monkeypatch.setattr(hardener, "milp", timed_out)
        plan = find_reachability_milp_cuts(g, sources, max_budget=budget)
        assert plan["optimal"] is proven
        assert plan["cut_edges"] == (expected["cut_edges"] if proven else [])
        assert plan["incumbent_edges"] == expected["cut_edges"]


@pytest.mark.parametrize("factor", ["density", "immutable", "costs", "sources"])
def test_structure_experiment_levels(factor):
    for level in structure.LEVELS[factor]:
        rows = structure.run_instance(0, {**structure.BASE, factor: level}, alphas=(0.5,))
        assert len(rows) == len(structure.METHODS)
        assert all(r["gap_pct"] is None or 0 <= r["gap_pct"] <= 100 for r in rows)
