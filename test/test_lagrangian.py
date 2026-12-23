from itertools import combinations

import networkx as nx
import pytest

from experiments.budget_sweep import build_instance, full_cut_cost, plan_cost
from experiments.lagrangian import hull_corners, open_lower_bound, open_sources

TARGET = "DOMAIN_ADMINS"


def brute_force_open(g, sources, budget) -> int:
    cuttable = [e for e in g.edges if not g.edges[e].get("immutable")]
    best = open_sources(g, sources, set())
    for size in range(1, len(cuttable) + 1):
        for cut in combinations(cuttable, size):
            if plan_cost(g, cut) <= budget + 1e-6:
                best = min(best, open_sources(g, sources, set(cut)))
    return best


@pytest.mark.parametrize("seed", range(12))
def test_corners_are_optimal_and_the_bound_holds(seed):
    g, sources = build_instance((5, 2, 3, 3), seed)
    full = full_cut_cost(g, sources)
    for alpha in (0.2, 0.5, 0.8, 1.0):
        budget = alpha * full
        low, high = hull_corners(g, sources, budget)
        assert low.cost <= budget + 1e-6
        assert low.open == open_sources(g, sources, low.cut)
        assert not any(g.edges[e].get("immutable") for e in low.cut)
        # a corner is an optimum for the budget equal to its own cost
        assert low.open == brute_force_open(g, sources, low.cost)
        assert open_lower_bound(low, high, budget) <= brute_force_open(g, sources, budget) <= low.open
        if high is not None:
            assert high.cost > budget and high.open < low.open


def test_full_budget_reaches_every_disconnectable_source():
    g, sources = build_instance((25, 5, 8, 15), 0)
    low, high = hull_corners(g, sources, full_cut_cost(g, sources))
    assert high is None and low.open == 0


def test_nothing_to_cut():
    g = nx.DiGraph()
    g.add_edge("a", TARGET, cost=1.0, immutable=True)
    low, high = hull_corners(g, ["a"], 5.0)
    assert (low.cut, low.open, high) == (set(), 1, None)
    assert open_lower_bound(low, high, 5.0) == 1
