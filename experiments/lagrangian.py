"""
Lagrangian min cut: a polynomial, path-free method for budgeted source blocking.

For a price lam of one cost unit, the plan minimising (open sources + lam * cost) is a single
minimum cut: super-source -> every source with capacity 1, every edge with capacity
lam * cost, sink at the target. Such a plan is optimal for the budget equal to its own cost.
Those budgets are the corners of the lower convex hull of the (cost, open sources) trade-off;
the search below walks the hull to the corner just under the requested budget.

This is the textbook Lagrangian relaxation of the budget constraint, not a new algorithm.
It also yields a lower bound on the open sources of ANY plan within the budget.
"""

from __future__ import annotations

from dataclasses import dataclass
import math

import networkx as nx

TARGET = "DOMAIN_ADMINS"
_SUPER = "__source__"


@dataclass
class Plan:
    cut: set
    cost: float
    open: int  # sources that still reach the target


def open_sources(g: nx.DiGraph, sources: list[str], cut: set) -> int:
    kept = nx.subgraph_view(g, filter_edge=lambda u, v: (u, v) not in cut)
    can_reach = nx.ancestors(kept, TARGET)
    return sum(1 for s in sources if s in can_reach)


def _priced_cut(g: nx.DiGraph, sources: list[str], price: float) -> Plan:
    """The plan minimising open sources + price * cost."""
    flow = nx.DiGraph()
    for u, v, data in g.edges(data=True):
        if data.get("immutable") or data.get("protected"):
            flow.add_edge(u, v)  # no capacity means unlimited
        else:
            flow.add_edge(u, v, capacity=price * data["cost"])
    flow.add_edges_from((_SUPER, s, {"capacity": 1.0}) for s in sources)
    _, (side, _) = nx.minimum_cut(flow, _SUPER, TARGET)
    cut = {
        (u, v) for u in side if u != _SUPER for v in g[u]
        if v not in side and not (g.edges[u, v].get("immutable") or g.edges[u, v].get("protected"))
    }
    return Plan(cut, sum(g.edges[e]["cost"] for e in cut), open_sources(g, sources, cut))


def hull_corners(g: nx.DiGraph, sources: list[str], budget: float) -> tuple[Plan, Plan | None]:
    """
    The hull corners around the budget: the dearest one that is affordable and the cheapest
    one that is not. The second is None when the budget buys everything that can be bought.
    """
    sources = [s for s in sources if s in g and s != TARGET]
    low = Plan(set(), 0.0, open_sources(g, sources, set()))
    if low.open == 0:
        return low, None
    # A price so small that any disconnectable source is worth its cut
    total = sum(d["cost"] for _, _, d in g.edges(data=True))
    high = _priced_cut(g, sources, 0.5 / (total + 1.0))
    if high.cost <= budget + 1e-9:
        return high, None
    while True:
        price = (low.open - high.open) / (high.cost - low.cost)
        middle = _priced_cut(g, sources, price)
        # nothing lies below the segment low-high: the two are neighbours on the hull
        if middle.open + price * middle.cost >= low.open + price * low.cost - 1e-7:
            return low, high
        if middle.cost <= budget + 1e-9:
            low = middle
        else:
            high = middle


def open_lower_bound(low: Plan, high: Plan | None, budget: float) -> int:
    """No plan within the budget leaves fewer sources open than this."""
    if high is None:
        return low.open
    share = (budget - low.cost) / (high.cost - low.cost)
    return math.ceil(low.open + share * (high.open - low.open) - 1e-7)
