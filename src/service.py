"""UI-independent analysis entry point shared by Streamlit and any future API or desktop shell."""

from __future__ import annotations

from dataclasses import dataclass

import networkx as nx

from src.benchmark import compute_optimality_gap_pct
from src.hardener import (
    find_best_edges_to_cut,
    find_best_edges_within_budget,
    find_choke_points,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    find_optimal_milp_cuts,
    get_all_simple_paths_to_target,
)


@dataclass(frozen=True)
class Analysis:
    target: str
    sources: list[str]
    initial_paths: list[list[str]]
    weighted_plan: list[dict]
    unweighted_plan: list[dict]
    cheapest_plan: list[dict]
    budget_plan: list[dict]
    milp_plan: dict
    choke_points: list[dict]
    remaining_count: int
    paths_removed: int
    total_cost: float
    efficiency: float
    milp_removed: int
    milp_cost: float
    optimality_gap_pct: float

    @property
    def initial_count(self) -> int:
        return len(self.initial_paths)

    def report(self) -> dict:
        """JSON-serializable summary, the same payload the UI offers for download."""
        return {
            "target": self.target,
            "owned_sources": self.sources,
            "initial_paths": self.initial_count,
            "remaining_paths": self.remaining_count,
            "total_cost_shadowcut": self.total_cost,
            "cost_efficiency": self.efficiency,
            "exact_milp_removed": self.milp_removed,
            "exact_milp_cost": self.milp_cost,
            "shadowcut_optimality_gap_pct": self.optimality_gap_pct,
            "plan": self.weighted_plan,
            "milp_plan": self.milp_plan,
        }


def analyze(
    graph: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    sources: list[str] | None = None,
    steps: int = 4,
    max_budget: float | None = None,
) -> Analysis:
    """Run every strategy on one graph. Empty or missing sources means all nodes."""
    scope = sources or None
    paths = get_all_simple_paths_to_target(graph, target, sources=scope)
    count = len(paths)
    weighted = find_best_edges_to_cut(graph, target=target, steps=steps, sources=scope)
    milp = find_optimal_milp_cuts(
        graph, target=target, max_budget=max_budget, max_steps=steps, sources=scope
    )

    remaining = weighted[-1]["remaining_paths_after_cut"] if weighted else count
    removed = max(0, count - remaining)
    cost = round(sum(item["cost"] for item in weighted), 2)
    milp_removed = int(milp.get("paths_cut", 0))

    return Analysis(
        target=target,
        sources=list(sources or []),
        initial_paths=paths,
        weighted_plan=weighted,
        unweighted_plan=find_edges_greedy_unweighted(
            graph, target=target, max_steps=steps, sources=scope
        ),
        cheapest_plan=find_edges_cheapest_first(
            graph, target=target, max_steps=steps, sources=scope
        ),
        budget_plan=(
            []
            if max_budget is None
            else find_best_edges_within_budget(
                graph, target=target, max_budget=max_budget, max_steps=steps, sources=scope
            )
        ),
        milp_plan=milp,
        choke_points=find_choke_points(graph, target=target, sources=scope),
        remaining_count=remaining,
        paths_removed=removed,
        total_cost=cost,
        efficiency=round(removed / cost, 2) if cost > 0 else 0.0,
        milp_removed=milp_removed,
        milp_cost=round(float(milp.get("total_cost", 0.0)), 2),
        optimality_gap_pct=compute_optimality_gap_pct(milp_removed, removed),
    )
