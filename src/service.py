"""UI-independent analysis entry point shared by Streamlit and any future API or desktop shell."""

from __future__ import annotations

from dataclasses import dataclass

import networkx as nx

from src import hardener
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
from src.ml_ranker import find_edges_ml_ranked

# Above this the exact solver would see only a sample, so no optimality gap is reported
MAX_EXACT_PATHS = 1500


@dataclass(frozen=True)
class Analysis:
    target: str
    sources: list[str]
    max_cuts: int
    max_budget: float | None
    initial_paths: list[list[str]]
    plan: list[dict]
    hits_plan: list[dict]
    cheapest_plan: list[dict]
    ml_plan: list[dict]
    milp_plan: dict | None
    milp_steps: list[dict]
    choke_points: list[dict]
    truncated: bool = False  # path limits were hit: every count and share is partial
    milp_failed: bool = False  # the exact solver ran but did not reach an optimum

    @property
    def initial_count(self) -> int:
        return len(self.initial_paths)

    @property
    def remaining_count(self) -> int:
        return self.plan[-1]["remaining_paths_after_cut"] if self.plan else self.initial_count

    @property
    def paths_removed(self) -> int:
        return self.initial_count - self.remaining_count

    @property
    def total_cost(self) -> float:
        return _plan_cost(self.plan)

    @property
    def efficiency(self) -> float:
        return round(self.paths_removed / self.total_cost, 2) if self.total_cost > 0 else 0.0

    @property
    def optimality_gap_pct(self) -> float | None:
        """Share of the optimum ShadowCut missed, or None if the exact solver did not run."""
        if self.milp_plan is None:
            return None
        return compute_optimality_gap_pct(self.milp_plan["paths_cut"], self.paths_removed)

    def strategies(self) -> list[dict]:
        """All strategies on the same paths and under the same limits, for side-by-side display."""
        plans = {
            "shadowcut": self.plan,
            "hits": self.hits_plan,
            "cheapest": self.cheapest_plan,
            "ml": self.ml_plan,
        }
        rows = []
        for name, plan in plans.items():
            left = plan[-1]["remaining_paths_after_cut"] if plan else self.initial_count
            rows.append(_strategy_row(name, self.initial_count, left, len(plan), _plan_cost(plan)))
        if self.milp_plan is not None:
            milp = self.milp_plan
            rows.append(
                _strategy_row(
                    "milp",
                    self.initial_count,
                    milp["paths_after"],
                    len(milp["cut_edges"]),
                    round(milp["total_cost"], 2),
                )
            )
        return rows

    def steps(self, strategy: str = "shadowcut") -> list[dict]:
        """The plan to export: "shadowcut", or "milp" if the exact solver ran."""
        if strategy == "shadowcut":
            return self.plan
        if strategy == "milp" and self.milp_plan is not None:
            return self.milp_steps
        raise ValueError(f"No plan to export for strategy: {strategy}")

    def report(self, strategy: str = "shadowcut") -> dict:
        """JSON-serializable summary, the same payload the UI offers for download."""
        milp = self.milp_plan
        plan = self.steps(strategy)
        left = plan[-1]["remaining_paths_after_cut"] if plan else self.initial_count
        cost = _plan_cost(plan)
        return {
            "strategy": strategy,
            "target": self.target,
            "owned_sources": self.sources,
            "max_cuts": self.max_cuts,
            "max_budget": self.max_budget,
            "truncated": self.truncated,
            "path_limits": {
                "max_paths": hardener.MAX_PATHS,
                "max_path_length": hardener.MAX_PATH_LENGTH,
                "max_search_steps": hardener.MAX_SEARCH_STEPS,
            },
            "initial_paths": self.initial_count,
            "remaining_paths": left,
            "total_cost": cost,
            "total_cost_shadowcut": self.total_cost,
            "cost_efficiency": round((self.initial_count - left) / cost, 2) if cost > 0 else 0.0,
            "exact_milp_removed": milp["paths_cut"] if milp else None,
            "exact_milp_cost": round(milp["total_cost"], 2) if milp else None,
            "shadowcut_optimality_gap_pct": self.optimality_gap_pct,
            "plan": plan,
            "milp_plan": milp,
        }


def _plan_cost(plan: list[dict]) -> float:
    return round(float(sum(item["cost"] for item in plan)), 2)


def _strategy_row(name: str, total: int, left: int, cuts: int, cost: float) -> dict:
    return {
        "strategy": name,
        "paths_removed": total - left,
        "remaining_paths": left,
        "cuts": cuts,
        "total_cost": cost,
    }


def _steps_from_cuts(
    graph: nx.DiGraph, paths: list[list[str]], cut_edges: list[tuple[str, str]]
) -> list[dict]:
    """Order an unordered set of cuts like ShadowCut does, in the same step format."""
    open_paths = [set(zip(path, path[1:])) for path in paths]
    left = list(cut_edges)
    steps: list[dict] = []
    while left:
        hits = {edge: sum(edge in path for path in open_paths) for edge in left}
        costs = {edge: graph.edges[edge].get("cost", 1.0) for edge in left}
        # A free cut always pays off, so it goes first
        scores = {e: hits[e] / costs[e] if costs[e] > 0 else float("inf") for e in left}
        best = max(left, key=scores.__getitem__)
        left.remove(best)
        open_paths = [path for path in open_paths if best not in path]
        steps.append(
            {
                "step": len(steps) + 1,
                "edge": f"{best[0]} -> {best[1]}",
                "relation": graph.edges[best].get("relation", "Unknown"),
                "cost": costs[best],
                "paths_broken_now": hits[best],
                "efficiency_score": round(hits[best] / costs[best], 2) if costs[best] > 0 else 0.0,
                "remaining_paths_after_cut": len(open_paths),
            }
        )
    return steps


def _within_budget(plan: list[dict], max_budget: float | None) -> list[dict]:
    """Baselines ignore budgets, so stop each one at the first cut it cannot afford."""
    if max_budget is None:
        return plan
    kept, spent = [], 0.0
    for item in plan:
        spent += item["cost"]
        if round(spent, 6) > max_budget:
            break
        kept.append(item)
    return kept


def analyze(
    graph: nx.DiGraph,
    target: str = "DOMAIN_ADMINS",
    sources: list[str] | None = None,
    max_cuts: int = 4,
    max_budget: float | None = None,
) -> Analysis:
    """
    Run every strategy on one graph under the same limits.

    `plan` is the ShadowCut plan to act on and always respects max_cuts and max_budget.
    Empty or missing sources means all nodes.
    """
    scope = sources or None
    paths = get_all_simple_paths_to_target(graph, target, sources=scope)

    if max_budget is None:
        plan = find_best_edges_to_cut(graph, target=target, steps=max_cuts, sources=scope)
    else:
        plan = find_best_edges_within_budget(
            graph, target=target, max_budget=max_budget, max_steps=max_cuts, sources=scope
        )

    milp, milp_failed = None, False
    # An "optimum" over a partial path set would be misleading
    if not paths.truncated and len(paths) <= MAX_EXACT_PATHS:
        milp = find_optimal_milp_cuts(
            graph,
            target=target,
            max_budget=max_budget,
            max_steps=None,
            sources=scope,
            max_paths=MAX_EXACT_PATHS,
            max_cuts=max_cuts,
        )
        if not milp["optimal"]:
            milp, milp_failed = None, True

    hits = find_edges_greedy_unweighted(graph, target=target, max_steps=max_cuts, sources=scope)
    cheapest = find_edges_cheapest_first(graph, target=target, max_steps=max_cuts, sources=scope)
    ml = find_edges_ml_ranked(graph, target=target, steps=max_cuts, sources=scope) if paths else []

    return Analysis(
        target=target,
        sources=list(sources or []),
        max_cuts=max_cuts,
        max_budget=max_budget,
        initial_paths=paths,
        plan=plan,
        hits_plan=_within_budget(hits, max_budget),
        cheapest_plan=_within_budget(cheapest, max_budget),
        ml_plan=_within_budget(ml, max_budget),
        milp_plan=milp,
        milp_steps=_steps_from_cuts(graph, paths, milp["cut_edges"]) if milp else [],
        choke_points=find_choke_points(graph, target=target, sources=scope),
        truncated=paths.truncated,
        milp_failed=milp_failed,
    )
