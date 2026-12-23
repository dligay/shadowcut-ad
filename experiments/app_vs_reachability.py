"""
The path-based ShadowCut plan against the reachability solver for the same money.

ShadowCut ranks edges on a list of paths; on larger graphs that list is cut short. Here both plans
are scored by how many users and computers can still reach DOMAIN_ADMINS.

    python -m experiments.app_vs_reachability
"""

from __future__ import annotations

import random
import statistics

import networkx as nx

from src import service
from src.generator import generate_synthetic_ad_graph
from src.hardener import find_reachability_milp_cuts

TARGET = "DOMAIN_ADMINS"


def _graph(seed: int) -> nx.DiGraph:
    g = generate_synthetic_ad_graph(1000, 150, 300, 1200, seed=seed, num_owned=0)
    # The generator has a single way into the target; add admin sessions on 25 servers
    rng = random.Random(seed)
    for server in rng.sample([n for n in g if n.startswith("srv_")], 25):
        g.add_edge(server, TARGET, relation="HasSession", cost=2.5)
    return g


def _reaching(g: nx.DiGraph, sources: list[str], cut: list) -> int:
    kept = g.copy()
    kept.remove_edges_from(cut)
    return len(nx.ancestors(kept, TARGET).intersection(sources))


def main(seeds: range = range(1, 11), max_cuts: int = 10) -> None:
    rows = []
    for seed in seeds:
        g = _graph(seed)
        sources = [n for n in g if n.startswith(("user_", "srv_"))]
        analysis = service.analyze(g, max_cuts=max_cuts)
        app_cut = [tuple(step["edge"].split(" -> ")) for step in analysis.plan]
        exact = find_reachability_milp_cuts(g, sources, max_budget=analysis.total_cost, time_limit=60)
        before = _reaching(g, sources, [])
        app = _reaching(g, sources, app_cut)
        best = _reaching(g, sources, exact["cut_edges"] or exact["incumbent_edges"])
        paths = 1 - analysis.remaining_count / analysis.initial_count
        rows.append((1 - app / before, 1 - best / before, paths, exact["optimal"]))
        print(
            f"seed={seed} nodes={g.number_of_nodes()} budget={analysis.total_cost:g}: "
            f"reaching {before}, after the ShadowCut plan {app}, after the solver's {best} "
            f"(proven={exact['optimal']}); by paths it reports {paths:.0%} removed",
            flush=True,
        )

    app, best, paths, proven = zip(*rows)
    print(
        f"mean share cut off: ShadowCut {statistics.mean(app):.0%}, solver {statistics.mean(best):.0%}; "
        f"ShadowCut paths removed: {statistics.mean(paths):.0%}; "
        f"proven optimal {sum(proven)}/{len(rows)}"
    )


if __name__ == "__main__":
    main()
