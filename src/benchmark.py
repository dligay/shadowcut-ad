from statistics import mean

from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    find_best_edges_to_cut,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    get_all_simple_paths_to_target,
)


def run_benchmark(
    seeds: list[int] | None = None,
    steps: int = 4,
    num_users: int = 25,
    num_groups: int = 5,
    num_computers: int = 8,
    extra_edges: int = 15,
) -> list[dict]:
    """Сравнивает стратегии на серии синтетических графов AD."""
    if seeds is None:
        seeds = [42, 7, 13, 21, 99]

    strategies = {
        "ShadowCut (hits/cost)": lambda g: find_best_edges_to_cut(
            g, target="DOMAIN_ADMINS", steps=steps
        ),
        "Baseline Hits (only hits)": lambda g: find_edges_greedy_unweighted(
            g, target="DOMAIN_ADMINS", max_steps=steps
        ),
        "Baseline Cheapest (min cost)": lambda g: find_edges_cheapest_first(
            g, target="DOMAIN_ADMINS", max_steps=steps
        ),
    }

    agg = {
        name: {
            "initial_paths": [],
            "remaining_paths": [],
            "total_cost": [],
            "paths_removed": [],
        }
        for name in strategies
    }

    for seed in seeds:
        g = generate_synthetic_ad_graph(
            num_users=num_users,
            num_groups=num_groups,
            num_computers=num_computers,
            extra_edges=extra_edges,
            seed=seed,
        )
        init_count = len(get_all_simple_paths_to_target(g, "DOMAIN_ADMINS"))

        for name, runner in strategies.items():
            plan = runner(g)
            rem = (
                plan[-1]["remaining_paths_after_cut"]
                if plan
                else init_count
            )
            cost = round(sum(item["cost"] for item in plan), 2)
            removed = max(0, init_count - rem)

            agg[name]["initial_paths"].append(init_count)
            agg[name]["remaining_paths"].append(rem)
            agg[name]["total_cost"].append(cost)
            agg[name]["paths_removed"].append(removed)

    summary = []
    for name, data in agg.items():
        avg_cost = mean(data["total_cost"]) if data["total_cost"] else 0.0
        avg_removed = mean(data["paths_removed"]) if data["paths_removed"] else 0.0
        efficiency = round(avg_removed / avg_cost, 3) if avg_cost > 0 else 0.0
        summary.append(
            {
                "strategy": name,
                "avg_initial_paths": round(mean(data["initial_paths"]), 1),
                "avg_remaining_paths": round(mean(data["remaining_paths"]), 1),
                "avg_paths_removed": round(avg_removed, 1),
                "avg_total_cost": round(avg_cost, 2),
                "removed_per_cost": efficiency,
            }
        )

    return summary