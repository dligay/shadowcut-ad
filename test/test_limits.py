"""Path enumeration and upload limits."""

import json
import time

import networkx as nx
import pytest

from src import benchmark, hardener
from src.benchmark import run_benchmark
from src.generator import generate_synthetic_ad_graph
from src.hardener import get_all_simple_paths_to_target
from src.i18n import t
from src.remediation_gen import generate_remediation_scripts
from src.service import analyze
from src.ui import sidebar
from test_ui import _export, _run, downloads  # noqa: F401  (fixture)

LANGS = ["en", "ru"]


def _dense(n=40):
    g = nx.complete_graph([f"u{i}" for i in range(n)], nx.DiGraph)
    g.add_edge("u0", "DOMAIN_ADMINS")
    nx.set_edge_attributes(g, 1.0, "cost")
    return g


@pytest.mark.parametrize("seed", [42, 7, 13])
def test_small_graphs_match_networkx_exactly(seed):
    g = generate_synthetic_ad_graph(
        num_users=25, num_groups=5, num_computers=8, extra_edges=15, seed=seed
    )
    expected = [
        path
        for node in g.nodes()
        if node != "DOMAIN_ADMINS"
        for path in nx.all_simple_paths(g, node, "DOMAIN_ADMINS")
    ]
    paths = get_all_simple_paths_to_target(g, "DOMAIN_ADMINS")
    assert paths == expected and not paths.truncated


@pytest.mark.parametrize("limit", ["MAX_PATHS", "MAX_PATH_LENGTH", "MAX_SEARCH_STEPS"])
def test_every_limit_marks_the_result(limit, monkeypatch):
    monkeypatch.setattr(hardener, limit, 2)
    result = analyze(hardener.build_sample_ad_graph())
    assert result.truncated and result.milp_plan is None
    assert result.report()["truncated"] is True


def test_dense_graph_finishes_quickly():
    started = time.perf_counter()
    result = analyze(_dense(), max_cuts=4)
    assert time.perf_counter() - started < 30
    assert result.truncated and result.milp_plan is None


def test_dead_ends_are_bounded():
    # The clique reaches the target only through "gate", which is already on every path into it
    g = _dense()
    g.remove_edge("u0", "DOMAIN_ADMINS")
    g.add_edges_from([("src", "gate"), ("gate", "DOMAIN_ADMINS"), ("gate", "u0"), ("u0", "gate")])
    started = time.perf_counter()
    paths = get_all_simple_paths_to_target(g, "DOMAIN_ADMINS", sources=["src"])
    assert time.perf_counter() - started < 5
    assert paths == [["src", "gate", "DOMAIN_ADMINS"]] and paths.truncated


def test_scripts_warn_only_when_truncated():
    plan = analyze(hardener.build_sample_ad_graph()).plan
    for truncated in (False, True):
        for script in generate_remediation_scripts(plan, truncated=truncated).values():
            assert ("Write-Warning" in script) is truncated


@pytest.mark.parametrize("lang", LANGS)
def test_ui_and_exports_announce_truncation(lang, monkeypatch, downloads):  # noqa: F811
    monkeypatch.setattr(hardener, "MAX_PATHS", 1)
    at = _run(lang)
    files = _export(at, downloads)
    assert t(lang, "truncated") in [w.value for w in at.warning]
    assert json.loads(files["shadowcut_report.json"])["truncated"] is True
    assert b"results_truncated" in files["shadowcut_plan.csv"]
    assert b"Write-Warning" in files["remediate.ps1"]


@pytest.mark.parametrize("lang", LANGS)
def test_empty_truncated_search_is_not_reported_as_no_paths(lang, monkeypatch):
    monkeypatch.setattr(hardener, "MAX_SEARCH_STEPS", 0)
    at = _run(lang)
    assert t(lang, "truncated") in [w.value for w in at.warning]
    assert t(lang, "no_paths") not in [i.value for i in at.info]


@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize(
    ("limit", "value"), [("MAX_UPLOAD_MB", 0), ("MAX_NODES", 1), ("MAX_EDGES", 0)]
)
def test_oversized_upload_is_refused(lang, limit, value, monkeypatch):
    monkeypatch.setattr(sidebar, limit, value)
    raw = json.dumps(
        {"nodes": [{"id": "a"}], "edges": [{"source": "a", "target": "DOMAIN ADMINS"}]}
    ).encode()
    at = _run(lang, "file")
    at.file_uploader(key="bh_json_uploader").upload("x.json", raw, "application/json").run()
    assert not at.exception and not at.metric and not at.tabs
    expected = {
        "MAX_UPLOAD_MB": t(lang, "upload_too_large", limit=0),
        "MAX_NODES": t(lang, "graph_too_large", nodes=2, edges=1, max_nodes=1, max_edges=100_000),
        "MAX_EDGES": t(lang, "graph_too_large", nodes=2, edges=1, max_nodes=20_000, max_edges=0),
    }[limit]
    assert [e.value for e in at.error] == [expected]


def _clique_with_exit(exit_node="u0"):
    g = nx.complete_graph([f"u{i}" for i in range(40)], nx.DiGraph)
    g.add_edge(exit_node, "DOMAIN_ADMINS")
    nx.set_edge_attributes(g, 1.0, "cost")
    return g


@pytest.mark.parametrize("sources", [None, ["u0"], ["u5", "u0"]])
@pytest.mark.parametrize("exit_node", ["u0", "u39"])
def test_direct_paths_survive_the_limits(sources, exit_node):
    g = _clique_with_exit(exit_node)
    paths = get_all_simple_paths_to_target(g, "DOMAIN_ADMINS", sources=sources)
    assert paths.truncated and paths
    assert len(paths[0]) - 1 == (1 if sources is None or exit_node in sources else 2)
    if sources is None:
        assert [exit_node, "DOMAIN_ADMINS"] in paths
    assert analyze(g, sources=sources).plan


@pytest.mark.parametrize("cutoff", [1, 2, 4])
@pytest.mark.parametrize("max_paths", [None, 3])
def test_capped_search_respects_cutoff_and_max_paths(cutoff, max_paths):
    g = _clique_with_exit()
    paths = get_all_simple_paths_to_target(
        g, "DOMAIN_ADMINS", cutoff=cutoff, max_paths=max_paths
    )
    assert paths.truncated
    assert 0 < len(paths) <= (max_paths or hardener.MAX_PATHS)
    assert all(len(p) - 1 <= cutoff and len(set(p)) == len(p) for p in paths)
    assert len({tuple(p) for p in paths}) == len(paths)


def test_path_cap_returns_shortest_first(monkeypatch):
    monkeypatch.setattr(hardener, "MAX_PATHS", 10)
    paths = get_all_simple_paths_to_target(_clique_with_exit("u39"), "DOMAIN_ADMINS")
    assert paths.truncated and len(paths) == 10
    assert paths[0] == ["u39", "DOMAIN_ADMINS"]
    assert [len(p) for p in paths] == sorted(len(p) for p in paths)


@pytest.mark.parametrize("budget", [None, 3.0])
@pytest.mark.parametrize("sources", [None, ["s", "x"]])
@pytest.mark.parametrize("max_cuts", [1, 3])
def test_counts_never_go_up_when_truncated(budget, sources, max_cuts):
    # Cutting the cheap entry frees the search budget, so a new search would find other paths
    g = nx.complete_graph([f"u{i}" for i in range(20)], nx.DiGraph)
    nx.set_edge_attributes(g, 1.0, "cost")
    g.add_edge("s", "gate", cost=1.0)
    g.add_edge("gate", "DOMAIN_ADMINS", cost=50.0)
    g.add_edge("gate", "u0", cost=1.0)
    g.add_edge("u0", "gate", cost=1.0)
    for i in range(3):
        g.add_edge("x", f"m{i}", cost=5.0)
        g.add_edge(f"m{i}", "DOMAIN_ADMINS", cost=5.0)
    a = analyze(g, sources=sources, max_cuts=max_cuts, max_budget=budget)
    assert a.truncated
    for plan in (a.plan, a.hits_plan, a.cheapest_plan, a.ml_plan):
        left = [a.initial_count] + [step["remaining_paths_after_cut"] for step in plan]
        assert left == sorted(left, reverse=True)
    assert a.paths_removed >= 0 and a.efficiency >= 0
    assert all(row["paths_removed"] >= 0 for row in a.strategies())


@pytest.mark.parametrize("sources", [None, ["s"], ["a", "s"]])
@pytest.mark.parametrize("max_paths", [None, 5])
def test_prune_back_through_the_path_is_not_truncation(sources, max_paths):
    g = nx.DiGraph([("s", "t"), ("s", "a"), ("a", "s")])
    paths = get_all_simple_paths_to_target(
        g, "t", sources=sources, cutoff=2, max_paths=max_paths
    )
    assert ["s", "t"] in paths and not paths.truncated
    # A second way out of "a" makes the same prune hide a real path
    g.add_edges_from([("a", "b"), ("b", "t")])
    assert get_all_simple_paths_to_target(
        g, "t", sources=sources, cutoff=2, max_paths=max_paths
    ).truncated


@pytest.mark.parametrize("sources", [None, ["u0"]])
def test_milp_returns_the_truncated_flag(sources):
    g = hardener.build_sample_ad_graph()
    assert hardener.find_optimal_milp_cuts(g)["truncated"] is False
    for budget in (0.0, 5.0):
        capped = hardener.find_optimal_milp_cuts(g, max_paths=3, max_budget=budget)
        assert capped["truncated"] is True
    # A horizon chosen by the caller is its scope, not a limit that was hit
    assert hardener.find_optimal_milp_cuts(g, max_steps=2)["truncated"] is False
    dense = hardener.find_optimal_milp_cuts(_clique_with_exit(), sources=sources, max_budget=1.0)
    assert dense["truncated"] is True


@pytest.mark.parametrize("owned_only", [False, True])
def test_benchmark_has_no_gap_against_a_partial_optimum(owned_only, monkeypatch):
    kwargs = dict(seeds=[42, 7], steps=2, include_exact=True, use_owned_sources=owned_only)
    assert all(row["avg_optimality_gap_pct"] is not None for row in run_benchmark(**kwargs))
    monkeypatch.setattr(hardener, "MAX_SEARCH_STEPS", 5)
    rows = run_benchmark(**kwargs)
    assert all(row["truncated"] and row["avg_optimality_gap_pct"] is None for row in rows)


def test_benchmark_has_no_gap_when_only_some_seeds_are_truncated(monkeypatch):
    real = hardener.get_all_simple_paths_to_target

    def first_graph_only(g, *args, **kwargs):
        paths = real(g, *args, **kwargs)
        paths.capped = paths.truncated = g.number_of_edges() == edges_42
        return paths

    seeds = [42, 7]
    edges_42, edges_7 = (
        generate_synthetic_ad_graph(
            num_users=25, num_groups=5, num_computers=8, extra_edges=15, seed=seed
        ).number_of_edges()
        for seed in seeds
    )
    assert edges_42 != edges_7
    monkeypatch.setattr(benchmark, "get_all_simple_paths_to_target", first_graph_only)
    rows = run_benchmark(seeds=seeds, steps=2)
    assert all(row["truncated"] for row in rows)

    monkeypatch.setattr(hardener, "get_all_simple_paths_to_target", first_graph_only)
    rows = run_benchmark(seeds=seeds, steps=2, include_exact=True)
    assert all(row["truncated"] and row["avg_optimality_gap_pct"] is None for row in rows)
