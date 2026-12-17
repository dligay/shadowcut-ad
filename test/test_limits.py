"""Path enumeration and upload limits."""

import json
import time

import networkx as nx
import pytest

from src import hardener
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
