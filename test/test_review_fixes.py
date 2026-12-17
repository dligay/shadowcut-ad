"""Regressions for review findings: hostile costs and names, a failed exact solve, drawing."""

import json
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
from matplotlib.backends.backend_agg import FigureCanvasAgg

from src import benchmark, hardener
from src.bh_loader import load_bloodhound_json
from src.hardener import build_sample_ad_graph
from src.i18n import t
from src.remediation_gen import generate_remediation_scripts
from src.service import analyze
from src.sharphound import load_uploads
from src.ui import sidebar, views
from src.visualizer import render_attack_paths
from test_ui import _edges_csv, _export, _run, downloads  # noqa: F401  (fixture)

LANGS = ["en", "ru"]
ROOT = Path(__file__).resolve().parent.parent
BAD_COSTS = ["0", "-1", "NaN", "Infinity", "-Infinity", "1000001", "null", '"x"', "1" + "0" * 400]


def _upload(at, export: bytes):
    at.file_uploader(key="bh_json_uploader").upload("x.json", export, "application/json").run()
    assert not at.exception
    return at


def _edge_json(cost: str) -> bytes:
    edge = '{"source": "a", "target": "DOMAIN_ADMINS", "cost": %s}' % cost
    return ('{"nodes": [], "edges": [%s]}' % edge).encode()


@pytest.mark.parametrize("cost", BAD_COSTS)
def test_uploaded_edge_cost_must_be_finite_and_in_range(cost):
    with pytest.raises(ValueError, match="edge cost"):
        load_uploads([("x.json", _edge_json(cost))], "DOMAIN_ADMINS", 10**6, 10, 200)


@pytest.mark.parametrize("cost", [0, float("nan")])
def test_relation_costs_are_validated_in_bloodhound_collections(cost):
    export = {"groups": [{"Properties": {"name": "g"}, "Members": [{"ObjectIdentifier": "u"}]}]}
    with pytest.raises(ValueError, match="edge cost"):
        load_bloodhound_json(export, relation_costs={"MemberOf": cost})


def test_largest_allowed_cost_loads():
    graph = load_bloodhound_json(json.loads(_edge_json("1000000")))
    assert graph.edges["a", "DOMAIN_ADMINS"]["cost"] == 1e6


@pytest.mark.parametrize("lang", LANGS)
def test_bad_cost_is_a_localized_sidebar_error(lang):
    at = _upload(_run(lang, "file"), _edge_json("0"))
    assert [e.value for e in at.error] == [t(lang, "bh_parse_err")]
    assert not at.metric and not at.tabs


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r"])
def test_csv_and_tables_do_not_start_cells_with_a_formula(prefix, downloads):  # noqa: F811
    name = f"{prefix}HYPERLINK(1)"
    edges = [{"source": name, "target": "DOMAIN_ADMINS", "relation": name}]
    export = json.dumps({"nodes": [{"id": name, "owned": True}], "edges": edges}).encode()
    at = _upload(_run("en", "file"), export)
    files = _export(at, downloads)
    assert _edges_csv(files["shadowcut_plan.csv"]) == [f"'{name} -> DOMAIN_ADMINS"]
    # The table toolbar offers its own CSV download of these values
    cells = [v for d in at.dataframe for v in d.value.to_numpy().ravel() if isinstance(v, str)]
    assert f"'{name}" in cells
    assert not [v for v in cells if v.startswith(prefix)]


def _fail_milp(monkeypatch):
    def timed_out(c, **kwargs):
        assert kwargs["options"]["time_limit"] == hardener.MILP_TIME_LIMIT
        # A time-out can still carry a feasible x, which is not an optimum
        return SimpleNamespace(success=False, status=1, message="Time limit", x=c * 0 + 1)

    monkeypatch.setattr(hardener, "milp", timed_out)


def test_failed_solve_is_no_optimum(monkeypatch):
    _fail_milp(monkeypatch)
    result = hardener.find_optimal_milp_cuts(build_sample_ad_graph())
    assert not result["optimal"] and result["cut_edges"] == []

    analysis = analyze(build_sample_ad_graph())
    assert analysis.milp_failed
    assert analysis.milp_plan is None and analysis.optimality_gap_pct is None
    assert "milp" not in {row["strategy"] for row in analysis.strategies()}


def test_failed_solve_gives_the_benchmark_no_optimum_and_no_gap(monkeypatch):
    _fail_milp(monkeypatch)
    rows = benchmark.run_benchmark(seeds=[42, 7], include_exact=True)
    assert "Exact MILP (Optimum)" not in {row["strategy"] for row in rows}
    assert all(row["exact_failed"] and row["avg_optimality_gap_pct"] is None for row in rows)


@pytest.mark.parametrize("lang", LANGS)
def test_failed_solve_is_reported_as_such(lang, monkeypatch):
    _fail_milp(monkeypatch)
    at = _run(lang)
    message = t(lang, "milp_failed")
    assert message in [i.value for i in at.info]
    assert message in [c.value for c in at.caption]
    assert t(lang, "gap_zero") not in [c.value for c in at.caption]
    at.button(key="bench_run").click().run()
    assert not at.exception
    assert message in [w.value for w in at.warning]


def test_benchmark_tab_searches_as_far_as_the_analysis(monkeypatch):
    calls = []

    def record(**kwargs):
        calls.append(kwargs)
        return []

    monkeypatch.setattr(views, "run_benchmark", record)
    _run("en").button(key="bench_run").click().run()
    assert [c["max_steps"] for c in calls] == [hardener.MAX_PATH_LENGTH]


@pytest.mark.parametrize("name", ["Admin ", "　Admin", "Admin "])
def test_names_with_edge_whitespace_are_left_for_manual_review(name):
    for edge in (f"{name} -> grp", f"user -> {name}"):
        plan = [{"step": 1, "edge": edge, "relation": "MemberOf", "cost": 1.0}]
        for script in generate_remediation_scripts(plan).values():
            assert "SKIPPED" in script and "review manually" in script
            assert "-ADGroupMember" not in script and "$src = " not in script


@pytest.mark.parametrize(
    "relation, sid", [("AdminTo", "S-1-5-32-544"), ("CanRDP", "S-1-5-32-555")]
)
def test_local_groups_are_addressed_by_well_known_sid(relation, sid):
    plan = [{"step": 1, "edge": "user -> srv", "relation": relation, "cost": 1.0}]
    scripts = generate_remediation_scripts(plan)
    for file, verb in (("remediate.ps1", "Remove"), ("rollback.ps1", "Add")):
        assert f"{verb}-LocalGroupMember -SID '{sid}' -Member $using:src -WhatIf" in scripts[file]
        assert "-LocalGroupMember -Group" not in scripts[file]


@pytest.mark.parametrize("hops", [4, 8, 15])
def test_graph_labels_do_not_collide_on_wide_graphs(hops):
    paths = [
        [f"SRV-APPSERVER-{d}{branch}" for d in range(hops - branch % 2, 0, -1)] + ["T"]
        for branch in range(4)
    ]
    fig = render_attack_paths(paths, "T")
    canvas = FigureCanvasAgg(fig)
    canvas.draw()
    boxes = [
        text.get_window_extent(canvas.get_renderer())
        for text in fig.axes[0].texts
        if text.get_text()
    ]
    assert not [(a, b) for i, a in enumerate(boxes) for b in boxes[i + 1 :] if a.overlaps(b)]
    assert all(box.x0 >= 0 and box.x1 <= fig.bbox.width for box in boxes)


def test_streamlit_upload_limit_matches_the_sidebar():
    config = tomllib.loads((ROOT / ".streamlit/config.toml").read_text(encoding="utf-8"))
    assert config["server"]["maxUploadSize"] == sidebar.MAX_UPLOAD_MB


def test_non_string_role_is_converted_to_text():
    from src.bh_loader import load_bloodhound_json

    g = load_bloodhound_json({"nodes": [{"id": "a", "role": 0}], "edges": []})
    assert g.nodes["a"]["role"] == "0"
