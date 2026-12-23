"""Runs the real app headlessly in both languages."""

import io
import json
import re
from pathlib import Path

import pandas as pd
import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from src import service
from src.hardener import build_sample_ad_graph
from src.i18n import TRANSLATIONS, t
from src.remediation_gen import SCRIPT_ENCODING
from src.service import analyze
from src.visualizer import layered_positions, render_attack_paths

ROOT = Path(__file__).resolve().parent.parent
LANGS = ["en", "ru"]


def _run(lang, source="sample"):
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.session_state["lang"] = lang
    at.session_state["choice_source"] = source
    at.run()
    assert not at.exception
    return at


def _metrics(at):
    return [m.value for m in at.metric]


def _edges_in_script(at):
    return at.code[0].value.count("# --- Step")


@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize("source", ["sample", "synthetic"])
def test_demo_sources_render_every_tab(lang, source):
    at = _run(lang, source)
    assert [tab.label for tab in at.tabs] == [
        t(lang, f"tab_{name}") for name in ("threats", "remediation", "strategies")
    ]
    assert t(lang, "demo_scripts") in [w.value for w in at.warning]
    assert len(at.code) == 2
    # A missing translation would show the raw key
    for table in at.dataframe:
        assert not any(str(column).startswith("col_") for column in table.value.columns)


@pytest.mark.parametrize("lang", LANGS)
def test_file_mode_without_upload_shows_no_demo_results(lang):
    at = _run(lang, "file")
    assert [i.value for i in at.info] == [t(lang, "bh_invite")]
    assert not at.metric and not at.code and not at.tabs


@pytest.mark.parametrize("lang", LANGS)
def test_broken_upload_shows_error_and_no_results(lang):
    at = _run(lang, "file")
    at.file_uploader(key="bh_json_uploader").upload("x.json", b"{broken", "application/json").run()
    assert not at.exception
    assert [e.value for e in at.error] == [t(lang, "bh_parse_err")]
    assert not at.metric and not at.tabs


@pytest.mark.parametrize("lang", LANGS)
def test_upload_with_hostile_names_stays_out_of_markdown(lang):
    evil = ["svc$x$", "![x](http://example.invalid/p.png)", "<img src=x onerror=alert(1)>"]
    chain = [*evil, "DOMAIN ADMINS@CORP"]
    export = {
        "nodes": [{"id": evil[0], "owned": True}],
        "edges": [
            {"source": a, "target": b, "relation": "MemberOf"} for a, b in zip(chain, chain[1:])
        ],
    }
    at = _run(lang, "file")
    raw = json.dumps(export).encode()
    at.file_uploader(key="bh_json_uploader").upload("x.json", raw, "application/json").run()
    assert not at.exception
    assert _metrics(at)[:2] == ["1 \u2192 0", "1"]
    assert t(lang, "demo_scripts") not in [w.value for w in at.warning]
    for element in [*at.markdown, *at.caption, *at.info, *at.warning, *at.subheader]:
        assert not any(name in element.value for name in evil)


def test_budget_changes_kpis_and_scripts():
    at = _run("en")
    at.multiselect[0].set_value([]).run()
    assert _metrics(at) == ["10 \u2192 0", "14", "0", "2 / 4", "9"]
    assert _edges_in_script(at) == 2

    at.toggle(key="use_budget_toggle").set_value(True).run()
    at.slider(key="max_budget_slider").set_value(4.0).run()
    assert not at.exception
    assert _metrics(at)[1:] == ["14", "2", "1 / 4", "4 / 4"]
    assert _edges_in_script(at) == 1
    assert "Write-Host ('  [MANUAL ACL REVIEW REQUIRED]" in at.code[0].value  # relation is known


def test_language_switch_keeps_inputs():
    at = _run("en", "synthetic")
    at.slider(key="max_cuts_slider").set_value(2).run()
    at.slider(key="users_slider").set_value(40).run()
    before = _metrics(at)
    at.session_state["lang"] = "ru"
    at.run()
    assert not at.exception
    assert _metrics(at) == before
    assert at.slider(key="max_cuts_slider").value == 2
    assert at.slider(key="users_slider").value == 40


@pytest.mark.parametrize("lang", LANGS)
def test_benchmark_runs_only_on_request(lang):
    at = _run(lang)
    column = t(lang, "col_avg_runtime_ms")
    assert not any(column in d.value.columns for d in at.dataframe)
    at.button(key="bench_run").click().run()
    assert not at.exception
    tables = [d.value for d in at.dataframe if column in d.value.columns]
    assert len(tables) == 1 and len(tables[0]) == 5


def test_all_translation_keys_are_used_and_defined():
    files = [ROOT / "app.py", *(ROOT / "src/ui").glob("*.py"), *(ROOT / "launcher").glob("*.py")]
    code = "\n".join(f.read_text(encoding="utf-8") for f in files)
    used = set(re.findall(r't\(\s*(?:self\.)?lang,\s*"(\w+)"', code))
    assert used <= TRANSLATIONS["en"].keys()
    dynamic = ("col_", "strategy_", "source_", "summary_", "dl_", "launcher_")
    assert not [k for k in TRANSLATIONS["en"] if k not in used and not k.startswith(dynamic)]


def test_layout_runs_left_to_right_and_keeps_important_nodes():
    paths = [[f"u{i:02}", "hub", "T"] for i in range(30)]
    positions, hidden = layered_positions(paths, "T", keep={"u29", "T"}, max_per_layer=8)
    assert positions["u29"][0] < positions["hub"][0] < positions["T"][0]
    assert sum(name.startswith("u") for name in positions) == 8
    assert list(hidden.values()) == [22]


def test_graph_renders_dollar_names_and_empty_input(tmp_path):
    render_attack_paths([["PC$a$@X", "T"]], "T", {"PC$a$@X -> T"}, ["PC$a$@X"]).savefig(
        tmp_path / "a.png"
    )
    render_attack_paths([], "T").savefig(tmp_path / "b.png")
    sample = analyze(build_sample_ad_graph())
    render_attack_paths(sample.initial_paths, sample.target).savefig(tmp_path / "c.png")


@pytest.fixture
def downloads(monkeypatch):
    """Records every download the app offers, by file name."""
    files = {}

    def record(label, data, file_name, **kwargs):
        files[file_name] = data
        return False

    monkeypatch.setattr(st, "download_button", record)
    return files


def _export(at, downloads):
    downloads.clear()
    at.run()
    assert not at.exception
    return dict(downloads)


def _edges_csv(data):
    return pd.read_csv(io.BytesIO(data))["edge"].tolist()


def _edges_json(data):
    return [step["edge"] for step in json.loads(data)["plan"]]


def _expected_steps(strategy):
    # Same inputs the UI uses after clearing the owned nodes and setting max cuts to 1
    return analyze(build_sample_ad_graph(), max_cuts=1).steps(strategy)


@pytest.mark.parametrize("lang", LANGS)
def test_export_follows_the_chosen_plan(lang, downloads):
    at = _run(lang)
    at.multiselect[0].set_value([]).run()
    at.slider(key="max_cuts_slider").set_value(1).run()

    # With one cut the solver's plan exposes fewer accounts, so it is offered first
    default = _export(at, downloads)
    reach_edges = [s["edge"] for s in _expected_steps("reach")]
    assert at.segmented_control(key=f"plan_{lang}").value == "reach"
    assert _edges_csv(default["shadowcut_plan.csv"]) == reach_edges

    at.segmented_control(key=f"plan_{lang}").set_value("shadowcut")
    shadow = _export(at, downloads)
    shadow_edges = [s["edge"] for s in _expected_steps("shadowcut")]
    assert shadow_edges != reach_edges
    assert _edges_csv(shadow["shadowcut_plan.csv"]) == shadow_edges
    assert _edges_json(shadow["shadowcut_report.json"]) == shadow_edges

    at.segmented_control(key=f"plan_{lang}").set_value("milp")
    exact = _export(at, downloads)
    milp_steps = _expected_steps("milp")
    milp_edges = [s["edge"] for s in milp_steps]
    assert milp_edges != shadow_edges
    assert _edges_csv(exact["shadowcut_plan.csv"]) == milp_edges
    assert _edges_json(exact["shadowcut_report.json"]) == milp_edges
    assert json.loads(exact["shadowcut_report.json"])["strategy"] == "milp"

    for name in ("remediate.ps1", "rollback.ps1"):
        script = exact[name].decode(SCRIPT_ENCODING)
        assert script.count("$src = ") == len(milp_steps)
        for step in milp_steps:
            src, dst = step["edge"].split(" -> ")
            assert f"$src = '{src}'" in script and f"$dst = '{dst}'" in script


def test_milp_scripts_stay_dry_run(downloads):
    # With user_1 owned, the optimum removes a group membership: a real cmdlet, not a notice
    at = _run("en")
    at.segmented_control(key="plan_en").set_value("milp")
    exact = _export(at, downloads)
    for name, cmdlet in (("remediate.ps1", "Remove-ADGroupMember"), ("rollback.ps1", "Add-ADGroupMember")):
        lines = exact[name].decode(SCRIPT_ENCODING).splitlines()
        commands = [line for line in lines if line.startswith(cmdlet)]
        assert commands and all(line.endswith("-WhatIf") for line in commands)


@pytest.mark.parametrize("lang", LANGS)
def test_milp_control_is_disabled_past_the_path_limit(lang, monkeypatch, downloads):
    at = _run(lang)
    at.multiselect[0].set_value([]).run()
    at.slider(key="max_cuts_slider").set_value(1).run()
    at.segmented_control(key=f"plan_{lang}").set_value("milp")
    _export(at, downloads)

    monkeypatch.setattr(service, "MAX_EXACT_PATHS", 5)
    fallback = _export(at, downloads)
    assert at.segmented_control(key=f"plan_{lang}").value == "reach"  # needs no path list
    assert t(lang, "milp_off", n=14, limit=5) in [i.value for i in at.info]
    assert _edges_csv(fallback["shadowcut_plan.csv"]) == [s["edge"] for s in _expected_steps("reach")]

    monkeypatch.setattr(service, "MAX_EXACT_PATHS", 1500)
    exact = _export(at, downloads)
    assert at.segmented_control(key=f"plan_{lang}").value == "milp"
    assert _edges_csv(exact["shadowcut_plan.csv"]) == [s["edge"] for s in _expected_steps("milp")]


def test_chosen_plan_survives_language_switch(downloads):
    at = _run("en")
    at.multiselect[0].set_value([]).run()
    at.slider(key="max_cuts_slider").set_value(1).run()
    at.segmented_control(key="plan_en").set_value("milp")
    _export(at, downloads)

    at.session_state["lang"] = "ru"
    switched = _export(at, downloads)
    assert at.segmented_control(key="plan_ru").value == "milp"
    assert _edges_csv(switched["shadowcut_plan.csv"]) == [s["edge"] for s in _expected_steps("milp")]


@pytest.mark.parametrize("lang", LANGS)
def test_accounts_already_privileged_are_listed_not_counted(lang):
    export = {
        "nodes": [{"id": "DOMAIN ADMINS@CORP"}],
        "edges": [{"source": "u@CORP", "target": "DOMAIN ADMINS@CORP", "relation": "MemberOf"}],
    }
    at = _run(lang, "file")
    at.file_uploader(key="bh_json_uploader").upload("x.json", json.dumps(export).encode(), "application/json").run()
    assert not at.exception
