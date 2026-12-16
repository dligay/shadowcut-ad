"""Runs the real app headlessly in both languages."""

import json
import re
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.hardener import build_sample_ad_graph
from src.i18n import TRANSLATIONS, t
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
    assert _metrics(at)[0] == "1"
    assert t(lang, "demo_scripts") not in [w.value for w in at.warning]
    for element in [*at.markdown, *at.caption, *at.info, *at.warning, *at.subheader]:
        assert not any(name in element.value for name in evil)


def test_budget_changes_kpis_and_scripts():
    at = _run("en")
    at.multiselect[0].set_value([]).run()
    assert _metrics(at) == ["14", "0", "2 / 4", "9"]
    assert _edges_in_script(at) == 2

    at.toggle(key="use_budget_toggle").set_value(True).run()
    at.slider(key="max_budget_slider").set_value(4.0).run()
    assert not at.exception
    assert _metrics(at) == ["14", "2", "1 / 4", "4 / 4"]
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
