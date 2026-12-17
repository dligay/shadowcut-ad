"""Main area. Graph names are untrusted: show them only in tables, code blocks, and the image,
never in st.markdown/st.caption, where a crafted name could load a remote picture."""

from __future__ import annotations

import io
import json

import altair as alt
import networkx as nx
import pandas as pd
import streamlit as st

from src import hardener, service
from src.benchmark import run_benchmark
from src.hardener import compute_node_risk_features
from src.i18n import t
from src.remediation_gen import SCRIPT_ENCODING, generate_remediation_scripts
from src.service import Analysis
from src.ui.sidebar import Settings, choice
from src.visualizer import render_attack_paths

MAX_LISTED_PATHS = 200
# Validated for color-blind separation on the #0D0D0D card surface
SERIES_COLORS = ["#3987e5", "#c98500", "#199e70", "#EF4444"]
BENCHMARK_STRATEGIES = {
    "ShadowCut (hits/cost)": "shadowcut",
    "Baseline Hits (unweighted)": "hits",
    "Baseline Cheapest (min cost)": "cheapest",
    "Surrogate Ranker (RandomForest)": "ml",
    "Exact MILP (Optimum)": "milp",
}


def _csv_safe(rows: list[dict]) -> list[dict]:
    """A spreadsheet runs a text cell starting with these as a formula; a quote makes it text."""
    return [
        {
            key: f"'{value}"
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r"))
            else value
            for key, value in row.items()
        }
        for row in rows
    ]


def _table(rows: list[dict], columns: list[str], lang: str, config: dict | None = None) -> None:
    """Show only the listed columns, with translated headers."""
    labels = {name: t(lang, f"col_{name}") for name in columns}
    st.dataframe(
        pd.DataFrame(_csv_safe(rows), columns=columns).rename(columns=labels),
        width="stretch",
        hide_index=True,
        column_config={labels[name]: cfg for name, cfg in (config or {}).items()},
    )


def render_header(settings: Settings, lang: str) -> None:
    st.title("ShadowCut-AD")
    graph = settings.data.graph
    if graph is None:
        st.caption(t(lang, "subtitle"))
        return
    st.caption(
        t(
            lang,
            f"summary_{settings.source}",
            nodes=graph.number_of_nodes(),
            edges=graph.number_of_edges(),
        )
    )


def render_no_data(settings: Settings, lang: str) -> None:
    if settings.data.limit_error:
        st.error(settings.data.limit_error)
    elif settings.data.error is None:
        st.info(t(lang, "bh_invite"))
    else:
        st.error(t(lang, "bh_parse_err"))
        st.code(settings.data.error, language=None, wrap_lines=True)


def render_kpis(analysis: Analysis, lang: str) -> None:
    if analysis.truncated:
        st.warning(t(lang, "truncated"))
    paths, left, cuts, cost = st.columns(4)
    paths.metric(t(lang, "kpi_paths"), analysis.initial_count, border=True)
    with left.container(key="kpi_alert" if analysis.remaining_count or analysis.truncated else "kpi_clear"):
        st.metric(t(lang, "kpi_remaining"), analysis.remaining_count, border=True)
    cuts.metric(t(lang, "kpi_cuts"), f"{len(analysis.plan)} / {analysis.max_cuts}", border=True)
    budget = "" if analysis.max_budget is None else f" / {analysis.max_budget:g}"
    cost.metric(t(lang, "kpi_cost"), f"{analysis.total_cost:g}{budget}", border=True)

    if not analysis.plan:
        st.warning(t(lang, "plan_empty"))
    elif analysis.remaining_count:
        st.warning(t(lang, "paths_left", n=analysis.remaining_count))


def render_threats(analysis: Analysis, lang: str) -> None:
    with st.container(border=True, key="card_graph"):
        st.subheader(t(lang, "graph_title"))
        st.caption(t(lang, "graph_legend"))
        fig = render_attack_paths(
            analysis.initial_paths,
            analysis.target,
            cut_edges={item["edge"] for item in analysis.plan},
            owned_nodes=analysis.sources,
        )
        buf = io.BytesIO()
        fig.savefig(buf, format="png", facecolor=fig.get_facecolor(), dpi=150)
        st.image(buf, width="stretch")

    with st.container(border=True, key="card_plan"):
        st.subheader(t(lang, "plan_title"))
        st.caption(t(lang, "plan_caption"))
        _table(
            analysis.plan,
            ["step", "edge", "relation", "cost", "remaining_paths_after_cut"],
            lang,
            {"edge": st.column_config.TextColumn(width="medium")},
        )
    with st.container(border=True, key="card_choke"):
        st.subheader(t(lang, "choke_title"))
        st.caption(t(lang, "choke_caption"))
        _table(
            analysis.choke_points,
            ["node", "path_share_pct", "paths_through_node"],
            lang,
            {
                "path_share_pct": st.column_config.ProgressColumn(
                    format="%.0f%%", min_value=0, max_value=100
                )
            },
        )

    with st.expander(t(lang, "paths_title", n=analysis.initial_count)):
        shown = analysis.initial_paths[:MAX_LISTED_PATHS]
        _table([{"path": " → ".join(p), "length": len(p) - 1} for p in shown], ["path", "length"], lang)
        if len(shown) < analysis.initial_count:
            st.caption(t(lang, "paths_shown", shown=len(shown), total=analysis.initial_count))


def _choose_plan(analysis: Analysis, lang: str) -> str:
    """Pick the plan that every script and report on the tab is built from."""
    no_exact = analysis.milp_plan is None
    with st.container(border=True, key="card_export_plan"):
        st.subheader(t(lang, "export_plan_title"))
        strategy = choice(
            "plan",
            t(lang, "export_plan_title"),
            ["shadowcut", "milp"],
            lang,
            lambda s: t(lang, f"strategy_{s}"),
            disabled=no_exact,
        )
        report = analysis.report(strategy)
        st.caption(
            t(
                lang,
                "export_plan_summary",
                cuts=len(report["plan"]),
                cost=report["total_cost"],
                left=report["remaining_paths"],
            )
        )
        if analysis.milp_failed:
            st.info(t(lang, "milp_failed"))
        elif no_exact and not analysis.truncated:
            st.info(
                t(lang, "milp_off", n=analysis.initial_count, limit=service.MAX_EXACT_PATHS)
            )
    return strategy


def render_remediation(analysis: Analysis, graph, is_demo: bool, lang: str) -> None:
    strategy = _choose_plan(analysis, lang)
    plan = analysis.steps(strategy)
    if not plan:
        st.info(t(lang, "nothing_to_export"))
        return
    if is_demo:
        st.warning(t(lang, "demo_scripts"))

    scripts = generate_remediation_scripts(
        plan, target=analysis.target, truncated=analysis.truncated, graph=graph
    )
    scripts_col, reports_col = st.columns(2)
    with scripts_col.container(border=True, key="card_scripts"):
        st.subheader(t(lang, "scripts_title"))
        st.caption(t(lang, "scripts_caption"))
        # Demo scripts are not the ones to run, so they get no call-to-action button
        main_kind = "secondary" if is_demo else "primary"
        for name, kind in (("remediate.ps1", main_kind), ("rollback.ps1", "secondary")):
            st.download_button(
                t(lang, f"dl_{name.removesuffix('.ps1')}"),
                data=scripts[name].encode(SCRIPT_ENCODING),
                file_name=name,
                mime="text/plain",
                type=kind,
                key=f"dl_{name}",
                width="stretch",
            )
    with reports_col.container(border=True, key="card_reports"):
        st.subheader(t(lang, "reports_title"))
        st.caption(t(lang, "reports_caption"))
        st.download_button(
            t(lang, "dl_csv"),
            data=pd.DataFrame(
                _csv_safe(
                    [{**row, "results_truncated": True} for row in plan] if analysis.truncated else plan
                )
            )
            .to_csv(index=False)
            .encode("utf-8"),
            file_name="shadowcut_plan.csv",
            mime="text/csv",
            key="dl_csv",
            width="stretch",
        )
        st.download_button(
            t(lang, "dl_json"),
            data=json.dumps(analysis.report(strategy), indent=2, ensure_ascii=False).encode("utf-8"),
            file_name="shadowcut_report.json",
            mime="application/json",
            key="dl_json",
            width="stretch",
        )

    for name in scripts:
        with st.expander(t(lang, "preview", name=name), expanded=name == "remediate.ps1"):
            st.code(scripts[name], language="powershell")


def _paths_left_chart(rows: list[dict], lang: str) -> alt.Chart:
    strategy, cuts, left = (t(lang, k) for k in ("col_strategy", "kpi_cuts", "kpi_remaining"))
    names = list(dict.fromkeys(row["name"] for row in rows))
    return (
        alt.Chart(pd.DataFrame(rows))
        .mark_line(strokeWidth=2, point=alt.OverlayMarkDef(size=60))
        .encode(
            x=alt.X("cuts:O", title=cuts, axis=alt.Axis(labelAngle=0)),
            y=alt.Y("left:Q", title=left, scale=alt.Scale(zero=True), axis=alt.Axis(format="d", tickMinStep=1)),
            color=alt.Color(
                "name:N",
                title=None,
                scale=alt.Scale(domain=names, range=SERIES_COLORS),
                legend=alt.Legend(orient="bottom"),
            ),
            tooltip=[
                alt.Tooltip("name:N", title=strategy),
                alt.Tooltip("cuts:O", title=cuts),
                alt.Tooltip("left:Q", title=left),
            ],
        )
        .properties(height=280, background="#0D0D0D")
    )


def _gap_text(analysis: Analysis, lang: str) -> str:
    if analysis.truncated:
        return t(lang, "gap_truncated")
    gap = analysis.optimality_gap_pct
    if analysis.milp_failed:
        return t(lang, "milp_failed")
    if gap is None:
        return t(lang, "gap_unknown")
    if gap > 0:
        return t(lang, "gap_some", gap=gap)
    optimum = round(analysis.milp_plan["total_cost"], 2)
    if analysis.total_cost > optimum:
        return t(lang, "gap_costlier", cost=analysis.total_cost, optimum=optimum)
    return t(lang, "gap_zero")


def render_strategies(analysis: Analysis, graph: nx.DiGraph, lang: str) -> None:
    with st.container(border=True, key="card_strategies"):
        st.subheader(t(lang, "compare_title"))
        st.caption(_gap_text(analysis, lang))
        rows = [
            {**row, "strategy": t(lang, f"strategy_{row['strategy']}")}
            for row in analysis.strategies()
        ]
        _table(rows, ["strategy", "paths_removed", "remaining_paths", "cuts", "total_cost"], lang)
        if analysis.milp_plan and analysis.milp_plan["cut_edges"]:
            with st.expander(t(lang, "milp_edges")):
                edges = [{"edge": f"{u} -> {v}"} for u, v in analysis.milp_plan["cut_edges"]]
                _table(edges, ["edge"], lang)

    with st.container(border=True, key="card_chart"):
        st.subheader(t(lang, "chart_title"))
        # Drawn in this order, so ShadowCut stays visible where lines coincide
        plans = {
            "hits": analysis.hits_plan,
            "cheapest": analysis.cheapest_plan,
            "ml": analysis.ml_plan,
            "shadowcut": analysis.plan,
        }
        rows = []
        for name, plan in plans.items():
            left = [analysis.initial_count] + [r["remaining_paths_after_cut"] for r in plan]
            left += [left[-1]] * (analysis.max_cuts + 1 - len(left))
            label = t(lang, f"strategy_{name}")
            rows += [{"name": label, "cuts": i, "left": n} for i, n in enumerate(left)]
        # Altair instead of st.line_chart: that one zooms on scroll and shows negative counts
        st.altair_chart(_paths_left_chart(rows, lang), width="stretch")

    with st.container(border=True, key="card_benchmark"):
        st.subheader(t(lang, "bench_title"))
        st.caption(t(lang, "bench_caption"))
        if st.button(t(lang, "bench_run"), key="bench_run"):
            with st.spinner(t(lang, "bench_running")):
                st.session_state["benchmark"] = (
                    analysis.max_cuts,
                    run_benchmark(
                        steps=analysis.max_cuts,
                        include_ml=True,
                        include_exact=True,
                        # The horizon of the analysis itself, or "optimum" means short paths only
                        max_steps=hardener.MAX_PATH_LENGTH,
                    ),
                )
        cuts, bench = st.session_state.get("benchmark", (None, []))
        if cuts == analysis.max_cuts:
            names = BENCHMARK_STRATEGIES
            if any(r["truncated"] for r in bench):
                st.warning(t(lang, "gap_truncated"))
            if any(r["exact_failed"] for r in bench):
                st.warning(t(lang, "milp_failed"))
            _table(
                [{**r, "strategy": t(lang, f"strategy_{names[r['strategy']]}")} for r in bench],
                [
                    "strategy",
                    "path_reduction_pct",
                    "avg_remaining_paths",
                    "avg_total_cost",
                    "avg_optimality_gap_pct",
                    "avg_runtime_ms",
                ],
                lang,
            )

    with st.expander(t(lang, "features_title")):
        _table(
            compute_node_risk_features(graph),
            ["node", "role", "in_degree", "out_degree", "betweenness", "structural_risk_score"],
            lang,
        )
