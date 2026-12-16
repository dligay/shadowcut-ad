import io
import json

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from src.benchmark import run_benchmark
from src.bh_loader import (
    get_owned_nodes,
    load_bloodhound_json,
    parse_uploaded_json_bytes,
)
from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    build_sample_ad_graph,
    compute_node_risk_features,
)
from src.i18n import t
from src.ml_ranker import find_edges_ml_ranked
from src.remediation_gen import SCRIPT_ENCODING, generate_remediation_scripts
from src.service import analyze
from src.visualizer import render_ad_graph_figure

st.set_page_config(
    page_title="ShadowCut-AD | Attack Path Hardening",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Minimalist black-and-red security workbench styling
st.markdown(
    """
    <style>
    .stApp {
        background-color: #060606;
        color: #F5F5F5;
    }
    .bg-code-watermark {
        position: fixed;
        inset: 0;
        display: flex;
        align-items: center;
        justify-content: center;
        pointer-events: none;
        user-select: none;
        z-index: 0;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 16rem;
        font-weight: 700;
        letter-spacing: -0.04em;
        color: rgba(245, 245, 245, 0.035);
    }
    .block-container {
        position: relative;
        z-index: 1;
        padding-top: 1.75rem;
        padding-bottom: 2rem;
    }
    section[data-testid="stSidebar"] {
        background-color: #0D0D0D;
        border-right: 1px solid #262626;
    }
    div[data-testid="stMetric"] {
        background-color: #0D0D0D;
        border: 1px solid #262626;
        border-radius: 2px;
        padding: 12px 16px;
        height: 98px;
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        overflow: hidden;
    }
    div[data-testid="stMetricLabel"] {
        color: #8E8E8E;
        font-size: 0.78rem;
        white-space: nowrap;
        text-overflow: ellipsis;
    }
    div[data-testid="stMetricValue"] {
        color: #F5F5F5;
        font-size: 1.35rem;
        font-weight: 600;
        line-height: 1.2;
    }
    div[data-testid="stMetricDelta"] {
        color: #EF4444;
        font-size: 0.74rem;
        line-height: 1.1;
        margin-top: 2px;
    }
    div[data-testid="stMetricDelta"] svg {
        display: none;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 6px;
        border-bottom: 1px solid #262626;
        margin-bottom: 0.75rem;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: transparent;
        color: #8E8E8E;
        border-radius: 2px 2px 0 0;
        padding: 8px 16px;
        font-weight: 500;
    }
    .stTabs [aria-selected="true"] {
        background-color: #0D0D0D;
        color: #F5F5F5;
        border-bottom: 2px solid #EF4444;
    }
    .stButton > button,
    .stDownloadButton > button {
        background-color: #0D0D0D;
        color: #F5F5F5;
        border: 1px solid #262626;
        border-radius: 2px;
    }
    .stButton > button:hover,
    .stDownloadButton > button:hover {
        border-color: #DC2626;
        color: #F5F5F5;
    }
    .meta-strip {
        display: flex;
        flex-wrap: wrap;
        gap: 16px;
        padding: 8px 12px;
        margin-bottom: 12px;
        background-color: #0D0D0D;
        border: 1px solid #262626;
        border-radius: 2px;
        font-size: 0.82rem;
        color: #8E8E8E;
    }
    .meta-strip strong {
        color: #F5F5F5;
        font-weight: 600;
    }
    .meta-strip .meta-accent {
        color: #EF4444;
        font-weight: 600;
    }
    </style>
    <div class="bg-code-watermark" aria-hidden="true">&lt;/&gt;</div>
    """,
    unsafe_allow_html=True,
)

RU_COLUMNS: dict[str, str] = {
    "step": "Шаг",
    "edge": "Ребро",
    "relation": "Связь",
    "cost": "Цена",
    "spent_total": "Потрачено всего",
    "paths_broken_now": "Разорвано путей",
    "efficiency_score": "Эффективность",
    "remaining_paths_after_cut": "Осталось путей",
    "node": "Узел",
    "role": "Роль",
    "in_degree": "Входящие",
    "out_degree": "Исходящие",
    "betweenness": "Посредничество",
    "structural_risk_score": "Индекс риска",
    "risk_score": "Оценка риска",
    "strategy": "Стратегия",
    "seed": "Seed",
    "initial_paths": "Исходно путей",
    "remaining_paths": "Осталось путей",
    "paths_cut": "Разорвано путей",
    "total_cost": "Суммарная цена",
    "optimality_gap_pct": "Зазор MILP (%)",
    "elapsed_ms": "Время (мс)",
    "rank": "Место",
    "paths_through_node": "Путей через узел",
    "path_share_pct": "Доля путей (%)",
    "remaining_paths_if_isolated": "Останется путей при изоляции",
}


def _localize_df(df: pd.DataFrame, lang: str) -> pd.DataFrame:
    if lang != "ru" or df.empty:
        return df
    return df.rename(columns={k: v for k, v in RU_COLUMNS.items() if k in df.columns})


# --- Sidebar Controls ---
with st.sidebar:
    lang = st.radio(
        "Language / Язык",
        options=["en", "ru"],
        format_func=lambda code: "English" if code == "en" else "Русский",
        horizontal=True,
        key="ui_lang_radio",
    )

    st.header(t(lang, "sidebar_header"))

    with st.expander(t(lang, "graph_source"), expanded=True):
        mode_labels = [
            t(lang, "mode_synthetic"),
            t(lang, "mode_bloodhound"),
            t(lang, "mode_sample"),
        ]
        mode_idx = st.radio(
            t(lang, "dataset"),
            options=[0, 1, 2],
            format_func=lambda i: mode_labels[i],
            key="graph_mode_radio",
        )

        target_node = "DOMAIN_ADMINS"

        if mode_idx == 0:
            num_users = st.slider(t(lang, "users"), 10, 80, 25, key="users_slider")
            num_groups = st.slider(t(lang, "groups"), 2, 15, 5, key="groups_slider")
            num_computers = st.slider(
                t(lang, "computers"), 3, 25, 8, key="computers_slider"
            )
            extra_edges = st.slider(
                t(lang, "extra_edges"), 0, 50, 15, key="edges_slider"
            )
            seed = st.number_input(t(lang, "seed"), value=42, step=1, key="seed_input")
            num_owned = st.slider(
                t(lang, "num_owned"), 0, 10, 2, key="num_owned_slider"
            )
            graph = generate_synthetic_ad_graph(
                num_users=num_users,
                num_groups=num_groups,
                num_computers=num_computers,
                extra_edges=extra_edges,
                seed=int(seed),
                num_owned=num_owned,
            )
        elif mode_idx == 1:
            uploaded_file = st.file_uploader(
                t(lang, "bh_upload"),
                type=["json"],
                key="bh_json_uploader",
            )
            target_input = st.text_input(
                t(lang, "target_node"), value="DOMAIN_ADMINS", key="bh_target_input"
            )
            if target_input.strip():
                target_node = target_input.strip()

            if uploaded_file is not None:
                try:
                    raw_data = parse_uploaded_json_bytes(uploaded_file.getvalue())
                    graph = load_bloodhound_json(raw_data, target_label=target_node)
                except Exception as exc:
                    st.error(t(lang, "bh_parse_err", exc=exc))
                    graph = build_sample_ad_graph()
            else:
                st.info(t(lang, "bh_hint"))
                graph = build_sample_ad_graph()
        else:
            graph = build_sample_ad_graph()

    with st.expander(t(lang, "owned_section"), expanded=True):
        candidate_sources = sorted(n for n in graph.nodes() if n != target_node)
        detected_owned = [
            n
            for n in get_owned_nodes(graph, target_label=target_node)
            if n in candidate_sources
        ]
        selected_owned = st.multiselect(
            t(lang, "owned_select"),
            options=candidate_sources,
            default=detected_owned,
            key="owned_nodes_multiselect",
            help=t(lang, "owned_help"),
        )
        active_sources = selected_owned if selected_owned else None

    with st.expander(t(lang, "opt_section"), expanded=True):
        steps = st.slider(t(lang, "max_steps"), 1, 10, 4, key="steps_slider")
        use_budget = st.checkbox(
            t(lang, "use_budget"), value=False, key="use_budget_cb"
        )
        max_budget = st.slider(
            t(lang, "max_budget"),
            1.0,
            30.0,
            8.0,
            step=0.5,
            key="max_budget_slider",
            disabled=not use_budget,
        )

# --- Header ---
st.title("ShadowCut-AD")
st.caption(t(lang, "subtitle"))

# --- Strategy Computations ---
analysis = analyze(
    graph,
    target=target_node,
    sources=active_sources,
    steps=steps,
    max_budget=max_budget if use_budget else None,
)
initial_paths = analysis.initial_paths
initial_count = analysis.initial_count
weighted_plan = analysis.weighted_plan
remaining_count = analysis.remaining_count
paths_removed = analysis.paths_removed

# --- KPI Metric Cards ---
k1, k2, k3, k4, k5 = st.columns(5, gap="medium")
k1.metric(t(lang, "kpi_paths"), initial_count)
k2.metric(
    t(lang, "kpi_remaining"),
    remaining_count,
    delta=t(lang, "kpi_severed", n=paths_removed) if paths_removed else None,
    delta_color="off",
)
k3.metric(t(lang, "kpi_cut_edges"), len(weighted_plan))
k4.metric(t(lang, "kpi_total_cost"), analysis.total_cost)
k5.metric(t(lang, "kpi_efficiency"), t(lang, "kpi_eff_unit", val=analysis.efficiency))

st.write("")

# --- Focused Workspace Tabs ---
tab_topology, tab_benchmark, tab_scripts = st.tabs(
    [
        t(lang, "tab_topology"),
        t(lang, "tab_benchmark"),
        t(lang, "tab_scripts"),
    ]
)

with tab_topology:
    scope_label = (
        t(lang, "scope_owned", n=len(selected_owned))
        if selected_owned
        else t(lang, "scope_all")
    )
    remaining_cls = "meta-accent" if remaining_count > 0 else ""
    st.markdown(
        f"""
        <div class="meta-strip">
            <span>{t(lang, "meta_target")}: <strong>{target_node}</strong></span>
            <span>{t(lang, "meta_scope")}: <strong>{scope_label}</strong></span>
            <span>{t(lang, "meta_status")}: <span class="{remaining_cls}">{t(lang, "meta_status_val", rem=remaining_count, cuts=len(weighted_plan))}</span></span>
            <span>{t(lang, "meta_milp_gap")}: <strong>{analysis.optimality_gap_pct:.2f}%</strong></span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    cut_labels = [item["edge"] for item in weighted_plan]
    fig = render_ad_graph_figure(
        graph,
        target_node=target_node,
        cut_edges_labels=cut_labels,
        owned_nodes=selected_owned,
    )
    buf = io.BytesIO()
    fig.savefig(
        buf,
        format="png",
        bbox_inches="tight",
        pad_inches=0.25,
        facecolor=fig.get_facecolor(),
        dpi=160,
    )
    plt.close(fig)
    st.image(buf, width="stretch")

    st.subheader(t(lang, "rec_cuts_title"))
    if weighted_plan:
        df_plan = _localize_df(pd.DataFrame(weighted_plan), lang)
        st.dataframe(df_plan, width="stretch", hide_index=True)
    else:
        st.info(t(lang, "no_paths_target", target=target_node))

    if use_budget:
        st.subheader(t(lang, "budget_plan_title", budget=max_budget))
        if analysis.budget_plan:
            st.dataframe(
                _localize_df(pd.DataFrame(analysis.budget_plan), lang),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info(t(lang, "no_budget_steps"))

    st.subheader(t(lang, "choke_title"))
    if analysis.choke_points:
        st.dataframe(
            _localize_df(pd.DataFrame(analysis.choke_points), lang),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info(t(lang, "no_choke_points"))

    with st.expander(t(lang, "active_paths_exp", n=initial_count)):
        if initial_paths:
            for idx, p in enumerate(initial_paths[:30], start=1):
                st.write(f"{idx}. " + " -> ".join(p))
            if initial_count > 30:
                st.caption(
                    t(lang, "showing_first_paths", shown=30, total=initial_count)
                )
        else:
            st.info(t(lang, "no_active_paths"))

with tab_benchmark:
    st.subheader(t(lang, "chart_title"))

    def _series_for_plan(plan_list: list[dict]) -> list[int]:
        if not plan_list:
            return [initial_count] * (steps + 1)
        vals = [initial_count] + [x["remaining_paths_after_cut"] for x in plan_list]
        while len(vals) < steps + 1:
            vals.append(vals[-1])
        return vals[: steps + 1]

    def _series_for_milp(milp_dict: dict) -> list[int]:
        if not isinstance(milp_dict, dict):
            return [initial_count] * (steps + 1)
        after = int(milp_dict.get("paths_after", initial_count))
        return [initial_count] + [after] * steps

    step_col = t(lang, "chart_step")
    compare_df = pd.DataFrame(
        {
            step_col: list(range(steps + 1)),
            t(lang, "series_shadowcut"): _series_for_plan(weighted_plan),
            t(lang, "series_hits"): _series_for_plan(analysis.unweighted_plan),
            t(lang, "series_cheapest"): _series_for_plan(analysis.cheapest_plan),
            t(lang, "series_milp"): _series_for_milp(analysis.milp_plan),
        }
    ).set_index(step_col)
    st.line_chart(compare_df)

    st.caption(
        t(
            lang,
            "milp_caption",
            removed=analysis.milp_removed,
            total=initial_count,
            cost=analysis.milp_cost,
            gap=analysis.optimality_gap_pct,
        )
    )

    milp_edges = analysis.milp_plan.get("cut_edges", [])
    if milp_edges:
        with st.expander(t(lang, "milp_edges_exp"), expanded=False):
            st.dataframe(
                _localize_df(
                    pd.DataFrame([{"edge": f"{u} -> {v}"} for u, v in milp_edges]),
                    lang,
                ),
                width="stretch",
                hide_index=True,
            )

    st.subheader(t(lang, "bench_title"))
    bench_rows = run_benchmark(steps=steps, include_ml=True, include_exact=True)
    st.dataframe(
        _localize_df(pd.DataFrame(bench_rows), lang),
        width="stretch",
        hide_index=True,
    )

    st.subheader(t(lang, "ml_title"))
    ml_plan = find_edges_ml_ranked(
        graph, target=target_node, steps=steps, sources=active_sources
    )
    if ml_plan:
        st.dataframe(
            _localize_df(pd.DataFrame(ml_plan), lang),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info(t(lang, "no_ml_candidates"))

    with st.expander(t(lang, "node_features_exp")):
        features_df = _localize_df(
            pd.DataFrame(compute_node_risk_features(graph)), lang
        )
        st.dataframe(features_df, width="stretch", hide_index=True)

with tab_scripts:
    st.subheader(t(lang, "scripts_title"))
    st.caption(t(lang, "scripts_caption"))

    scripts = generate_remediation_scripts(weighted_plan, target=target_node)
    df_export = pd.DataFrame(weighted_plan)
    report_payload = json.dumps(
        analysis.report(), indent=2, ensure_ascii=False
    ).encode("utf-8")

    dl1, dl2, dl3, dl4 = st.columns(4)
    dl1.download_button(
        label=t(lang, "dl_remediate"),
        data=scripts["remediate.ps1"].encode(SCRIPT_ENCODING),
        file_name="remediate.ps1",
        mime="text/plain",
        key="dl_remediate_ps1",
        width="stretch",
    )
    dl2.download_button(
        label=t(lang, "dl_rollback"),
        data=scripts["rollback.ps1"].encode(SCRIPT_ENCODING),
        file_name="rollback.ps1",
        mime="text/plain",
        key="dl_rollback_ps1",
        width="stretch",
    )
    dl3.download_button(
        label=t(lang, "dl_csv"),
        data=df_export.to_csv(index=False).encode("utf-8"),
        file_name="shadowcut_plan.csv",
        mime="text/csv",
        key="dl_csv_btn",
        width="stretch",
    )
    dl4.download_button(
        label=t(lang, "dl_json"),
        data=report_payload,
        file_name="shadowcut_report.json",
        mime="application/json",
        key="dl_json_btn",
        width="stretch",
    )

    with st.expander(t(lang, "preview_remediate"), expanded=False):
        st.code(scripts["remediate.ps1"], language="powershell")

    with st.expander(t(lang, "preview_rollback"), expanded=False):
        st.code(scripts["rollback.ps1"], language="powershell")