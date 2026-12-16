import io
import json

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from src.benchmark import compute_optimality_gap_pct, run_benchmark
from src.bh_loader import (
    get_owned_nodes,
    load_bloodhound_json,
    parse_uploaded_json_bytes,
)
from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    build_sample_ad_graph,
    compute_node_risk_features,
    find_best_edges_to_cut,
    find_best_edges_within_budget,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    find_optimal_milp_cuts,
    get_all_simple_paths_to_target,
)
from src.ml_ranker import find_edges_ml_ranked
from src.remediation_gen import SCRIPT_ENCODING, generate_remediation_scripts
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

# --- Header ---
st.title("ShadowCut-AD")
st.caption(
    "Active Directory privilege-escalation workbench for cost-optimal edge cuts, "
    "exact MILP baselines, multi-source owned entry tracking, and safe PowerShell remediation."
)

# --- Sidebar Controls ---
with st.sidebar:
    st.header("Workbench Controls")

    with st.expander("Graph Source", expanded=True):
        mode = st.radio(
            "Dataset",
            [
                "Synthetic AD Graph",
                "Upload BloodHound JSON",
                "Built-in Sample Graph",
            ],
            key="graph_mode_radio",
        )

        target_node = "DOMAIN_ADMINS"

        if mode == "Synthetic AD Graph":
            num_users = st.slider("Users", 10, 80, 25, key="users_slider")
            num_groups = st.slider("Groups", 2, 15, 5, key="groups_slider")
            num_computers = st.slider("Computers", 3, 25, 8, key="computers_slider")
            extra_edges = st.slider("Extra Edges", 0, 50, 15, key="edges_slider")
            seed = st.number_input("Seed", value=42, step=1, key="seed_input")
            num_owned = st.slider(
                "Owned Entry Nodes", 0, 10, 2, key="num_owned_slider"
            )
            graph = generate_synthetic_ad_graph(
                num_users=num_users,
                num_groups=num_groups,
                num_computers=num_computers,
                extra_edges=extra_edges,
                seed=int(seed),
                num_owned=num_owned,
            )
        elif mode == "Upload BloodHound JSON":
            uploaded_file = st.file_uploader(
                "BloodHound JSON Export",
                type=["json"],
                key="bh_json_uploader",
            )
            target_input = st.text_input(
                "Target Node", value="DOMAIN_ADMINS", key="bh_target_input"
            )
            if target_input.strip():
                target_node = target_input.strip()

            if uploaded_file is not None:
                try:
                    raw_data = parse_uploaded_json_bytes(uploaded_file.getvalue())
                    graph = load_bloodhound_json(raw_data, target_label=target_node)
                except Exception as exc:
                    st.error(f"Failed to parse JSON: {exc}")
                    graph = build_sample_ad_graph()
            else:
                st.info("Upload a BloodHound JSON file above. Showing sample graph.")
                graph = build_sample_ad_graph()
        else:
            graph = build_sample_ad_graph()

    with st.expander("Compromised Entry Points", expanded=True):
        candidate_sources = sorted(n for n in graph.nodes() if n != target_node)
        detected_owned = [
            n
            for n in get_owned_nodes(graph, target_label=target_node)
            if n in candidate_sources
        ]
        selected_owned = st.multiselect(
            "Compromised / Owned Entry Nodes",
            options=candidate_sources,
            default=detected_owned,
            key="owned_nodes_multiselect",
            help="Restrict path enumeration and edge cuts to paths originating from owned nodes.",
        )
        active_sources = selected_owned if selected_owned else None

    with st.expander("Optimization Parameters", expanded=True):
        steps = st.slider("Max Cut Steps", 1, 10, 4, key="steps_slider")
        use_budget = st.checkbox("Enforce Budget Cap", value=False, key="use_budget_cb")
        max_budget = st.slider(
            "Max Remediation Cost",
            1.0,
            30.0,
            8.0,
            step=0.5,
            key="max_budget_slider",
            disabled=not use_budget,
        )

# --- Strategy Computations ---
initial_paths = get_all_simple_paths_to_target(
    graph, target_node, sources=active_sources
)
initial_count = len(initial_paths)

weighted_plan = find_best_edges_to_cut(
    graph, target=target_node, steps=steps, sources=active_sources
)
unweighted_plan = find_edges_greedy_unweighted(
    graph, target=target_node, max_steps=steps, sources=active_sources
)
cheapest_plan = find_edges_cheapest_first(
    graph, target=target_node, max_steps=steps, sources=active_sources
)
milp_plan = find_optimal_milp_cuts(
    graph,
    target=target_node,
    max_budget=max_budget if use_budget else None,
    max_steps=steps,
    sources=active_sources,
)

remaining_count = (
    weighted_plan[-1]["remaining_paths_after_cut"] if weighted_plan else initial_count
)
paths_removed = max(0, initial_count - remaining_count)
total_cost = round(sum(item["cost"] for item in weighted_plan), 2)
efficiency = round(paths_removed / total_cost, 2) if total_cost > 0 else 0.0

milp_info = milp_plan if isinstance(milp_plan, dict) else {}
milp_remaining = int(milp_info.get("paths_after", initial_count))
milp_removed = int(milp_info.get("paths_cut", max(0, initial_count - milp_remaining)))
milp_cost = round(float(milp_info.get("total_cost", 0.0)), 2)
optimality_gap_pct = compute_optimality_gap_pct(milp_removed, paths_removed)

# --- KPI Metric Cards ---
k1, k2, k3, k4, k5 = st.columns(5, gap="medium")
k1.metric("Attack Paths", initial_count)
k2.metric(
    "Remaining",
    remaining_count,
    delta=f"-{paths_removed} severed" if paths_removed else None,
    delta_color="off",
)
k3.metric("Cut Edges", len(weighted_plan))
k4.metric("Total Cost", total_cost)
k5.metric("Cost Efficiency", f"{efficiency}/cost")

st.write("")

# --- Focused Workspace Tabs ---
tab_topology, tab_benchmark, tab_scripts = st.tabs(
    [
        "Topology & Cut Graph",
        "Strategy Benchmark & ML Ranking",
        "AD Remediation & Rollback Scripts",
    ]
)

with tab_topology:
    scope_label = (
        f"Owned Scope ({len(selected_owned)} node(s))"
        if selected_owned
        else "All Graph Nodes"
    )
    remaining_cls = "meta-accent" if remaining_count > 0 else ""
    st.markdown(
        f"""
        <div class="meta-strip">
            <span>Target: <strong>{target_node}</strong></span>
            <span>Scope: <strong>{scope_label}</strong></span>
            <span>Status: <span class="{remaining_cls}">{remaining_count} Remaining Path(s) After {len(weighted_plan)} Cut(s)</span></span>
            <span>MILP Gap: <strong>{optimality_gap_pct:.2f}%</strong></span>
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

    st.subheader("Recommended Edge Cuts (ShadowCut: hits / cost)")
    if weighted_plan:
        df_plan = pd.DataFrame(weighted_plan)
        st.dataframe(df_plan, width="stretch", hide_index=True)
    else:
        st.info(f"No attack paths found to {target_node} for the current selection.")

    if use_budget:
        st.subheader(f"Budget-Constrained Plan (Max Cost = {max_budget})")
        budget_plan = find_best_edges_within_budget(
            graph,
            target=target_node,
            max_budget=max_budget,
            max_steps=steps,
            sources=active_sources,
        )
        if budget_plan:
            st.dataframe(pd.DataFrame(budget_plan), width="stretch", hide_index=True)
        else:
            st.info("No steps fit within the configured budget.")

    with st.expander(f"Active Attack Paths ({initial_count})"):
        if initial_paths:
            for idx, p in enumerate(initial_paths[:30], start=1):
                st.write(f"{idx}. " + " -> ".join(p))
            if initial_count > 30:
                st.caption(f"Showing first 30 of {initial_count} paths.")
        else:
            st.info("No active paths to display.")

with tab_benchmark:
    st.subheader("Remaining Attack Paths by Step")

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

    compare_df = pd.DataFrame(
        {
            "Step": list(range(steps + 1)),
            "ShadowCut (hits/cost)": _series_for_plan(weighted_plan),
            "Baseline Hits": _series_for_plan(unweighted_plan),
            "Baseline Cheapest": _series_for_plan(cheapest_plan),
            "Exact MILP (Optimum)": _series_for_milp(milp_plan),
        }
    ).set_index("Step")
    st.line_chart(compare_df)

    st.caption(
        f"Exact MILP severed {milp_removed}/{initial_count} paths (cost={milp_cost}) | "
        f"ShadowCut optimality gap on current graph: {optimality_gap_pct:.2f}%"
    )

    milp_edges = milp_info.get("cut_edges", [])
    if milp_edges:
        with st.expander("Exact MILP Optimal Edge Cuts", expanded=False):
            st.dataframe(
                pd.DataFrame([{"edge": f"{u} -> {v}"} for u, v in milp_edges]),
                width="stretch",
                hide_index=True,
            )

    st.subheader("Multi-Seed Strategy Benchmark")
    bench_rows = run_benchmark(steps=steps, include_ml=True, include_exact=True)
    st.dataframe(pd.DataFrame(bench_rows), width="stretch", hide_index=True)

    st.subheader("Surrogate Edge Risk Ranking (RandomForest)")
    ml_plan = find_edges_ml_ranked(
        graph, target=target_node, steps=steps, sources=active_sources
    )
    if ml_plan:
        st.dataframe(pd.DataFrame(ml_plan), width="stretch", hide_index=True)
    else:
        st.info("No candidate edges available for surrogate ranking.")

    with st.expander("Node Structural Risk Features"):
        features_df = pd.DataFrame(compute_node_risk_features(graph))
        st.dataframe(features_df, width="stretch", hide_index=True)

with tab_scripts:
    st.subheader("Exportable Reports & Safe PowerShell Scripts")
    st.caption(
        "All mutating PowerShell cmdlets default to `-WhatIf` dry-run mode. "
        "Review and back up AD ACLs before applying."
    )

    scripts = generate_remediation_scripts(weighted_plan, target=target_node)
    df_export = pd.DataFrame(weighted_plan)
    report_payload = json.dumps(
        {
            "target": target_node,
            "owned_sources": selected_owned,
            "initial_paths": initial_count,
            "remaining_paths": remaining_count,
            "total_cost_shadowcut": total_cost,
            "cost_efficiency": efficiency,
            "exact_milp_removed": milp_removed,
            "exact_milp_cost": milp_cost,
            "shadowcut_optimality_gap_pct": optimality_gap_pct,
            "plan": weighted_plan,
            "milp_plan": milp_plan,
        },
        indent=2,
        ensure_ascii=False,
    ).encode("utf-8")

    dl1, dl2, dl3, dl4 = st.columns(4)
    dl1.download_button(
        label="Download remediate.ps1",
        data=scripts["remediate.ps1"].encode(SCRIPT_ENCODING),
        file_name="remediate.ps1",
        mime="text/plain",
        key="dl_remediate_ps1",
        width="stretch",
    )
    dl2.download_button(
        label="Download rollback.ps1",
        data=scripts["rollback.ps1"].encode(SCRIPT_ENCODING),
        file_name="rollback.ps1",
        mime="text/plain",
        key="dl_rollback_ps1",
        width="stretch",
    )
    dl3.download_button(
        label="Download Plan (CSV)",
        data=df_export.to_csv(index=False).encode("utf-8"),
        file_name="shadowcut_plan.csv",
        mime="text/csv",
        key="dl_csv_btn",
        width="stretch",
    )
    dl4.download_button(
        label="Download Report (JSON)",
        data=report_payload,
        file_name="shadowcut_report.json",
        mime="application/json",
        key="dl_json_btn",
        width="stretch",
    )

    with st.expander("Preview remediate.ps1", expanded=False):
        st.code(scripts["remediate.ps1"], language="powershell")

    with st.expander("Preview rollback.ps1", expanded=False):
        st.code(scripts["rollback.ps1"], language="powershell")