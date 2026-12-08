import json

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
    find_best_edges_to_cut,
    find_best_edges_within_budget,
    find_edges_cheapest_first,
    find_edges_greedy_unweighted,
    get_all_simple_paths_to_target,
)
from src.remediation_gen import generate_remediation_scripts
from src.visualizer import render_ad_graph_figure

st.set_page_config(
    page_title="ShadowCut-AD",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Minimal, sleek dark-mode surface styling
st.markdown(
    """
    <style>
    .stApp {
        background-color: #0B0F17;
        color: #E5E7EB;
    }
    section[data-testid="stSidebar"] {
        background-color: #111827;
        border-right: 1px solid #1F2937;
    }
    div[data-testid="stMetric"] {
        background-color: #111827;
        border: 1px solid #1F2937;
        border-radius: 10px;
        padding: 14px 16px;
    }
    div[data-testid="stMetricLabel"] {
        color: #9CA3AF;
        font-size: 0.82rem;
    }
    div[data-testid="stMetricValue"] {
        color: #F9FAFB;
        font-size: 1.45rem;
        font-weight: 600;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        border-bottom: 1px solid #1F2937;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: transparent;
        color: #9CA3AF;
        border-radius: 6px 6px 0 0;
        padding: 8px 14px;
    }
    .stTabs [aria-selected="true"] {
        background-color: #111827;
        color: #F9FAFB;
        border-bottom: 2px solid #38BDF8;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("ShadowCut-AD")
st.caption(
    "Active Directory attack-path hardening workbench — cost-aware edge cuts, "
    "multi-source owned entry tracking, and safe PowerShell remediation."
)

# --- Sidebar Controls ---
st.sidebar.header("Graph & Hardening Controls")
mode = st.sidebar.radio(
    "Graph Source",
    [
        "Синтетический граф AD",
        "Загрузить JSON BloodHound",
        "Ручной тестовый граф",
    ],
    key="graph_mode_radio",
)

target_node = "DOMAIN_ADMINS"

if mode == "Синтетический граф AD":
    num_users = st.sidebar.slider("Users", 10, 80, 25, key="users_slider")
    num_groups = st.sidebar.slider("Groups", 2, 15, 5, key="groups_slider")
    num_computers = st.sidebar.slider("Computers", 3, 25, 8, key="computers_slider")
    extra_edges = st.sidebar.slider("Extra Edges", 0, 50, 15, key="edges_slider")
    seed = st.sidebar.number_input("Seed", value=42, step=1, key="seed_input")
    num_owned = st.sidebar.slider("Owned Entry Nodes", 0, 10, 2, key="num_owned_slider")
    graph = generate_synthetic_ad_graph(
        num_users=num_users,
        num_groups=num_groups,
        num_computers=num_computers,
        extra_edges=extra_edges,
        seed=int(seed),
        num_owned=num_owned,
    )
elif mode == "Загрузить JSON BloodHound":
    uploaded_file = st.sidebar.file_uploader(
        "Upload BloodHound JSON",
        type=["json"],
        key="bh_json_uploader",
    )
    target_input = st.sidebar.text_input(
        "Target Node", value="DOMAIN_ADMINS", key="bh_target_input"
    )
    if target_input.strip():
        target_node = target_input.strip()

    if uploaded_file is not None:
        try:
            raw_data = parse_uploaded_json_bytes(uploaded_file.getvalue())
            graph = load_bloodhound_json(raw_data, target_label=target_node)
        except Exception as exc:
            st.error(f"JSON parse error: {exc}")
            graph = build_sample_ad_graph()
    else:
        st.info("Upload a BloodHound JSON export in the sidebar. Showing sample graph.")
        graph = build_sample_ad_graph()
else:
    graph = build_sample_ad_graph()

st.sidebar.divider()
candidate_sources = sorted(n for n in graph.nodes() if n != target_node)
detected_owned = [
    n for n in get_owned_nodes(graph, target_label=target_node) if n in candidate_sources
]
selected_owned = st.sidebar.multiselect(
    "Compromised / Owned Entry Nodes",
    options=candidate_sources,
    default=detected_owned,
    key="owned_nodes_multiselect",
)
active_sources = selected_owned if selected_owned else None

steps = st.sidebar.slider("Max Hardening Steps", 1, 10, 4, key="steps_slider")
use_budget = st.sidebar.checkbox("Enable Budget Cap", value=False, key="use_budget_cb")
max_budget = st.sidebar.slider(
    "Max Remediation Budget", 1.0, 30.0, 8.0, step=0.5, key="max_budget_slider"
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

weighted_cost = round(sum(item["cost"] for item in weighted_plan), 2)
unweighted_cost = round(sum(item["cost"] for item in unweighted_plan), 2)
cheapest_cost = round(sum(item["cost"] for item in cheapest_plan), 2)

# --- Top Metric Cards ---
col1, col2, col3, col4 = st.columns(4)
col1.metric("Nodes", graph.number_of_nodes())
col2.metric("Edges", graph.number_of_edges())
path_metric_label = (
    f"Paths from Owned ({len(selected_owned)})"
    if selected_owned
    else f"Paths to {target_node}"
)
col3.metric(path_metric_label, initial_count)
col4.metric(
    "Cost (ShadowCut / Hits / Cheapest)",
    f"{weighted_cost} / {unweighted_cost} / {cheapest_cost}",
)

st.write("")

# --- Main Workspace Tabs ---
tab_plan, tab_graph, tab_ps, tab_bench, tab_paths = st.tabs(
    [
        "Remediation Plan",
        "Graph Topology",
        "PowerShell Scripts",
        "Benchmark & ML",
        f"Attack Paths ({initial_count})",
    ]
)

with tab_plan:
    st.subheader("Recommended Edge Cuts (ShadowCut: hits / cost)")
    if weighted_plan:
        df_plan = pd.DataFrame(weighted_plan)
        st.dataframe(df_plan, use_container_width=True, hide_index=True)

        exp_col1, exp_col2 = st.columns(2)
        exp_col1.download_button(
            label="Download Plan (CSV)",
            data=df_plan.to_csv(index=False).encode("utf-8"),
            file_name="shadowcut_plan.csv",
            mime="text/csv",
            key="dl_csv_btn",
            use_container_width=True,
        )
        exp_col2.download_button(
            label="Download Report (JSON)",
            data=json.dumps(
                {
                    "target": target_node,
                    "owned_sources": selected_owned,
                    "initial_paths": initial_count,
                    "total_cost_shadowcut": weighted_cost,
                    "plan": weighted_plan,
                },
                indent=2,
                ensure_ascii=False,
            ).encode("utf-8"),
            file_name="shadowcut_report.json",
            mime="application/json",
            key="dl_json_btn",
            use_container_width=True,
        )

        def _series_for_plan(plan_list: list[dict]) -> list[int]:
            if not plan_list:
                return [initial_count] * (steps + 1)
            vals = [initial_count] + [x["remaining_paths_after_cut"] for x in plan_list]
            while len(vals) < steps + 1:
                vals.append(vals[-1])
            return vals[: steps + 1]

        compare_df = pd.DataFrame(
            {
                "Step": list(range(steps + 1)),
                "ShadowCut (hits/cost)": _series_for_plan(weighted_plan),
                "Baseline Hits": _series_for_plan(unweighted_plan),
                "Baseline Cheapest": _series_for_plan(cheapest_plan),
            }
        ).set_index("Step")

        st.subheader("Remaining Attack Paths by Step")
        st.line_chart(compare_df)
    else:
        st.info(f"No attack paths found to {target_node} for the current selection.")

    if use_budget:
        st.subheader(f"Budget-Constrained Plan (max_budget = {max_budget})")
        budget_plan = find_best_edges_within_budget(
            graph,
            target=target_node,
            max_budget=max_budget,
            max_steps=steps,
            sources=active_sources,
        )
        if budget_plan:
            st.dataframe(pd.DataFrame(budget_plan), use_container_width=True, hide_index=True)
        else:
            st.info("No steps fit within the configured budget.")

with tab_graph:
    st.subheader("Active Directory Attack Graph & Recommended Cuts")
    cut_labels = [item["edge"] for item in weighted_plan]
    fig = render_ad_graph_figure(
        graph,
        target_node=target_node,
        cut_edges_labels=cut_labels,
        owned_nodes=selected_owned,
    )
    st.pyplot(fig, use_container_width=True)

with tab_ps:
    st.subheader("Reviewable PowerShell Remediation & Rollback Scripts")
    st.caption(
        "All mutating cmdlets default to `-WhatIf` dry-run mode. Review and back up AD ACLs before applying."
    )
    scripts = generate_remediation_scripts(weighted_plan, target=target_node)

    ps_col1, ps_col2 = st.columns(2)
    with ps_col1:
        st.markdown("**`remediate.ps1`**")
        st.download_button(
            label="Download remediate.ps1",
            data=scripts["remediate.ps1"].encode("utf-8"),
            file_name="remediate.ps1",
            mime="text/plain",
            key="dl_remediate_ps1",
            use_container_width=True,
        )
        st.code(scripts["remediate.ps1"], language="powershell")

    with ps_col2:
        st.markdown("**`rollback.ps1`**")
        st.download_button(
            label="Download rollback.ps1",
            data=scripts["rollback.ps1"].encode("utf-8"),
            file_name="rollback.ps1",
            mime="text/plain",
            key="dl_rollback_ps1",
            use_container_width=True,
        )
        st.code(scripts["rollback.ps1"], language="powershell")

with tab_bench:
    st.subheader("Multi-Seed Strategy Benchmark")
    bench_rows = run_benchmark(steps=steps)
    st.dataframe(pd.DataFrame(bench_rows), use_container_width=True, hide_index=True)

    st.subheader("Node Structural Risk Features (ML Foundation)")
    features_df = pd.DataFrame(compute_node_risk_features(graph))
    st.dataframe(features_df, use_container_width=True, hide_index=True)

with tab_paths:
    st.subheader(f"Active Attack Paths to {target_node}")
    if initial_paths:
        for idx, p in enumerate(initial_paths[:30], start=1):
            st.write(f"{idx}. " + " -> ".join(p))
        if initial_count > 30:
            st.caption(f"Showing first 30 of {initial_count} paths.")
    else:
        st.info("No active paths to display.")
