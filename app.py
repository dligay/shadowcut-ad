import json

import pandas as pd
import streamlit as st
from src.ml_ranker import find_edges_ml_ranked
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
from src.visualizer import render_ad_graph_figure

st.set_page_config(page_title="ShadowCut-AD", layout="wide")
st.title("ShadowCut-AD — оптимизация защиты графа Active Directory")
st.caption(
    "Интерактивный стенд анализа путей эскалации привилегий, стоимости ремедиации и графовых признаков"
)

st.sidebar.header("Параметры графа и алгоритма")
mode = st.sidebar.radio(
    "Источник графа",
    [
        "Синтетический граф AD",
        "Загрузить JSON BloodHound",
        "Ручной тестовый граф",
    ],
    key="graph_mode_radio",
)

target_node = "DOMAIN_ADMINS"

if mode == "Синтетический граф AD":
    num_users = st.sidebar.slider(
        "Пользователи (users)", 10, 80, 25, key="users_slider"
    )
    num_groups = st.sidebar.slider(
        "Группы (groups)", 2, 15, 5, key="groups_slider"
    )
    num_computers = st.sidebar.slider(
        "Серверы (computers)", 3, 25, 8, key="computers_slider"
    )
    extra_edges = st.sidebar.slider(
        "Доп. связи (extra_edges)", 0, 50, 15, key="edges_slider"
    )
    seed = st.sidebar.number_input(
        "Seed (воспроизводимость)", value=42, step=1, key="seed_input"
    )
    num_owned = st.sidebar.slider(
        "Скомпрометированные узлы (owned)", 0, 10, 2, key="num_owned_slider"
    )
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
        "Выбери JSON-файл выгрузки BloodHound",
        type=["json"],
        key="bh_json_uploader",
    )
    target_input = st.sidebar.text_input(
        "Целевой узел (target)", value="DOMAIN_ADMINS", key="bh_target_input"
    )
    if target_input.strip():
        target_node = target_input.strip()

    if uploaded_file is not None:
        try:
            raw_data = parse_uploaded_json_bytes(uploaded_file.getvalue())
            graph = load_bloodhound_json(raw_data, target_label=target_node)
        except Exception as exc:
            st.error(f"Ошибка чтения JSON: {exc}")
            graph = build_sample_ad_graph()
    else:
        st.info("Загрузи JSON-файл BloodHound слева. Пока показан пример графа.")
        graph = build_sample_ad_graph()
else:
    graph = build_sample_ad_graph()

candidate_sources = sorted(n for n in graph.nodes() if n != target_node)
detected_owned = [n for n in get_owned_nodes(graph, target_label=target_node) if n in candidate_sources]
selected_owned = st.sidebar.multiselect(
    "Compromised / Owned Entry Nodes",
    options=candidate_sources,
    default=detected_owned,
    key="owned_nodes_multiselect",
)
active_sources = selected_owned if selected_owned else None

steps = st.sidebar.slider(
    "Максимум шагов защиты", 1, 10, 4, key="steps_slider"
)
use_budget = st.sidebar.checkbox(
    "Ограничить бюджет ремедиации", value=False, key="use_budget_cb"
)
max_budget = st.sidebar.slider(
    "Бюджет (cost)", 1.0, 30.0, 8.0, step=0.5, key="max_budget_slider"
)

# --- Расчёты по трём стратегиям ---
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

# --- Карточки метрик ---
col1, col2, col3, col4 = st.columns(4)
col1.metric("Узлов в графе", graph.number_of_nodes())
col2.metric("Рёбер (прав/связей)", graph.number_of_edges())
path_metric_label = (
    f"Путей от owned ({len(selected_owned)}) до {target_node}"
    if selected_owned
    else f"Путей до {target_node}"
)
col3.metric(path_metric_label, initial_count)
col4.metric(
    "Cost (ShadowCut / Hits / Cheapest)",
    f"{weighted_cost} / {unweighted_cost} / {cheapest_cost}",
)

# --- План защиты + экспорт ---
st.subheader("План закрытия путей атаки (ShadowCut: hits / cost)")
if weighted_plan:
    df_plan = pd.DataFrame(weighted_plan)
    st.dataframe(df_plan, use_container_width=True)

    exp_col1, exp_col2 = st.columns(2)
    exp_col1.download_button(
        label="Скачать план (CSV)",
        data=df_plan.to_csv(index=False).encode("utf-8"),
        file_name="shadowcut_plan.csv",
        mime="text/csv",
        key="dl_csv_btn",
    )
    exp_col2.download_button(
        label="Скачать отчёт (JSON)",
        data=json.dumps(
            {
                "target": target_node,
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
            "Шаг": list(range(steps + 1)),
            "ShadowCut (hits/cost)": _series_for_plan(weighted_plan),
            "Baseline Hits (only hits)": _series_for_plan(unweighted_plan),
            "Baseline Cheapest (min cost)": _series_for_plan(cheapest_plan),
        }
    ).set_index("Шаг")

    st.subheader("Сравнение стратегий: остаток путей атаки по шагам")
    st.line_chart(compare_df)
else:
    st.info(f"Путей до {target_node} не найдено.")

# --- План в рамках бюджета ---
if use_budget:
    st.subheader(f"План в рамках бюджета (max_budget = {max_budget})")
    budget_plan = find_best_edges_within_budget(
        graph,
        target=target_node,
        max_budget=max_budget,
        max_steps=steps,
        sources=active_sources,
    )
    if budget_plan:
        st.dataframe(pd.DataFrame(budget_plan), use_container_width=True)
    else:
        st.info("В рамках указанного бюджета не удалось применить ни один шаг.")

# --- Визуализация графа ---
st.subheader("Визуализация графа и рекомендуемых разрывов")
cut_labels = [item["edge"] for item in weighted_plan]
fig = render_ad_graph_figure(
    graph,
    target_node=target_node,
    cut_edges_labels=cut_labels,
    owned_nodes=selected_owned,
)
st.pyplot(fig, use_container_width=True)

# --- Бенчмарк по серии сидов ---
with st.expander("Бенчмарк стратегий по серии сидов (средние метрики)"):
    bench_rows = run_benchmark(steps=steps)
    st.dataframe(pd.DataFrame(bench_rows), use_container_width=True)

# --- Графовые признаки узлов (база под ML) ---
with st.expander("Графовые признаки узлов (структурный риск / база под ML)"):
    features_df = pd.DataFrame(compute_node_risk_features(graph))
    st.dataframe(features_df, use_container_width=True)

# --- Список путей атаки ---
with st.expander(f"Показать найденные пути атаки (всего: {initial_count})"):
    for idx, p in enumerate(initial_paths[:30], start=1):
        st.write(f"{idx}. " + " -> ".join(p))
    if initial_count > 30:
        st.caption(f"Показаны первые 30 путей из {initial_count}.")