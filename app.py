import pandas as pd
import streamlit as st

from src.generator import generate_synthetic_ad_graph
from src.hardener import (
    build_sample_ad_graph,
    find_best_edges_to_cut,
    find_edges_greedy_unweighted,
    get_all_simple_paths_to_target,
)

st.set_page_config(page_title="ShadowCut-AD", layout="wide")
st.title("ShadowCut-AD — оптимизация защиты графа Active Directory")
st.caption("Интерактивный стенд анализа путей эскалации привилегий и стоимости ремедиации")

# --- Боковая панель с настройками ---
st.sidebar.header("Параметры графа и алгоритма")
mode = st.sidebar.radio(
    "Источник графа",
    ["Синтетический граф AD", "Ручной тестовый граф"],
)

if mode == "Синтетический граф AD":
    num_users = st.sidebar.slider("Пользователи (users)", 10, 80, 25)
    num_groups = st.sidebar.slider("Группы (groups)", 2, 15, 5)
    num_computers = st.sidebar.slider("Серверы (computers)", 3, 25, 8)
    extra_edges = st.sidebar.slider("Доп. связи (extra_edges)", 0, 50, 15)
    seed = st.sidebar.number_input("Seed (воспроизводимость)", value=42, step=1)
    graph = generate_synthetic_ad_graph(
        num_users=num_users,
        num_groups=num_groups,
        num_computers=num_computers,
        extra_edges=extra_edges,
        seed=int(seed),
    )
else:
    graph = build_sample_ad_graph()

steps = st.sidebar.slider("Максимум шагов защиты", 1, 10, 4)

# --- Расчёт метрик ---
initial_paths = get_all_simple_paths_to_target(graph, "DOMAIN_ADMINS")
initial_count = len(initial_paths)

weighted_plan = find_best_edges_to_cut(graph, target="DOMAIN_ADMINS", steps=steps)
unweighted_plan = find_edges_greedy_unweighted(
    graph, target="DOMAIN_ADMINS", max_steps=steps
)

weighted_cost = round(sum(item["cost"] for item in weighted_plan), 2)
unweighted_cost = round(sum(item["cost"] for item in unweighted_plan), 2)

# --- Верхние карточки метрик ---
col1, col2, col3, col4 = st.columns(4)
col1.metric("Узлов в графе", graph.number_of_nodes())
col2.metric("Рёбер (прав/связей)", graph.number_of_edges())
col3.metric("Путей до DOMAIN_ADMINS", initial_count)
col4.metric("Cost (Наш метод / Baseline)", f"{weighted_cost} / {unweighted_cost}")

# --- Таблица рекомендованных шагов ---
st.subheader("План закрытия путей атаки (Наш метод: hits / cost)")
if weighted_plan:
    df_plan = pd.DataFrame(weighted_plan)
    st.dataframe(df_plan, use_container_width=True)

    # График остатка путей по шагам
    chart_df = pd.DataFrame(
        {
            "Шаг": [0] + [x["step"] for x in weighted_plan],
            "Осталось путей": [initial_count]
            + [x["remaining_paths_after_cut"] for x in weighted_plan],
        }
    ).set_index("Шаг")
    st.subheader("Снижение количества путей атаки по шагам")
    st.line_chart(chart_df)
else:
    st.info("Путей до DOMAIN_ADMINS не найдено.")

# --- Примеры путей атаки ---
with st.expander(f"Показать найденные пути атаки (всего: {initial_count})"):
    for idx, p in enumerate(initial_paths[:30], start=1):
        st.write(f"{idx}. " + " -> ".join(p))
    if initial_count > 30:
        st.caption(f"Показаны первые 30 путей из {initial_count}.")