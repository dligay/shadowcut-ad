"""Streamlit entry point. Inputs live in src/ui/sidebar.py, output in src/ui/views.py."""

import pickle

import networkx as nx
import streamlit as st

from src import hardener, service
from src.i18n import t
from src.ui import views
from src.ui.sidebar import current_lang, render_sidebar
from src.ui.theme import apply_theme


@st.cache_data(max_entries=4, show_spinner=False, hash_funcs={nx.DiGraph: pickle.dumps})
def _analyze(graph, target, sources, max_cuts, max_budget, limits):
    """On a large graph the solvers take seconds, and every click reruns this script."""
    return service.analyze(
        graph, target=target, sources=sources, max_cuts=max_cuts, max_budget=max_budget
    )


st.set_page_config(page_title="ShadowCut-AD", layout="wide", initial_sidebar_state="expanded")
apply_theme()

lang = current_lang()
settings = render_sidebar(lang)
views.render_header(settings, lang)

if settings.data.graph is None:
    views.render_no_data(settings, lang)
    st.stop()

analysis = _analyze(
    settings.data.graph,
    settings.target,
    settings.owned,
    settings.max_cuts,
    settings.max_budget,
    limits=(service.MAX_EXACT_PATHS, hardener.MAX_PATHS),
)
if not analysis.initial_paths:
    if analysis.truncated:  # nothing found within the limits is not the same as no paths
        st.warning(t(lang, "truncated"))
        st.stop()
    st.info(t(lang, "no_paths"))
    st.stop()

views.render_kpis(analysis, lang)
threats, remediation, strategies = st.tabs(
    [t(lang, "tab_threats"), t(lang, "tab_remediation"), t(lang, "tab_strategies")]
)
with threats:
    views.render_threats(analysis, lang)
with remediation:
    views.render_remediation(analysis, settings.data.graph, settings.source != "file", lang)
with strategies:
    views.render_strategies(analysis, settings.data.graph, lang)
