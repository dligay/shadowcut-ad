"""Sidebar: the inputs in working order - data, target and entry points, limits."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

import networkx as nx
import streamlit as st

from src.bh_loader import get_owned_nodes
from src.generator import generate_synthetic_ad_graph
from src.hardener import build_sample_ad_graph
from src.i18n import t
from src.sharphound import UploadError, load_uploads

DEFAULT_TARGET = "DOMAIN_ADMINS"
MAX_UPLOAD_MB = 20
MAX_NODES = 20_000
MAX_EDGES = 100_000
# Zip archives, such as the one SharpHound writes
MAX_UNZIPPED_MB = 100
MAX_ZIP_MEMBERS = 100
MAX_ZIP_RATIO = 200


@dataclass(frozen=True)
class GraphData:
    graph: nx.DiGraph | None  # None: nothing to analyze yet
    data_id: str  # changes with the data, so target and entry points start afresh
    error: str | None = None  # why the file could not be parsed
    limit_error: str | None = None  # localized: the file or graph is too large


@dataclass(frozen=True)
class Settings:
    source: str  # "file", "synthetic" or "sample"
    data: GraphData
    target: str
    owned: list[str]
    max_cuts: int
    max_budget: float | None


def current_lang() -> str:
    default = "ru" if (st.context.locale or "").lower().startswith("ru") else "en"
    return st.session_state.setdefault("lang", default)


def choice(
    name: str, label: str, options: list[str], lang: str, fmt: Callable, disabled: bool = False
) -> str:
    """Segmented control that keeps its value when option labels change with the language.

    Disabled, it returns the first option and remembers the user's choice for later.
    """
    store = f"choice_{name}"
    value = st.segmented_control(
        label,
        options,
        default=options[0] if disabled else st.session_state.get(store, options[0]),
        format_func=fmt,
        required=True,
        key=f"{name}_{lang}_off" if disabled else f"{name}_{lang}",
        disabled=disabled,
        label_visibility="collapsed",
        width="stretch",
        wrap=False,
    )
    if not disabled:
        st.session_state[store] = value
    return value


def _load_file(lang: str) -> GraphData:
    uploaded = st.file_uploader(
        t(lang, "bh_upload"),
        type=["json", "zip"],
        accept_multiple_files=True,
        key="bh_json_uploader",
    )
    if not uploaded:
        return GraphData(None, "file-none")
    if sum(f.size for f in uploaded) > MAX_UPLOAD_MB * 1024 * 1024:
        message = t(lang, "upload_too_large", limit=MAX_UPLOAD_MB)
        return GraphData(None, "file-too-large", limit_error=message)
    files = [(f.name, f.getvalue()) for f in uploaded]
    digests = sorted(hashlib.sha256(raw).hexdigest() for _, raw in files)
    data_id = f"file-{hashlib.sha256(''.join(digests).encode()).hexdigest()[:16]}"
    try:
        graph = load_uploads(
            files,
            DEFAULT_TARGET,
            max_unzipped_bytes=MAX_UNZIPPED_MB * 1024 * 1024,
            max_members=MAX_ZIP_MEMBERS,
            max_ratio=MAX_ZIP_RATIO,
        )
    except UploadError as exc:
        message = {
            "zip_bad": t(lang, "zip_bad"),
            "zip_too_many": t(lang, "zip_too_many", limit=MAX_ZIP_MEMBERS),
            "zip_too_big": t(lang, "zip_too_big", limit=MAX_UNZIPPED_MB),
            "zip_ratio": t(lang, "zip_ratio", limit=MAX_ZIP_RATIO),
            "upload_no_json": t(lang, "upload_no_json"),
            "upload_mixed": t(lang, "upload_mixed"),
        }[exc.code]
        return GraphData(None, data_id, limit_error=message)
    except Exception as exc:  # any malformed export must end as a message, never as demo data
        return GraphData(None, data_id, error=f"{type(exc).__name__}: {exc}")
    nodes = graph.number_of_nodes()
    # Every right behind a link costs memory and script lines, so each one counts
    edges = sum(len(grants or [None]) for _, _, grants in graph.edges(data="grants"))
    if nodes > MAX_NODES or edges > MAX_EDGES:
        message = t(
            lang,
            "graph_too_large",
            nodes=nodes,
            edges=edges,
            max_nodes=MAX_NODES,
            max_edges=MAX_EDGES,
        )
        return GraphData(None, data_id, limit_error=message)
    return GraphData(graph, data_id)


def _generate(lang: str) -> GraphData:
    with st.expander(t(lang, "generator_params")):
        users = st.slider(t(lang, "users"), 10, 80, 25, key="users_slider")
        groups = st.slider(t(lang, "groups"), 2, 15, 5, key="groups_slider")
        computers = st.slider(t(lang, "computers"), 3, 25, 8, key="computers_slider")
        extra = st.slider(t(lang, "extra_edges"), 0, 50, 15, key="edges_slider")
        seed = int(
            st.number_input(
                t(lang, "seed"), value=42, step=1, key="seed_input", help=t(lang, "seed_help")
            )
        )
    graph = generate_synthetic_ad_graph(
        num_users=users,
        num_groups=groups,
        num_computers=computers,
        extra_edges=extra,
        seed=seed,
    )
    return GraphData(graph, f"synthetic-{users}-{groups}-{computers}-{extra}-{seed}")


def _section(number: int, title: str) -> None:
    st.markdown(f":red[**{number}**] &nbsp; **{title}**")


def render_sidebar(lang: str) -> Settings:
    target, owned = DEFAULT_TARGET, []
    with st.sidebar:
        with st.container(border=True, key="card_data"):
            _section(1, t(lang, "section_data"))
            source = choice(
                "source",
                t(lang, "section_data"),
                ["sample", "synthetic", "file"],
                lang,
                lambda s: t(lang, f"source_{s}"),
            )
            if source == "file":
                data = _load_file(lang)
            elif source == "synthetic":
                data = _generate(lang)
            else:
                data = GraphData(build_sample_ad_graph(), "sample")

        with st.container(border=True, key="card_scope"):
            _section(2, t(lang, "section_scope"))
            if data.graph is None:
                st.caption(t(lang, "scope_pending"))
            else:
                nodes = sorted(data.graph.nodes())
                target = st.selectbox(
                    t(lang, "target_node"),
                    nodes,
                    index=nodes.index(DEFAULT_TARGET),
                    key=f"target_{data.data_id}",
                )
                owned = st.multiselect(
                    t(lang, "owned_select"),
                    [n for n in nodes if n != target],
                    default=get_owned_nodes(data.graph, target_label=target),
                    key=f"owned_{data.data_id}_{target}",
                    placeholder=t(lang, "owned_placeholder"),
                    help=t(lang, "owned_help"),
                )

        with st.container(border=True, key="card_limits"):
            _section(3, t(lang, "section_limits"))
            max_cuts = st.slider(t(lang, "max_cuts"), 1, 10, 4, key="max_cuts_slider")
            max_budget = None
            if st.toggle(t(lang, "use_budget"), key="use_budget_toggle"):
                max_budget = st.slider(
                    t(lang, "max_budget"), 1.0, 30.0, 8.0, step=0.5, key="max_budget_slider"
                )

        st.segmented_control(
            "Language / Язык",
            ["en", "ru"],
            format_func={"en": "English", "ru": "Русский"}.get,
            required=True,
            key="lang",
            label_visibility="collapsed",
            width="stretch",
        )
    return Settings(source, data, target, owned, max_cuts, max_budget)
