"""Fine-tuning on top of .streamlit/config.toml, which holds the actual colors."""

import streamlit as st

_CSS = """
<style>
.block-container { padding-top: 4rem; padding-bottom: 3rem; max-width: 1280px; }
h1 { font-size: 1.6rem !important; padding: 0 !important; }
h3 { font-size: 1.05rem !important; padding: 0 0 0.25rem !important; }
[data-testid="stMetric"] { background: #0D0D0D; }
[data-testid="stMetricValue"] { font-size: 1.6rem; }
[class*="st-key-card_"] { background: #0D0D0D; }
[data-testid="stSidebar"] [data-testid="stButtonGroup"] button { padding: 0 0.4rem !important; }
[class*="st-key-kpi_alert"] [data-testid="stMetric"] { border-color: #DC2626; }
[class*="st-key-kpi_alert"] [data-testid="stMetricValue"] { color: #EF4444; }
</style>
"""


def apply_theme() -> None:
    st.html(_CSS)
