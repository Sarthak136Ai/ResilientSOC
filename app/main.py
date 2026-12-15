"""ResilientSOC Streamlit Dashboard Entry Point."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.shared import get_store, load_config
from soc.feedback import derive_tuning_from_feedback
from soc.ingest import load_events_from_parquet
from soc.pipeline import run_pipeline

st.set_page_config(page_title="ResilientSOC", layout="wide")


def render_sidebar() -> None:
    st.sidebar.title("ResilientSOC")
    st.sidebar.caption("AI-Assisted, Human-Governed SOC")

    cfg = load_config()
    scenario = st.sidebar.selectbox("Scenario Dataset", ["scenario_a", "scenario_b"])
    use_llm = st.sidebar.checkbox("Use Local Ollama LLM", value=False)
    apply_feedback = st.sidebar.checkbox("Apply Analyst FP Feedback", value=True)
    seed = st.sidebar.number_input("Seed", min_value=1, value=int(cfg["simulation"]["default_seed"]), step=1)

    if st.sidebar.button("Run Pipeline", type="primary"):
        parquet_path = REPO_ROOT / "data" / "generated" / f"{scenario}_events.parquet"
        if not parquet_path.exists():
            st.sidebar.error(f"Missing {parquet_path.name}. Run `python scripts/make_data.py --seed {seed}` first.")
            return
        events = load_events_from_parquet(parquet_path)
        suppressed = None
        contamination = None
        if apply_feedback:
            tuning = derive_tuning_from_feedback(
                get_store(),
                base_contamination=float(cfg["detection"]["anomaly_contamination"]),
            )
            suppressed = tuning.suppressed_rules
            contamination = tuning.anomaly_contamination

        result = run_pipeline(
            events=events,
            use_llm=use_llm,
            seed=int(seed),
            config_path=REPO_ROOT / "config.yaml",
            suppressed_rules=suppressed,
            anomaly_contamination=contamination,
        )
        st.session_state["connector_hub"] = result.connectors
        st.sidebar.success(f"Processed {len(result.incidents)} incidents, {len(result.actions)} actions.")


render_sidebar()

nav = st.navigation([
    st.Page("pages/incidents.py", title="Incidents"),
    st.Page("pages/incident_detail.py", title="Incident Detail"),
    st.Page("pages/approvals.py", title="Approvals"),
    st.Page("pages/metrics.py", title="Metrics"),
])
nav.run()

