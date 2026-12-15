"""Operational and evaluation metrics page."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from app.shared import REPO_ROOT, get_store

st.title("Metrics")

store = get_store()
alerts = store.get_alerts()
incidents = store.get_incidents()
actions = store.get_actions()
feedback = store.get_feedback()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Alert Volume", len(alerts))
c2.metric("Incidents", len(incidents))
c3.metric("Executed Actions", sum(1 for a in actions if a["status"] == "executed"))
c4.metric("FP Feedback Items", len(feedback))

st.subheader("Actions by Status")
if actions:
    status_counts = pd.DataFrame(actions)["status"].value_counts().reset_index()
    status_counts.columns = ["status", "count"]
    st.dataframe(status_counts, use_container_width=True, hide_index=True)

summary_path = REPO_ROOT / "eval" / "results" / "summary.json"
if summary_path.exists():
    st.subheader("Multi-Seed Evaluation Summary")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    st.json(summary)
else:
    st.caption("Run Phase 9 evaluation (`python scripts/run_eval.py`) to populate benchmark comparison tables here.")

