"""Incident detail page: timeline, MITRE ATT&CK tags, confidence, uncertainty, and FP feedback."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from app.shared import get_audit, get_store
from soc.feedback import record_fp_feedback

st.title("Incident Detail")

store = get_store()
audit = get_audit()
incidents = store.get_incidents()

if not incidents:
    st.info("No incidents available. Run the pipeline from the sidebar first.")
    st.stop()

inc_ids = [inc.id for inc in incidents]
default_id = st.session_state.get("selected_incident_id", inc_ids[0])
default_idx = inc_ids.index(default_id) if default_id in inc_ids else 0
selected_id = st.selectbox("Incident", inc_ids, index=default_idx)

incident = next(inc for inc in incidents if inc.id == selected_id)
verdict = store.get_verdict(incident.id)
all_alerts = {a.id: a for a in store.get_alerts()}
inc_alerts = [all_alerts[aid] for aid in incident.alert_ids if aid in all_alerts]

col1, col2, col3 = st.columns(3)
col1.metric("Status", incident.status)
col2.metric("Alerts", len(inc_alerts))
col3.metric("Confidence", f"{verdict.confidence:.2f}" if verdict else "N/A")

if verdict:
    st.subheader("Triage Verdict")
    st.write(verdict.summary)
    st.markdown("**MITRE ATT&CK Techniques:** " + (", ".join(f"`{t}`" for t in verdict.attack_techniques) or "None"))

    if verdict.uncertainty:
        st.warning("Uncertainty Flags:\n" + "\n".join(f"- {u}" for u in verdict.uncertainty))

    if verdict.recommended_actions:
        st.subheader("Recommended Actions")
        st.dataframe(
            pd.DataFrame([a.model_dump() for a in verdict.recommended_actions]),
            use_container_width=True,
            hide_index=True,
        )

st.subheader("Alert Timeline")
timeline_rows = [
    {
        "Timestamp (UTC)": a.ts.isoformat(),
        "Alert ID": a.id,
        "Detector": a.detector,
        "Rule ID": a.rule_id,
        "Severity": a.severity,
        "Entities": ", ".join(a.entities),
    }
    for a in sorted(inc_alerts, key=lambda x: x.ts)
]
st.dataframe(pd.DataFrame(timeline_rows), use_container_width=True, hide_index=True)

st.subheader("Analyst Feedback")
rule_choices = sorted({a.rule_id for a in inc_alerts})
if rule_choices:
    fp_rule = st.selectbox("Rule to mark as False Positive", rule_choices)
    fp_note = st.text_input("Reason / Note", value="Benign enterprise activity")
    if st.button("Mark False Positive"):
        record_fp_feedback(
            store=store,
            audit=audit,
            incident_id=incident.id,
            rule_id=fp_rule,
            note=fp_note,
            ts=incident.last_ts,
        )
        st.success(f"Recorded false-positive feedback for `{fp_rule}` on `{incident.id}`.")

