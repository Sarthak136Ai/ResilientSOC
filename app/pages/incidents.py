"""Incidents list page."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from app.shared import get_store

st.title("Incidents")

store = get_store()
incidents = store.get_incidents()

if not incidents:
    st.info("No incidents in store yet. Use the sidebar 'Run Pipeline' button to ingest and triage a scenario.")
    st.stop()

rows = []
for inc in incidents:
    verdict = store.get_verdict(inc.id)
    rows.append({
        "ID": inc.id,
        "Status": inc.status,
        "First Seen (UTC)": inc.first_ts.isoformat(),
        "Last Seen (UTC)": inc.last_ts.isoformat(),
        "Alerts": len(inc.alert_ids),
        "Confidence": verdict.confidence if verdict else None,
        "ATT&CK": ", ".join(verdict.attack_techniques) if verdict else "",
        "Entities": ", ".join(inc.entities[:5]),
    })

df = pd.DataFrame(rows)
st.dataframe(df, use_container_width=True, hide_index=True)

selected = st.selectbox("Select Incident for Detail View", [inc.id for inc in incidents])
if selected:
    st.session_state["selected_incident_id"] = selected
    st.caption(f"Selected `{selected}` — switch to **Incident Detail** in the sidebar to inspect timeline and verdicts.")

