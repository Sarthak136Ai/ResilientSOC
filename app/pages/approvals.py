"""Human-in-the-loop action approvals page."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from app.shared import get_audit, get_connector_hub, get_store, load_config
from soc.models import Action
from soc.pipeline import approve_action

st.title("Action Approvals")

store = get_store()
audit = get_audit()
hub = get_connector_hub(st.session_state)
cfg = load_config()
delay_sec = int(cfg["simulation"]["approval_delay_seconds"])

pending_rows = store.get_actions(status="pending")
st.subheader(f"Pending High/Medium-Risk Actions ({len(pending_rows)})")

if not pending_rows:
    st.info("No pending actions awaiting human approval.")
else:
    for row in pending_rows:
        act = Action(
            id=row["id"],
            type=row["type"],
            target=row["target"],
            risk_level=row["risk_level"],
            status=row["status"],
            decided_by=row["decided_by"],
            reason=row["reason"],
            ts=row["ts"],
        )
        with st.container(border=True):
            c1, c2, c3 = st.columns([3, 1, 1])
            c1.markdown(
                f"**{act.type}** on `{act.target}` "
                f"(Risk: `{act.risk_level}`, Incident: `{row['incident_id']}`)\n\n"
                f"Reason: {act.reason}"
            )
            if c2.button("Approve", key=f"approve-{act.id}", type="primary"):
                from datetime import timedelta

                exec_ts = act.ts + timedelta(seconds=delay_sec)
                approve_action(act, row["incident_id"], "human_analyst", True, exec_ts, hub, audit, store)
                st.rerun()
            if c3.button("Reject", key=f"reject-{act.id}"):
                approve_action(act, row["incident_id"], "human_analyst", False, act.ts, hub, audit, store)
                st.rerun()

st.subheader("All Actions")
all_actions = store.get_actions()
if all_actions:
    st.dataframe(pd.DataFrame(all_actions), use_container_width=True, hide_index=True)

st.subheader("Recent Audit Log")
entries = audit.read_all()
if entries:
    st.dataframe(pd.DataFrame(entries[-25:]), use_container_width=True, hide_index=True)

