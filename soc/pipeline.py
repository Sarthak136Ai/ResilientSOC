"""End-to-end ResilientSOC pipeline wiring."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from soc.audit import AuditLogger
from soc.connectors import ConnectorHub, execute_action
from soc.correlate import correlate_alerts
from soc.detect.anomaly import BehaviorAnomalyDetector
from soc.detect.rule_engine import evaluate_rules, load_rules
from soc.models import Action, Alert, Event, Incident, Verdict
from soc.policy import evaluate_policy, load_playbooks
from soc.store import SOCStore
from soc.triage.agent import triage_incident


@dataclass
class PipelineResult:
    """Outputs produced by a single ResilientSOC pipeline run."""

    alerts: list[Alert]
    incidents: list[Incident]
    verdicts: dict[str, Verdict]
    actions: list[Action]
    connectors: ConnectorHub


def _load_config(config_path: Path) -> dict[str, Any]:
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def approve_action(
    action: Action,
    incident_id: str,
    decided_by: str,
    approve: bool,
    ts: datetime,
    connectors: ConnectorHub,
    audit: AuditLogger,
    store: SOCStore | None = None,
) -> Action:
    """Approve (and execute) or reject a pending Action, recording audit + store state."""
    if action.status != "pending":
        raise ValueError(f"Action {action.id} is '{action.status}', expected 'pending'")

    if approve:
        approved = action.model_copy(update={"status": "approved", "decided_by": decided_by, "ts": ts})
        audit.record(decided_by, "action_approved", approved.target, approved.reason, ts, {"action_id": approved.id, "type": approved.type})
        executed = execute_action(approved, connectors, ts)
        audit.record("connector", "action_executed", executed.target, executed.reason, ts, {"action_id": executed.id, "type": executed.type})
        result = executed
    else:
        result = action.model_copy(update={"status": "rejected", "decided_by": decided_by, "ts": ts})
        audit.record(decided_by, "action_rejected", result.target, result.reason, ts, {"action_id": result.id, "type": result.type})

    if store is not None:
        store.save_action(result, incident_id)
    return result


def run_pipeline(
    events: list[Event],
    use_llm: bool = False,
    seed: int = 42,
    config_path: Path = Path("config.yaml"),
    db_path: Path | None = None,
    audit_path: Path | None = None,
    suppressed_rules: set[str] | None = None,
    anomaly_contamination: float | None = None,
    auto_approve: bool = False,
    llm_client: Any | None = None,
) -> PipelineResult:
    """Run detect -> correlate -> triage -> policy -> connectors -> audit end to end."""
    cfg = _load_config(config_path)
    det_cfg = cfg.get("detection", {})
    sim_cfg = cfg.get("simulation", {})
    stor_cfg = cfg.get("storage", {})

    store = SOCStore(db_path or Path(stor_cfg.get("db_path", "data/generated/resilientsoc.db")))
    audit = AuditLogger(audit_path or Path(stor_cfg.get("audit_log_path", "data/generated/audit.jsonl")))
    connectors = ConnectorHub()

    rules = load_rules()
    rule_alerts = evaluate_rules(events, rules, suppressed_rules=suppressed_rules)
    contamination = (
        anomaly_contamination
        if anomaly_contamination is not None
        else float(det_cfg.get("anomaly_contamination", 0.02))
    )
    anom_detector = BehaviorAnomalyDetector(
        contamination=contamination,
        seed=seed,
    )
    anom_alerts = (
        []
        if suppressed_rules and "isolation_forest_behavior" in suppressed_rules
        else anom_detector.detect(events)
    )
    alerts = sorted(rule_alerts + anom_alerts, key=lambda a: (a.ts, a.id))
    store.save_alerts(alerts)

    window_sec = int(det_cfg.get("correlation_window_seconds", 3600))
    incidents = correlate_alerts(alerts, window_seconds=window_sec)

    alert_by_id = {a.id: a for a in alerts}
    event_by_id = {e.id: e for e in events}
    playbooks = load_playbooks()
    approval_delay = timedelta(seconds=int(sim_cfg.get("approval_delay_seconds", 300)))

    verdicts: dict[str, Verdict] = {}
    all_actions: list[Action] = []

    for inc in incidents:
        inc_alerts = [alert_by_id[aid] for aid in inc.alert_ids]
        inc_events = [
            event_by_id[eid]
            for a in inc_alerts
            for eid in a.event_ids
            if eid in event_by_id
        ]
        verdict = triage_incident(
            inc, inc_alerts, inc_events,
            use_llm=use_llm, config_path=config_path, client=llm_client,
        )
        verdicts[inc.id] = verdict
        store.save_incident(inc.model_copy(update={"status": "triaged"}))
        store.save_verdict(verdict)
        audit.record(
            "triage_agent" if use_llm else "fallback_triage",
            "incident_triaged",
            inc.id,
            verdict.summary,
            inc.last_ts,
            {"confidence": verdict.confidence, "techniques": verdict.attack_techniques},
        )

        gated_actions = evaluate_policy(verdict, inc_alerts, ts=inc.last_ts, playbooks=playbooks)
        for act in gated_actions:
            audit.record(
                act.decided_by,
                f"policy_{act.status}",
                act.target,
                act.reason,
                act.ts,
                {"action_id": act.id, "type": act.type, "risk_level": act.risk_level},
            )
            if act.status == "auto":
                executed = execute_action(act, connectors, act.ts)
                audit.record(
                    "connector",
                    "action_executed",
                    executed.target,
                    executed.reason,
                    executed.ts,
                    {"action_id": executed.id, "type": executed.type},
                )
                store.save_action(executed, inc.id)
                all_actions.append(executed)
            elif act.status == "pending" and auto_approve:
                approved_ts = act.ts + approval_delay
                executed = approve_action(
                    act, inc.id, "simulated_analyst", True, approved_ts, connectors, audit, store,
                )
                all_actions.append(executed)
            else:
                store.save_action(act, inc.id)
                all_actions.append(act)

    return PipelineResult(
        alerts=alerts,
        incidents=incidents,
        verdicts=verdicts,
        actions=all_actions,
        connectors=connectors,
    )

