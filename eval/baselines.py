"""Baseline and ResilientSOC evaluation setups."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from eval.metrics import RunMetrics, compute_metrics
from soc.detect.anomaly import BehaviorAnomalyDetector
from soc.detect.rule_engine import evaluate_rules, load_rules
from soc.models import Action, Event, Incident
from soc.pipeline import run_pipeline


def run_rule_only_baseline(events: list[Event]) -> RunMetrics:
    """Setup 1: Deterministic YAML rules only, no correlation, no triage/ML."""
    rules = load_rules()
    alerts = evaluate_rules(events, rules)
    incidents: list[Incident] = []
    actions_by_inc: dict[str, list[Action]] = {}

    for idx, alert in enumerate(alerts, start=1):
        inc_id = f"rule-inc-{idx:04d}"
        incidents.append(
            Incident(
                id=inc_id,
                alert_ids=[alert.id],
                entities=alert.entities,
                first_ts=alert.ts,
                last_ts=alert.ts,
                status="closed",
            )
        )
        actions_by_inc[inc_id] = [
            Action(
                id=f"rule-act-{idx:04d}",
                type="notify_analyst",
                target=alert.entities[0] if alert.entities else alert.id,
                risk_level="low",
                status="executed",
                decided_by="rule_only",
                reason=f"Rule {alert.rule_id} fired",
                ts=alert.ts,
            )
        ]

    return compute_metrics(events, alerts, incidents, actions_by_inc, alerts_reviewed=len(alerts))


def run_manual_analyst_baseline(
    events: list[Event],
    seed: int,
    approval_delay_seconds: int = 300,
    contamination: float = 0.02,
) -> RunMetrics:
    """Setup 2: Rules + IsolationForest, manual alert-by-alert review with simulated delay."""
    rules = load_rules()
    rule_alerts = evaluate_rules(events, rules)
    anom_alerts = BehaviorAnomalyDetector(contamination=contamination, seed=seed).detect(events)
    alerts = sorted(rule_alerts + anom_alerts, key=lambda a: (a.ts, a.id))

    delay = timedelta(seconds=approval_delay_seconds)
    incidents: list[Incident] = []
    actions_by_inc: dict[str, list[Action]] = {}

    for idx, alert in enumerate(alerts, start=1):
        inc_id = f"man-inc-{idx:04d}"
        incidents.append(
            Incident(
                id=inc_id,
                alert_ids=[alert.id],
                entities=alert.entities,
                first_ts=alert.ts,
                last_ts=alert.ts,
                status="closed",
            )
        )
        actions_by_inc[inc_id] = [
            Action(
                id=f"man-act-{idx:04d}",
                type="manual_remediation",
                target=alert.entities[0] if alert.entities else alert.id,
                risk_level="high",
                status="executed",
                decided_by="manual_analyst",
                reason="Manual analyst triage and response",
                ts=alert.ts + delay,
            )
        ]

    return compute_metrics(events, alerts, incidents, actions_by_inc, alerts_reviewed=len(alerts))


def run_resilientsoc_setup(
    events: list[Event],
    seed: int,
    work_dir: Path,
    config_path: Path = Path("config.yaml"),
    use_llm: bool = False,
) -> RunMetrics:
    """Setup 3: Full ResilientSOC pipeline with correlation, triage, policy gate, and approval."""
    result = run_pipeline(
        events=events,
        use_llm=use_llm,
        seed=seed,
        config_path=config_path,
        db_path=work_dir / f"eval_{seed}.db",
        audit_path=work_dir / f"eval_{seed}_audit.jsonl",
        auto_approve=True,
    )
    actions_by_inc: dict[str, list[Action]] = {}
    for act in result.actions:
        # Action IDs are formatted as act-{incident_id}-{idx:03d}
        parts = act.id.split("-")
        inc_id = "-".join(parts[1:-1]) if len(parts) >= 3 else ""
        actions_by_inc.setdefault(inc_id, []).append(act)

    # In ResilientSOC, analyst reviews one correlated summary per incident (or 1 alert/incident equivalent)
    return compute_metrics(
        events,
        result.alerts,
        result.incidents,
        actions_by_inc,
        alerts_reviewed=len(result.incidents),
    )

