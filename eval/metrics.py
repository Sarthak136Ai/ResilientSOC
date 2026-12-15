"""Simulated-timestamp evaluation metrics matching docs/metrics_definition.md."""

from __future__ import annotations

from dataclasses import dataclass

from soc.models import Action, Alert, Event, Incident


@dataclass
class RunMetrics:
    """Evaluation metrics for a single (scenario, setup, seed) run."""

    alert_volume: int
    incident_count: int
    tp_incidents: int
    fp_incidents: int
    fp_rate: float
    precision: float
    recall: float
    mttd_seconds: float | None
    mttr_seconds: float | None
    analyst_effort: float


def compute_metrics(
    events: list[Event],
    alerts: list[Alert],
    incidents: list[Incident],
    actions_by_incident: dict[str, list[Action]],
    alerts_reviewed: int | None = None,
) -> RunMetrics:
    """Compute incident, timing (MTTD/MTTR), and operational effort metrics."""
    atk_events = [e for e in events if e.label != "benign"]
    atk_ids = {e.id for e in atk_events}
    first_atk_ts = min(e.ts for e in atk_events) if atk_events else None

    alert_by_id = {a.id: a for a in alerts}
    fp_alerts = sum(1 for a in alerts if not (set(a.event_ids) & atk_ids))
    fp_rate = fp_alerts / len(alerts) if alerts else 0.0

    tp_incidents_list: list[Incident] = []
    fp_incidents_count = 0
    mttd_values: list[float] = []
    mttr_values: list[float] = []

    for inc in incidents:
        inc_alerts = [alert_by_id[aid] for aid in inc.alert_ids if aid in alert_by_id]
        is_tp = any(set(a.event_ids) & atk_ids for a in inc_alerts)
        if not is_tp:
            fp_incidents_count += 1
            continue

        tp_incidents_list.append(inc)
        if inc_alerts:
            det_ts = min(a.ts for a in inc_alerts)
            if first_atk_ts is not None:
                mttd_values.append(max(0.0, (det_ts - first_atk_ts).total_seconds()))

            exec_actions = [
                act for act in actions_by_incident.get(inc.id, []) if act.status == "executed"
            ]
            if exec_actions:
                first_exec_ts = min(act.ts for act in exec_actions)
                mttr_values.append(max(0.0, (first_exec_ts - det_ts).total_seconds()))

    tp_count = len(tp_incidents_list)
    precision = tp_count / (tp_count + fp_incidents_count) if (tp_count + fp_incidents_count) > 0 else 0.0
    recall = 1.0 if (atk_events and tp_count > 0) else 0.0

    reviewed = alerts_reviewed if alerts_reviewed is not None else sum(len(i.alert_ids) for i in incidents)
    analyst_effort = reviewed / max(tp_count, 1)

    return RunMetrics(
        alert_volume=len(alerts),
        incident_count=len(incidents),
        tp_incidents=tp_count,
        fp_incidents=fp_incidents_count,
        fp_rate=round(fp_rate, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        mttd_seconds=round(sum(mttd_values) / len(mttd_values), 2) if mttd_values else None,
        mttr_seconds=round(sum(mttr_values) / len(mttr_values), 2) if mttr_values else None,
        analyst_effort=round(analyst_effort, 2),
    )

