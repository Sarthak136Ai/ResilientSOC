"""Tests for Phase 7 analyst false-positive feedback loop and FP reduction."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from soc.audit import AuditLogger
from soc.feedback import derive_tuning_from_feedback, record_fp_feedback
from soc.pipeline import run_pipeline
from soc.store import SOCStore


def _count_fp_incidents(result, events) -> tuple[int, int]:
    """Return (tp_incidents, fp_incidents) for a PipelineResult."""
    atk_ids = {e.id for e in events if e.label != "benign"}
    alert_by_id = {a.id: a for a in result.alerts}
    tp = 0
    fp = 0
    for inc in result.incidents:
        is_tp = any(set(alert_by_id[aid].event_ids) & atk_ids for aid in inc.alert_ids)
        if is_tp:
            tp += 1
        else:
            fp += 1
    return tp, fp


def test_feedback_loop_reduces_false_positives(tmp_path: Path) -> None:
    events = sorted(
        generate_background_events(seed=1) + generate_scenario_a_events(seed=1),
        key=lambda e: (e.ts, e.id),
    )
    db_path = tmp_path / "soc.db"
    audit_path = tmp_path / "audit.jsonl"

    # Baseline run (before feedback)
    before = run_pipeline(
        events=events,
        use_llm=False,
        seed=1,
        db_path=db_path,
        audit_path=audit_path,
    )
    tp_before, fp_before = _count_fp_incidents(before, events)
    assert tp_before == 1
    assert fp_before > 0

    # Analyst marks false-positive incidents from odd_hour_login and isolation_forest_behavior
    store = SOCStore(db_path)
    audit = AuditLogger(audit_path)
    ts = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    atk_ids = {e.id for e in events if e.label != "benign"}
    alert_by_id = {a.id: a for a in before.alerts}

    for inc in before.incidents:
        inc_alerts = [alert_by_id[aid] for aid in inc.alert_ids]
        is_tp = any(set(a.event_ids) & atk_ids for a in inc_alerts)
        if not is_tp:
            for a in inc_alerts:
                record_fp_feedback(store, audit, inc.id, a.rule_id, "Benign noise", ts)

    tuning = derive_tuning_from_feedback(store, base_contamination=0.02, suppression_threshold=2)
    assert tuning.anomaly_contamination < 0.02

    # Re-run with derived tuning
    after = run_pipeline(
        events=events,
        use_llm=False,
        seed=1,
        db_path=db_path,
        audit_path=audit_path,
        suppressed_rules=tuning.suppressed_rules,
        anomaly_contamination=tuning.anomaly_contamination,
    )
    tp_after, fp_after = _count_fp_incidents(after, events)

    assert tp_after == 1  # True-positive attack still detected
    assert fp_after < fp_before
    assert len(after.alerts) < len(before.alerts)

