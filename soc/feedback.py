"""Analyst false-positive feedback loop: rule suppression and anomaly threshold adjustment."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from soc.audit import AuditLogger
from soc.store import SOCStore


@dataclass
class FeedbackTuning:
    """Detection adjustments derived from analyst false-positive feedback."""

    suppressed_rules: set[str] = field(default_factory=set)
    anomaly_contamination: float = 0.02
    fp_counts_by_rule: dict[str, int] = field(default_factory=dict)


def record_fp_feedback(
    store: SOCStore,
    audit: AuditLogger,
    incident_id: str,
    rule_id: str,
    note: str,
    ts: datetime,
    actor: str = "analyst",
) -> None:
    """Persist a false-positive analyst verdict and log it to the audit trail."""
    store.add_feedback(
        incident_id=incident_id,
        rule_id=rule_id,
        verdict="false_positive",
        note=note,
        ts=ts.isoformat(),
    )
    audit.record(
        actor=actor,
        event="fp_feedback_recorded",
        target=incident_id,
        reason=note,
        ts=ts,
        details={"rule_id": rule_id, "verdict": "false_positive"},
    )


def derive_tuning_from_feedback(
    store: SOCStore,
    base_contamination: float = 0.02,
    suppression_threshold: int = 2,
) -> FeedbackTuning:
    """Compute suppressed rules and adjusted anomaly contamination from stored FP feedback."""
    rows = store.get_feedback()
    fp_counts: Counter[str] = Counter(
        r["rule_id"] for r in rows if r.get("verdict") == "false_positive"
    )

    suppressed: set[str] = set()
    contamination = base_contamination

    for rule_id, count in fp_counts.items():
        if rule_id == "isolation_forest_behavior":
            contamination = max(0.005, base_contamination * (0.5 ** count))
        elif count >= suppression_threshold:
            suppressed.add(rule_id)

    return FeedbackTuning(
        suppressed_rules=suppressed,
        anomaly_contamination=contamination,
        fp_counts_by_rule=dict(fp_counts),
    )

