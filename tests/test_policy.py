"""Unit tests for deterministic policy gating in soc/policy.py."""

from __future__ import annotations

from datetime import datetime, timezone

from soc.models import Alert, RecommendedAction, Verdict
from soc.policy import classify_incident_type, evaluate_policy, load_playbooks


def _ts() -> datetime:
    return datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc)


def test_load_playbooks_and_classify() -> None:
    playbooks = load_playbooks()
    assert {"credential_compromise", "lateral_movement", "anomaly_review"}.issubset(playbooks.keys())

    a_alert = Alert(
        id="a1", ts=_ts(), event_ids=["e1"], detector="rule",
        rule_id="impossible_travel", severity="high", entities=["user:alice"],
    )
    b_alert = Alert(
        id="a2", ts=_ts(), event_ids=["e2"], detector="rule",
        rule_id="host_fan_out", severity="high", entities=["host:ws-02"],
    )
    assert classify_incident_type([a_alert]) == "credential_compromise"
    assert classify_incident_type([b_alert]) == "lateral_movement"


def test_policy_gates_low_high_and_disallowed_actions() -> None:
    alerts = [
        Alert(
            id="a1", ts=_ts(), event_ids=["e1"], detector="rule",
            rule_id="impossible_travel", severity="high", entities=["user:alice", "ip:203.0.113.77"],
        )
    ]
    verdict = Verdict(
        incident_id="inc-0001",
        summary="Credential compromise",
        attack_techniques=["T1078"],
        confidence=0.9,
        recommended_actions=[
            RecommendedAction(type="block_ip", target="203.0.113.77", reason="External attacker IP"),
            RecommendedAction(type="block_ip", target="10.0.1.5", reason="Internal DC IP should escalate"),
            RecommendedAction(type="disable_user", target="alice", reason="Compromised user"),
            RecommendedAction(type="isolate_host", target="ws-01", reason="Not in credential_compromise playbook"),
        ],
    )
    actions = evaluate_policy(verdict, alerts, ts=_ts())

    assert actions[0].status == "auto" and actions[0].risk_level == "low"
    assert actions[1].status == "pending" and actions[1].risk_level == "high"
    assert actions[2].status == "pending" and actions[2].risk_level == "high"
    assert actions[3].status == "rejected"

