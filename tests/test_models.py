"""Unit tests for core Pydantic v2 models in soc/models.py."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from soc.models import Action, Alert, Event, Incident, RecommendedAction, Verdict


def test_event_scenario_a_auth_email_fields() -> None:
    event = Event(
        id="evt-a-1",
        ts=datetime(2026, 1, 10, 9, 15, tzinfo=timezone.utc),
        source="email_gateway",
        user="alice",
        host="ws-01",
        ip="203.0.113.10",
        event_type="email_click",
        label="attack_a",
        src_country="RU",
        device_id="dev-unknown",
        auth_result="success",
        email_sender="support@evil-example.com",
        email_subject="Urgent password reset",
        url_clicked="https://evil-example.com/login",
    )
    assert event.label == "attack_a"
    assert event.src_country == "RU"
    assert event.auth_result == "success"


def test_event_scenario_b_lateral_movement_fields() -> None:
    event = Event(
        id="evt-b-1",
        ts=datetime(2026, 1, 10, 14, 0, tzinfo=timezone.utc),
        source="edr_network",
        user="bob",
        host="srv-app-01",
        ip="10.0.1.15",
        event_type="smb_connect",
        label="attack_b",
        src_host="ws-02",
        dst_host="srv-app-01",
        src_ip="10.0.2.20",
        dst_ip="10.0.1.15",
        dst_port=445,
        protocol="TCP",
        process_name="psexec.exe",
        bytes_sent=4096,
    )
    assert event.label == "attack_b"
    assert event.dst_port == 445
    assert event.process_name == "psexec.exe"


def test_event_rejects_invalid_label() -> None:
    with pytest.raises(ValidationError):
        Event(
            id="evt-bad",
            ts=datetime(2026, 1, 10, 9, 0, tzinfo=timezone.utc),
            source="auth",
            event_type="login",
            label="unknown",  # type: ignore[arg-type]
        )


def test_alert_and_incident_creation() -> None:
    ts1 = datetime(2026, 1, 10, 9, 15, tzinfo=timezone.utc)
    ts2 = datetime(2026, 1, 10, 9, 20, tzinfo=timezone.utc)
    alert = Alert(
        id="alt-1",
        ts=ts1,
        event_ids=["evt-1"],
        detector="rule",
        rule_id="impossible_travel",
        severity="high",
        entities=["user:alice", "ip:203.0.113.10"],
    )
    incident = Incident(
        id="inc-1",
        alert_ids=[alert.id],
        entities=alert.entities,
        first_ts=ts1,
        last_ts=ts2,
    )
    assert incident.status == "open"
    assert incident.alert_ids == ["alt-1"]


def test_verdict_confidence_bounds_and_actions() -> None:
    verdict = Verdict(
        incident_id="inc-1",
        summary="Suspected credential compromise via phishing.",
        attack_techniques=["T1566", "T1078"],
        confidence=0.85,
        uncertainty=["Device fingerprint unverified"],
        recommended_actions=[
            RecommendedAction(
                type="disable_user",
                target="alice",
                reason="Impossible travel login after phishing click",
            )
        ],
    )
    assert verdict.confidence == 0.85
    assert verdict.recommended_actions[0].type == "disable_user"

    with pytest.raises(ValidationError):
        Verdict(
            incident_id="inc-1",
            summary="Bad confidence",
            confidence=1.5,
        )


def test_action_validation() -> None:
    action = Action(
        id="act-1",
        type="block_ip",
        target="203.0.113.10",
        risk_level="low",
        status="auto",
        decided_by="policy_engine",
        reason="Low-risk perimeter block",
        ts=datetime(2026, 1, 10, 9, 21, tzinfo=timezone.utc),
    )
    assert action.status == "auto"
    assert action.risk_level == "low"

