"""Unit and scenario correlation tests for Phase 4."""

from __future__ import annotations

from datetime import datetime, timezone

from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from data.generators.scenario_b import generate_scenario_b_events
from soc.correlate import correlate_alerts
from soc.detect.anomaly import BehaviorAnomalyDetector
from soc.detect.rule_engine import evaluate_rules, load_rules
from soc.models import Alert


def _ts(hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 1, 15, hour, minute, 0, tzinfo=timezone.utc)


def test_correlate_merges_shared_entities_within_window() -> None:
    alerts = [
        Alert(
            id="a1", ts=_ts(10, 0), event_ids=["e1"], detector="rule",
            rule_id="impossible_travel", severity="high", entities=["user:alice", "ip:1.2.3.4"],
        ),
        Alert(
            id="a2", ts=_ts(10, 15), event_ids=["e2"], detector="rule",
            rule_id="new_device_login", severity="medium", entities=["user:alice", "host:ws-01"],
        ),
        Alert(
            id="a3", ts=_ts(10, 20), event_ids=["e3"], detector="rule",
            rule_id="odd_hour_login", severity="medium", entities=["user:bob"],
        ),
    ]
    incidents = correlate_alerts(alerts, window_seconds=3600)
    assert len(incidents) == 2
    assert incidents[0].alert_ids == ["a1", "a2"]
    assert incidents[1].alert_ids == ["a3"]


def test_correlate_splits_outside_time_window() -> None:
    alerts = [
        Alert(
            id="a1", ts=_ts(1, 0), event_ids=["e1"], detector="rule",
            rule_id="odd_hour_login", severity="medium", entities=["user:alice"],
        ),
        Alert(
            id="a2", ts=_ts(5, 0), event_ids=["e2"], detector="rule",
            rule_id="odd_hour_login", severity="medium", entities=["user:alice"],
        ),
    ]
    incidents = correlate_alerts(alerts, window_seconds=3600)
    assert len(incidents) == 2


def test_scenarios_a_and_b_collapse_into_small_number_of_incidents() -> None:
    rules = load_rules()
    detector = BehaviorAnomalyDetector(contamination=0.03, seed=1)
    bg = generate_background_events(seed=1)

    for label, atk_events in [
        ("attack_a", generate_scenario_a_events(seed=1)),
        ("attack_b", generate_scenario_b_events(seed=1)),
    ]:
        events = sorted(bg + atk_events, key=lambda e: (e.ts, e.id))
        alerts = evaluate_rules(events, rules) + detector.detect(events)
        incidents = correlate_alerts(alerts, window_seconds=3600)

        atk_ids = {e.id for e in events if e.label == label}
        alert_by_id = {a.id: a for a in alerts}
        tp_incidents = [
            inc for inc in incidents
            if any(set(alert_by_id[aid].event_ids) & atk_ids for aid in inc.alert_ids)
        ]

        assert 1 <= len(incidents) <= 12
        assert len(tp_incidents) == 1

