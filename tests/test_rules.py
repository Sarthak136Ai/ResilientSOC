"""Unit and integration tests for Phase 3 detection (YAML rules + IsolationForest)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from data.generators.scenario_b import generate_scenario_b_events
from soc.detect.anomaly import BehaviorAnomalyDetector, FlowAnomalyDetector
from soc.detect.rule_engine import evaluate_rules, load_rules
from soc.ingest import load_events_from_parquet
from soc.models import Event


def _ts(hour: int, minute: int = 0, second: int = 0) -> datetime:
    return datetime(2026, 1, 15, hour, minute, second, tzinfo=timezone.utc)


def test_load_rules_has_six_rules() -> None:
    rules = load_rules(Path("soc/detect/rules"))
    rule_ids = {r["id"] for r in rules}
    assert len(rules) >= 5
    assert {
        "impossible_travel",
        "brute_force_then_success",
        "odd_hour_login",
        "new_device_login",
        "host_fan_out",
        "suspicious_exec",
    }.issubset(rule_ids)


def test_impossible_travel_rule() -> None:
    rules = [r for r in load_rules() if r["id"] == "impossible_travel"]
    events = [
        Event(
            id="e1", ts=_ts(10, 0), source="auth", user="alice", ip="10.0.0.1",
            event_type="auth_login", src_country="US", auth_result="success",
        ),
        Event(
            id="e2", ts=_ts(10, 10), source="auth", user="alice", ip="203.0.113.5",
            event_type="auth_login", src_country="RU", auth_result="success",
        ),
    ]
    alerts = evaluate_rules(events, rules)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "impossible_travel"
    assert alerts[0].event_ids == ["e1", "e2"]


def test_brute_force_then_success_rule() -> None:
    rules = [r for r in load_rules() if r["id"] == "brute_force_then_success"]
    events = [
        Event(
            id=f"f{i}", ts=_ts(10, 0, i * 10), source="auth", user="bob",
            event_type="auth_login", auth_result="failure",
        )
        for i in range(3)
    ] + [
        Event(
            id="ok", ts=_ts(10, 1, 0), source="auth", user="bob",
            event_type="auth_login", auth_result="success",
        )
    ]
    alerts = evaluate_rules(events, rules)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "brute_force_then_success"
    assert len(alerts[0].event_ids) == 4


def test_odd_hour_and_new_device_rules() -> None:
    rules = [r for r in load_rules() if r["id"] in {"odd_hour_login", "new_device_login"}]
    events = [
        Event(
            id="e1", ts=_ts(10, 0), source="auth", user="alice",
            event_type="auth_login", device_id="dev-1", auth_result="success",
        ),
        Event(
            id="e2", ts=_ts(2, 30), source="auth", user="alice",
            event_type="auth_login", device_id="dev-unknown", auth_result="success",
        ),
    ]
    alerts = evaluate_rules(events, rules)
    rule_ids = {a.rule_id for a in alerts}
    assert rule_ids == {"odd_hour_login", "new_device_login"}


def test_host_fan_out_and_suspicious_exec_rules() -> None:
    rules = [r for r in load_rules() if r["id"] in {"host_fan_out", "suspicious_exec"}]
    events = [
        Event(
            id=f"net-{i}", ts=_ts(2, 5, i * 15), source="edr", user="evan",
            event_type="smb_connect", src_host="ws-05", dst_host=f"srv-{i}",
            dst_port=445, process_name="psexec.exe",
        )
        for i in range(3)
    ] + [
        Event(
            id="exec-1", ts=_ts(2, 6), source="edr", user="evan",
            event_type="remote_exec", src_host="ws-05", dst_host="dc-01",
            dst_port=445, process_name="psexec.exe",
        )
    ]
    alerts = evaluate_rules(events, rules)
    rule_ids = {a.rule_id for a in alerts}
    assert "host_fan_out" in rule_ids
    assert "suspicious_exec" in rule_ids


def test_rule_suppression() -> None:
    rules = load_rules()
    events = [
        Event(
            id="e1", ts=_ts(2, 0), source="auth", user="alice",
            event_type="auth_login", auth_result="success",
        )
    ]
    assert len(evaluate_rules(events, rules)) == 1
    assert len(evaluate_rules(events, rules, suppressed_rules={"odd_hour_login"})) == 0


def test_detection_on_both_scenarios_and_behavior_iforest() -> None:
    rules = load_rules()
    bg = generate_background_events(seed=1)
    scen_a = sorted(bg + generate_scenario_a_events(seed=1), key=lambda e: (e.ts, e.id))
    scen_b = sorted(bg + generate_scenario_b_events(seed=1), key=lambda e: (e.ts, e.id))

    alerts_a = evaluate_rules(scen_a, rules)
    alerts_b = evaluate_rules(scen_b, rules)

    atk_a_ids = {e.id for e in scen_a if e.label == "attack_a"}
    atk_b_ids = {e.id for e in scen_b if e.label == "attack_b"}

    assert any(set(a.event_ids) & atk_a_ids for a in alerts_a)
    assert any(set(a.event_ids) & atk_b_ids for a in alerts_b)

    # Behavior IsolationForest detects anomalies on both scenarios deterministically
    det1 = BehaviorAnomalyDetector(contamination=0.03, seed=1)
    det2 = BehaviorAnomalyDetector(contamination=0.03, seed=1)
    anom_a1 = det1.detect(scen_a)
    anom_a2 = det2.detect(scen_a)
    anom_b = det1.detect(scen_b)

    assert anom_a1 == anom_a2
    assert len(anom_a1) > 0
    assert len(anom_b) > 0


def test_ingest_parquet_if_present() -> None:
    parquet_path = Path("data/generated/scenario_a_events.parquet")
    if parquet_path.exists():
        events = load_events_from_parquet(parquet_path)
        assert len(events) == 309
        assert any(e.label == "attack_a" for e in events)


def test_flow_anomaly_detector_on_cicids() -> None:
    cicids_path = Path("data/generated/cicids_subset.parquet")
    if cicids_path.exists():
        df = pd.read_parquet(cicids_path)
    else:
        df = pd.DataFrame({
            "Flow Duration": [100, 110, 120, 95, 105, 99999, 88888],
            "Total Fwd Packet": [4, 5, 4, 3, 5, 500, 450],
            "is_attack": [0, 0, 0, 0, 0, 1, 1],
        })

    train_df = df.iloc[: len(df) // 2]
    test_df = df.iloc[len(df) // 2 :]

    detector = FlowAnomalyDetector(contamination=0.05, seed=42)
    detector.fit(train_df)
    metrics = detector.evaluate(test_df)

    assert 0.0 <= metrics["precision"] <= 1.0
    assert 0.0 <= metrics["recall"] <= 1.0
    assert metrics["anomaly_rate"] > 0.0

