"""Deterministic Sigma-style YAML rule engine."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from soc.models import Alert, Event, SeverityLevel


def extract_entities(events: list[Event]) -> list[str]:
    """Collect sorted, deduplicated entity identifiers from a list of events."""
    entities: set[str] = set()
    for evt in events:
        if evt.user:
            entities.add(f"user:{evt.user}")
        if evt.host:
            entities.add(f"host:{evt.host}")
        if evt.ip:
            entities.add(f"ip:{evt.ip}")
        if evt.src_host:
            entities.add(f"host:{evt.src_host}")
        if evt.dst_host:
            entities.add(f"host:{evt.dst_host}")
        if evt.src_ip:
            entities.add(f"ip:{evt.src_ip}")
        if evt.dst_ip:
            entities.add(f"ip:{evt.dst_ip}")
    return sorted(entities)


def load_rules(rules_dir: Path = Path("soc/detect/rules")) -> list[dict[str, Any]]:
    """Load all YAML detection rules from rules_dir sorted by filename."""
    rules: list[dict[str, Any]] = []
    for path in sorted(rules_dir.glob("*.yaml")):
        with path.open("r", encoding="utf-8") as handle:
            rule = yaml.safe_load(handle)
        if rule and "id" in rule and "detection" in rule:
            rules.append(rule)
    return rules


def _make_alert(
    rule_id: str,
    severity: SeverityLevel,
    seq: int,
    matched_events: list[Event],
) -> Alert:
    latest_ts = max(e.ts for e in matched_events)
    return Alert(
        id=f"alt-{rule_id}-{seq:04d}",
        ts=latest_ts,
        event_ids=[e.id for e in matched_events],
        detector="rule",
        rule_id=rule_id,
        severity=severity,
        entities=extract_entities(matched_events),
    )


def _eval_country_change(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    det = rule["detection"]
    window = timedelta(minutes=int(det.get("window_minutes", 60)))
    event_type = det.get("event_type", "auth_login")
    auth_result = det.get("auth_result", "success")

    last_login: dict[str, Event] = {}
    alerts: list[Alert] = []

    for evt in events:
        if evt.event_type != event_type or evt.auth_result != auth_result:
            continue
        if not evt.user or not evt.src_country:
            continue
        prev = last_login.get(evt.user)
        if prev and prev.src_country != evt.src_country and (evt.ts - prev.ts) <= window:
            alerts.append(_make_alert(rule["id"], rule["severity"], len(alerts) + 1, [prev, evt]))
        last_login[evt.user] = evt
    return alerts


def _eval_fail_then_success(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    det = rule["detection"]
    window = timedelta(minutes=int(det.get("window_minutes", 15)))
    min_failures = int(det.get("min_failures", 3))
    event_type = det.get("event_type", "auth_login")

    failures_by_user: dict[str, deque[Event]] = defaultdict(deque)
    alerts: list[Alert] = []

    for evt in events:
        if evt.event_type != event_type or not evt.user:
            continue
        queue = failures_by_user[evt.user]
        while queue and (evt.ts - queue[0].ts) > window:
            queue.popleft()

        if evt.auth_result == "failure":
            queue.append(evt)
        elif evt.auth_result == "success" and len(queue) >= min_failures:
            matched = list(queue) + [evt]
            alerts.append(_make_alert(rule["id"], rule["severity"], len(alerts) + 1, matched))
            queue.clear()
    return alerts


def _eval_hour_range(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    det = rule["detection"]
    start_h = int(det.get("start_hour", 0))
    end_h = int(det.get("end_hour", 5))
    event_type = det.get("event_type", "auth_login")
    auth_result = det.get("auth_result", "success")

    alerts: list[Alert] = []
    for evt in events:
        if evt.event_type != event_type or evt.auth_result != auth_result:
            continue
        if start_h <= evt.ts.hour <= end_h:
            alerts.append(_make_alert(rule["id"], rule["severity"], len(alerts) + 1, [evt]))
    return alerts


def _eval_unseen_device(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    det = rule["detection"]
    event_type = det.get("event_type", "auth_login")
    auth_result = det.get("auth_result", "success")

    known_devices: dict[str, set[str]] = defaultdict(set)
    alerts: list[Alert] = []

    for evt in events:
        if evt.event_type != event_type or evt.auth_result != auth_result:
            continue
        if not evt.user or not evt.device_id:
            continue
        seen = known_devices[evt.user]
        if seen and evt.device_id not in seen:
            alerts.append(_make_alert(rule["id"], rule["severity"], len(alerts) + 1, [evt]))
        seen.add(evt.device_id)
    return alerts


def _eval_distinct_dst_hosts(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    det = rule["detection"]
    window = timedelta(minutes=int(det.get("window_minutes", 15)))
    min_hosts = int(det.get("min_distinct_hosts", 3))
    ports = set(int(p) for p in det.get("dst_ports", [445, 5985]))

    conns_by_src: dict[str, deque[Event]] = defaultdict(deque)
    alerted_windows: set[tuple[str, str]] = set()
    alerts: list[Alert] = []

    for evt in events:
        if not evt.src_host or not evt.dst_host or evt.dst_port not in ports:
            continue
        queue = conns_by_src[evt.src_host]
        queue.append(evt)
        while queue and (evt.ts - queue[0].ts) > window:
            queue.popleft()

        distinct_hosts = {e.dst_host for e in queue if e.dst_host}
        if len(distinct_hosts) >= min_hosts:
            window_key = (evt.src_host, queue[0].id)
            if window_key not in alerted_windows:
                alerted_windows.add(window_key)
                alerts.append(_make_alert(rule["id"], rule["severity"], len(alerts) + 1, list(queue)))
    return alerts


def _eval_field_match(events: list[Event], rule: dict[str, Any]) -> list[Alert]:
    det = rule["detection"]
    event_types = set(det.get("event_types", []))
    process_names = {p.lower() for p in det.get("process_names", [])}

    alerts: list[Alert] = []
    for evt in events:
        if event_types and evt.event_type not in event_types:
            continue
        proc = (evt.process_name or "").lower()
        if process_names and proc not in process_names:
            continue
        alerts.append(_make_alert(rule["id"], rule["severity"], len(alerts) + 1, [evt]))
    return alerts


_EVALUATORS = {
    "country_change_window": _eval_country_change,
    "fail_then_success": _eval_fail_then_success,
    "hour_range": _eval_hour_range,
    "unseen_device": _eval_unseen_device,
    "distinct_dst_hosts": _eval_distinct_dst_hosts,
    "field_match": _eval_field_match,
}


def evaluate_rules(
    events: list[Event],
    rules: list[dict[str, Any]],
    suppressed_rules: set[str] | None = None,
) -> list[Alert]:
    """Evaluate all non-suppressed YAML rules over sorted events."""
    ordered = sorted(events, key=lambda e: (e.ts, e.id))
    suppressed = suppressed_rules or set()
    all_alerts: list[Alert] = []

    for rule in rules:
        if rule["id"] in suppressed:
            continue
        det_type = rule["detection"].get("type")
        evaluator = _EVALUATORS.get(det_type)
        if evaluator is None:
            raise ValueError(f"Unsupported rule detection type: {det_type}")
        all_alerts.extend(evaluator(ordered, rule))

    all_alerts.sort(key=lambda a: (a.ts, a.id))
    return all_alerts

