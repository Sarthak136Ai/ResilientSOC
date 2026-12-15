"""Untrusted log/email sanitization and Verdict target/action boundary enforcement."""

from __future__ import annotations

import json
import re
from typing import Any

from soc.models import Alert, Event, Incident, RecommendedAction, Verdict

ALLOWED_ACTION_TYPES: frozenset[str] = frozenset({
    "notify_analyst",
    "block_ip",
    "revoke_sessions",
    "disable_user",
    "isolate_host",
})

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text(value: str | None, max_len: int = 256) -> str | None:
    """Strip control chars, neutralize XML-like delimiter tags, and truncate untrusted text."""
    if value is None:
        return None
    cleaned = _CONTROL_CHARS_RE.sub("", value)
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    return cleaned


def build_untrusted_incident_payload(
    incident: Incident,
    alerts: list[Alert],
    events: list[Event],
) -> str:
    """Serialize incident telemetry inside explicit untrusted-data delimiters."""
    alert_dicts = [
        {
            "id": a.id,
            "ts": a.ts.isoformat(),
            "detector": a.detector,
            "rule_id": a.rule_id,
            "severity": a.severity,
            "entities": a.entities,
        }
        for a in alerts
    ]
    event_dicts: list[dict[str, Any]] = []
    for e in events[:25]:
        event_dicts.append({
            "id": e.id,
            "ts": e.ts.isoformat(),
            "source": sanitize_text(e.source, 64),
            "event_type": sanitize_text(e.event_type, 64),
            "user": sanitize_text(e.user, 64),
            "host": sanitize_text(e.host, 64),
            "ip": sanitize_text(e.ip, 64),
            "src_country": sanitize_text(e.src_country, 16),
            "device_id": sanitize_text(e.device_id, 64),
            "auth_result": e.auth_result,
            "email_sender": sanitize_text(e.email_sender, 128),
            "email_subject": sanitize_text(e.email_subject, 128),
            "url_clicked": sanitize_text(e.url_clicked, 128),
            "src_host": sanitize_text(e.src_host, 64),
            "dst_host": sanitize_text(e.dst_host, 64),
            "dst_port": e.dst_port,
            "process_name": sanitize_text(e.process_name, 64),
            "raw_note": sanitize_text(json.dumps(e.raw, sort_keys=True), 160),
        })

    payload = {
        "incident_id": incident.id,
        "first_ts": incident.first_ts.isoformat(),
        "last_ts": incident.last_ts.isoformat(),
        "entities": incident.entities,
        "alerts": alert_dicts,
        "events": event_dicts,
    }
    return "<untrusted_log_data>\n" + json.dumps(payload, indent=2, sort_keys=True) + "\n</untrusted_log_data>"


def allowed_targets_for_incident(incident: Incident, events: list[Event]) -> set[str]:
    """Extract the exact set of valid entity targets present in the incident."""
    targets: set[str] = {incident.id}
    for ent in incident.entities:
        if ":" in ent:
            targets.add(ent.split(":", 1)[1])
    for evt in events:
        for val in (evt.user, evt.host, evt.ip, evt.src_host, evt.dst_host, evt.src_ip, evt.dst_ip):
            if val:
                targets.add(val)
    return targets


def sanitize_verdict(
    verdict: Verdict,
    incident: Incident,
    events: list[Event],
) -> Verdict:
    """Drop any recommended action whose type or target is outside the incident's scope."""
    valid_targets = allowed_targets_for_incident(incident, events)
    kept: list[RecommendedAction] = []
    uncertainty = list(verdict.uncertainty)

    for action in verdict.recommended_actions:
        if action.type not in ALLOWED_ACTION_TYPES:
            uncertainty.append(f"Blocked disallowed action type '{action.type}' from LLM output.")
            continue
        if action.target not in valid_targets:
            uncertainty.append(f"Blocked out-of-scope target '{action.target}' from LLM output.")
            continue
        kept.append(action)

    return verdict.model_copy(
        update={
            "incident_id": incident.id,
            "recommended_actions": kept,
            "uncertainty": uncertainty,
        }
    )

