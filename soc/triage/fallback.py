"""Deterministic template triage (no LLM required)."""

from __future__ import annotations

from soc.models import Alert, Event, Incident, RecommendedAction, Verdict

_SCENARIO_A_RULES = {"impossible_travel", "brute_force_then_success", "new_device_login"}
_SCENARIO_B_RULES = {"host_fan_out", "suspicious_exec"}


def _extract_targets(entities: list[str]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {"user": [], "host": [], "ip": []}
    for ent in entities:
        if ":" not in ent:
            continue
        kind, val = ent.split(":", 1)
        if kind in grouped and val not in grouped[kind]:
            grouped[kind].append(val)
    return grouped


def fallback_triage(
    incident: Incident,
    alerts: list[Alert],
    events: list[Event],
) -> Verdict:
    """Produce a deterministic Verdict from rule IDs and validated incident entities."""
    rule_ids = {a.rule_id for a in alerts}
    targets = _extract_targets(incident.entities)
    external_ips = [ip for ip in targets["ip"] if not ip.startswith("10.")]

    techniques: list[str] = []
    actions: list[RecommendedAction] = []
    uncertainty: list[str] = []

    is_a = bool(rule_ids & _SCENARIO_A_RULES)
    is_b = bool(rule_ids & _SCENARIO_B_RULES)

    if is_a:
        techniques.extend(["T1566", "T1078"])
        if "brute_force_then_success" in rule_ids:
            techniques.append("T1110")
        for user in targets["user"]:
            actions.append(
                RecommendedAction(
                    type="disable_user",
                    target=user,
                    reason=f"Suspected credential compromise ({', '.join(sorted(rule_ids & _SCENARIO_A_RULES))})",
                )
            )
        for ip in external_ips:
            actions.append(
                RecommendedAction(
                    type="block_ip",
                    target=ip,
                    reason="External IP associated with suspicious authentication",
                )
            )
        confidence = 0.85 if len(rule_ids & _SCENARIO_A_RULES) >= 2 else 0.65
        summary = f"Credential compromise indicators detected for {', '.join(targets['user']) or 'unknown user'}."
    elif is_b:
        techniques.extend(["T1021", "T1059.001", "T1570"])
        src_hosts = [e.src_host for e in events if e.src_host]
        pivot_host = src_hosts[0] if src_hosts else (targets["host"][0] if targets["host"] else None)
        if pivot_host:
            actions.append(
                RecommendedAction(
                    type="isolate_host",
                    target=pivot_host,
                    reason=f"Suspected lateral movement from {pivot_host} ({', '.join(sorted(rule_ids & _SCENARIO_B_RULES))})",
                )
            )
        for user in targets["user"]:
            actions.append(
                RecommendedAction(
                    type="disable_user",
                    target=user,
                    reason="Account used in lateral movement sequence",
                )
            )
        confidence = 0.85 if len(rule_ids & _SCENARIO_B_RULES) >= 2 else 0.65
        summary = f"Lateral movement activity detected involving {', '.join(targets['host']) or 'internal hosts'}."
    else:
        techniques.append("T1078")
        confidence = 0.40
        uncertainty.append("Single weak or behavioral-only signal; verify if benign off-hours activity.")
        target = targets["user"][0] if targets["user"] else (targets["host"][0] if targets["host"] else incident.id)
        actions.append(
            RecommendedAction(
                type="notify_analyst",
                target=target,
                reason="Low-confidence anomaly or off-hours activity requires review",
            )
        )
        summary = f"Low-confidence anomalous activity ({', '.join(sorted(rule_ids))}) for {target}."

    # Deduplicate techniques while preserving order
    seen_tech: set[str] = set()
    unique_tech = [t for t in techniques if not (t in seen_tech or seen_tech.add(t))]

    return Verdict(
        incident_id=incident.id,
        summary=summary,
        attack_techniques=unique_tech,
        confidence=confidence,
        uncertainty=uncertainty,
        recommended_actions=actions,
    )

