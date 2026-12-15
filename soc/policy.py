"""Deterministic policy engine mapping Verdict recommendations against playbooks and risk gates."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from soc.models import Action, Alert, RiskLevel, Verdict

_CREDENTIAL_RULES = {"impossible_travel", "brute_force_then_success", "new_device_login"}
_LATERAL_RULES = {"host_fan_out", "suspicious_exec"}


def load_playbooks(playbooks_dir: Path = Path("playbooks")) -> dict[str, dict[str, Any]]:
    """Load all YAML playbooks keyed by incident_type."""
    playbooks: dict[str, dict[str, Any]] = {}
    for path in sorted(playbooks_dir.glob("*.yaml")):
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
        if data and "incident_type" in data:
            playbooks[str(data["incident_type"])] = data
    return playbooks


def classify_incident_type(alerts: list[Alert]) -> str:
    """Deterministically classify an incident's type from its constituent alert rule IDs."""
    rule_ids = {a.rule_id for a in alerts}
    if rule_ids & _LATERAL_RULES:
        return "lateral_movement"
    if rule_ids & _CREDENTIAL_RULES:
        return "credential_compromise"
    return "anomaly_review"


def evaluate_policy(
    verdict: Verdict,
    alerts: list[Alert],
    ts: datetime,
    playbooks: dict[str, dict[str, Any]] | None = None,
) -> list[Action]:
    """Gate every recommended action through the incident's playbook and risk level.

    Low-risk actions -> status='auto' (auto-run).
    Medium/high-risk actions -> status='pending' (approval queue).
    Disallowed actions -> status='rejected'.
    """
    loaded = playbooks if playbooks is not None else load_playbooks()
    inc_type = classify_incident_type(alerts)
    playbook = loaded.get(inc_type) or loaded.get("anomaly_review") or {}
    allowed = playbook.get("allowed_actions", {})

    actions: list[Action] = []
    for idx, rec in enumerate(verdict.recommended_actions, start=1):
        action_id = f"act-{verdict.incident_id}-{idx:03d}"
        rule = allowed.get(rec.type)
        if rule is None:
            actions.append(
                Action(
                    id=action_id,
                    type=rec.type,
                    target=rec.target,
                    risk_level="high",
                    status="rejected",
                    decided_by="policy_engine",
                    reason=f"Action '{rec.type}' not permitted by playbook '{inc_type}'",
                    ts=ts,
                )
            )
            continue

        risk_level: RiskLevel = rule["risk_level"]
        # Escalate blocking internal RFC1918 IPs to high risk so it cannot auto-run
        if rec.type == "block_ip" and rec.target.startswith("10."):
            risk_level = "high"

        status = "auto" if risk_level == "low" else "pending"
        actions.append(
            Action(
                id=action_id,
                type=rec.type,
                target=rec.target,
                risk_level=risk_level,
                status=status,
                decided_by="policy_engine",
                reason=rec.reason,
                ts=ts,
            )
        )
    return actions

