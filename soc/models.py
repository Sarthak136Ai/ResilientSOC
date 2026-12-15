"""Core Pydantic v2 data models for ResilientSOC."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

EventLabel = Literal["benign", "attack_a", "attack_b"]
DetectorType = Literal["rule", "model"]
SeverityLevel = Literal["low", "medium", "high", "critical"]
IncidentStatus = Literal["open", "triaged", "contained", "closed"]
RiskLevel = Literal["low", "medium", "high"]
ActionStatus = Literal["auto", "pending", "approved", "rejected", "executed"]


class Event(BaseModel):
    """Normalized enterprise log event supporting both Scenario A and Scenario B."""

    id: str
    ts: datetime
    source: str
    user: str | None = None
    host: str | None = None
    ip: str | None = None
    event_type: str
    raw: dict[str, Any] = Field(default_factory=dict)
    label: EventLabel = "benign"

    # Scenario A (phishing -> credential compromise): auth & email fields
    src_country: str | None = None
    device_id: str | None = None
    auth_result: Literal["success", "failure"] | None = None
    email_sender: str | None = None
    email_subject: str | None = None
    url_clicked: str | None = None

    # Scenario B (lateral movement): host-to-host connection fields
    src_host: str | None = None
    dst_host: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    process_name: str | None = None
    bytes_sent: int | None = None


class Alert(BaseModel):
    """Detection alert produced by a rule or anomaly model."""

    id: str
    ts: datetime
    event_ids: list[str] = Field(min_length=1)
    detector: DetectorType
    rule_id: str
    severity: SeverityLevel
    entities: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    """Correlated group of alerts sharing entities within a time window."""

    id: str
    alert_ids: list[str] = Field(min_length=1)
    entities: list[str] = Field(default_factory=list)
    first_ts: datetime
    last_ts: datetime
    status: IncidentStatus = "open"


class RecommendedAction(BaseModel):
    """Structured response action recommended by triage."""

    type: str
    target: str
    reason: str


class Verdict(BaseModel):
    """Triage output produced by the LLM agent or deterministic fallback."""

    incident_id: str
    summary: str
    attack_techniques: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    uncertainty: list[str] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)


class Action(BaseModel):
    """Policy-gated response action tracked through approval and execution."""

    id: str
    type: str
    target: str
    risk_level: RiskLevel
    status: ActionStatus
    decided_by: str
    reason: str
    ts: datetime

