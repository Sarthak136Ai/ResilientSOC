"""Mock SIEM connector for analyst notifications and identity actions."""

from __future__ import annotations

from datetime import datetime
from typing import Any


class MockSIEM:
    """Simulated SIEM/IdP connector mutating in-memory state and emitting logs."""

    def __init__(self) -> None:
        self.notifications: list[dict[str, Any]] = []
        self.revoked_sessions: set[str] = set()
        self.disabled_users: set[str] = set()
        self.logs: list[dict[str, Any]] = []

    def notify_analyst(self, target: str, reason: str, ts: datetime) -> dict[str, Any]:
        entry = {"connector": "siem", "action": "notify_analyst", "target": target, "reason": reason, "ts": ts.isoformat()}
        self.notifications.append(entry)
        self.logs.append(entry)
        return entry

    def revoke_sessions(self, user: str, reason: str, ts: datetime) -> dict[str, Any]:
        self.revoked_sessions.add(user)
        entry = {"connector": "siem", "action": "revoke_sessions", "target": user, "reason": reason, "ts": ts.isoformat()}
        self.logs.append(entry)
        return entry

    def disable_user(self, user: str, reason: str, ts: datetime) -> dict[str, Any]:
        self.disabled_users.add(user)
        entry = {"connector": "siem", "action": "disable_user", "target": user, "reason": reason, "ts": ts.isoformat()}
        self.logs.append(entry)
        return entry

