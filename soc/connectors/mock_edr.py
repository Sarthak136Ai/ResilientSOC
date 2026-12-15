"""Mock EDR connector for host isolation."""

from __future__ import annotations

from datetime import datetime
from typing import Any


class MockEDR:
    """Simulated EDR connector mutating in-memory host isolation state."""

    def __init__(self) -> None:
        self.isolated_hosts: set[str] = set()
        self.logs: list[dict[str, Any]] = []

    def isolate_host(self, host: str, reason: str, ts: datetime) -> dict[str, Any]:
        self.isolated_hosts.add(host)
        entry = {"connector": "edr", "action": "isolate_host", "target": host, "reason": reason, "ts": ts.isoformat()}
        self.logs.append(entry)
        return entry

