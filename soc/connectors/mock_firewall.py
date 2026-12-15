"""Mock Firewall connector for IP blocking."""

from __future__ import annotations

from datetime import datetime
from typing import Any


class MockFirewall:
    """Simulated perimeter firewall connector mutating in-memory blocklist state."""

    def __init__(self) -> None:
        self.blocked_ips: set[str] = set()
        self.logs: list[dict[str, Any]] = []

    def block_ip(self, ip: str, reason: str, ts: datetime) -> dict[str, Any]:
        self.blocked_ips.add(ip)
        entry = {"connector": "firewall", "action": "block_ip", "target": ip, "reason": reason, "ts": ts.isoformat()}
        self.logs.append(entry)
        return entry

