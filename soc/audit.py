"""Append-only JSONL audit log for policy decisions, approvals, and connector executions."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


class AuditLogger:
    """Append-only audit trail recording who/what, why, and simulated timestamp."""

    def __init__(self, log_path: Path = Path("data/generated/audit.jsonl")) -> None:
        self.log_path = log_path

    def record(
        self,
        actor: str,
        event: str,
        target: str,
        reason: str,
        ts: datetime,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": ts.isoformat(),
            "actor": actor,
            "event": event,
            "target": target,
            "reason": reason,
            "details": details or {},
        }
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def read_all(self) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

