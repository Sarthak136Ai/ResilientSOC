"""SQLite persistence layer for alerts, incidents, verdicts, actions, and feedback."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from soc.models import Action, Alert, Incident, Verdict


class SOCStore:
    """Thin stdlib sqlite3 store for ResilientSOC state."""

    def __init__(self, db_path: Path = Path("data/generated/resilientsoc.db")) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    detector TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    first_ts TEXT NOT NULL,
                    last_ts TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS verdicts (
                    incident_id TEXT PRIMARY KEY,
                    confidence REAL NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS actions (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    status TEXT NOT NULL,
                    decided_by TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    ts TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    note TEXT NOT NULL,
                    ts TEXT NOT NULL
                );
                """
            )

    def save_alerts(self, alerts: list[Alert]) -> None:
        with self._connect() as conn:
            for a in alerts:
                conn.execute(
                    "INSERT OR REPLACE INTO alerts (id, ts, detector, rule_id, severity, payload) VALUES (?, ?, ?, ?, ?, ?)",
                    (a.id, a.ts.isoformat(), a.detector, a.rule_id, a.severity, a.model_dump_json()),
                )

    def save_incident(self, incident: Incident) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO incidents (id, first_ts, last_ts, status, payload) VALUES (?, ?, ?, ?, ?)",
                (incident.id, incident.first_ts.isoformat(), incident.last_ts.isoformat(), incident.status, incident.model_dump_json()),
            )

    def save_verdict(self, verdict: Verdict) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO verdicts (incident_id, confidence, payload) VALUES (?, ?, ?)",
                (verdict.incident_id, verdict.confidence, verdict.model_dump_json()),
            )

    def save_action(self, action: Action, incident_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO actions
                (id, incident_id, type, target, risk_level, status, decided_by, reason, ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action.id, incident_id, action.type, action.target,
                    action.risk_level, action.status, action.decided_by,
                    action.reason, action.ts.isoformat(),
                ),
            )

    def get_alerts(self) -> list[Alert]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload FROM alerts ORDER BY ts, id").fetchall()
        return [Alert.model_validate_json(r["payload"]) for r in rows]

    def get_incidents(self) -> list[Incident]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload FROM incidents ORDER BY first_ts, id").fetchall()
        return [Incident.model_validate_json(r["payload"]) for r in rows]

    def get_verdict(self, incident_id: str) -> Verdict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT payload FROM verdicts WHERE incident_id = ?", (incident_id,)).fetchone()
        return Verdict.model_validate_json(row["payload"]) if row else None

    def get_actions(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute("SELECT * FROM actions WHERE status = ? ORDER BY ts, id", (status,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM actions ORDER BY ts, id").fetchall()
        return [dict(r) for r in rows]

    def add_feedback(self, incident_id: str, rule_id: str, verdict: str, note: str, ts: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO feedback (incident_id, rule_id, verdict, note, ts) VALUES (?, ?, ?, ?, ?)",
                (incident_id, rule_id, verdict, note, ts),
            )

    def get_feedback(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM feedback ORDER BY id").fetchall()
        return [dict(r) for r in rows]

