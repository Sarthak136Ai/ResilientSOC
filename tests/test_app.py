"""Integration tests for the ResilientSOC Flask web application."""

from __future__ import annotations

from pathlib import Path

import yaml

from app import shared
from app.main import create_app


def test_flask_routes_end_to_end(tmp_path: Path, monkeypatch) -> None:
    cfg_path = tmp_path / "config.yaml"
    cfg = {
        "llm": {
            "provider": "ollama",
            "host": "http://localhost:11434",
            "model": "qwen2.5:7b-instruct",
            "temperature": 0,
            "max_tool_calls": 4,
            "prompt_version": "v1",
            "cache_dir": str(tmp_path / "llm_cache"),
        },
        "simulation": {
            "default_seed": 1,
            "eval_seeds": [1],
            "approval_delay_seconds": 300,
        },
        "detection": {
            "anomaly_contamination": 0.02,
            "anomaly_score_threshold": -0.1,
            "correlation_window_seconds": 3600,
        },
        "storage": {
            "db_path": str(tmp_path / "soc.db"),
            "audit_log_path": str(tmp_path / "audit.jsonl"),
        },
    }
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    monkeypatch.setattr(shared, "load_config", lambda: cfg)
    monkeypatch.setattr("app.main.load_config", lambda: cfg)
    monkeypatch.setattr("app.main.get_store", lambda: shared.SOCStore(tmp_path / "soc.db"))
    monkeypatch.setattr("app.main.get_audit", lambda: shared.AuditLogger(tmp_path / "audit.jsonl"))

    flask_app = create_app()
    flask_app.config["TESTING"] = True
    client = flask_app.test_client()

    # Empty state pages render cleanly
    assert client.get("/incidents").status_code == 200
    assert client.get("/approvals").status_code == 200
    assert client.get("/metrics").status_code == 200

    # Run pipeline on scenario_a (if generated parquet exists)
    if (shared.REPO_ROOT / "data" / "generated" / "scenario_a_events.parquet").exists():
        resp = client.post(
            "/run",
            data={"scenario": "scenario_a", "seed": "1", "apply_feedback": "on"},
            follow_redirects=True,
        )
        assert resp.status_code == 200
        assert b"inc-0001" in resp.data

        detail = client.get("/incidents/inc-0001")
        assert detail.status_code == 200
        assert b"Alert Timeline" in detail.data

        approvals = client.get("/approvals")
        assert approvals.status_code == 200
        assert b"Action Approvals" in approvals.data

