"""Shared helpers for the ResilientSOC Streamlit dashboard."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from soc.audit import AuditLogger
from soc.connectors import ConnectorHub
from soc.store import SOCStore


def load_config(config_path: Path = REPO_ROOT / "config.yaml") -> dict[str, Any]:
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def get_store() -> SOCStore:
    cfg = load_config()
    db_path = REPO_ROOT / cfg["storage"]["db_path"]
    return SOCStore(db_path)


def get_audit() -> AuditLogger:
    cfg = load_config()
    audit_path = REPO_ROOT / cfg["storage"]["audit_log_path"]
    return AuditLogger(audit_path)


def get_connector_hub(session_state: Any) -> ConnectorHub:
    if "connector_hub" not in session_state:
        session_state["connector_hub"] = ConnectorHub()
    return session_state["connector_hub"]

