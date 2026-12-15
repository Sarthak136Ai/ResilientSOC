"""Shared helpers for the ResilientSOC Flask web application."""

from __future__ import annotations

import os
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

_CONNECTOR_HUB = ConnectorHub()


def load_config(config_path: Path = REPO_ROOT / "config.yaml") -> dict[str, Any]:
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def get_store() -> SOCStore:
    cfg = load_config()
    if os.environ.get("VERCEL"):
        return SOCStore(Path("/tmp/resilientsoc/resilientsoc.db"))
    return SOCStore(REPO_ROOT / cfg["storage"]["db_path"])


def get_audit() -> AuditLogger:
    cfg = load_config()
    if os.environ.get("VERCEL"):
        return AuditLogger(Path("/tmp/resilientsoc/audit.jsonl"))
    return AuditLogger(REPO_ROOT / cfg["storage"]["audit_log_path"])


def get_connector_hub() -> ConnectorHub:
    return _CONNECTOR_HUB


def set_connector_hub(hub: ConnectorHub) -> None:
    global _CONNECTOR_HUB
    _CONNECTOR_HUB = hub
