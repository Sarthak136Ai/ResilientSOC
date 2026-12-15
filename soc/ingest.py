"""Ingest normalized Event records from Parquet or JSONL files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from soc.models import Event


def _clean_optional(value: Any) -> Any:
    """Convert pandas/pyarrow NA values to Python None."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    if pd.isna(value):
        return None
    return value


def load_events_from_parquet(path: Path) -> list[Event]:
    """Load and validate Event records from a Parquet file, sorted by (ts, id)."""
    df = pd.read_parquet(path)
    events: list[Event] = []
    for record in df.to_dict(orient="records"):
        cleaned: dict[str, Any] = {k: _clean_optional(v) for k, v in record.items()}
        raw_val = cleaned.get("raw")
        if isinstance(raw_val, str):
            cleaned["raw"] = json.loads(raw_val) if raw_val else {}
        elif raw_val is None:
            cleaned["raw"] = {}
        events.append(Event.model_validate(cleaned))

    events.sort(key=lambda e: (e.ts, e.id))
    return events

