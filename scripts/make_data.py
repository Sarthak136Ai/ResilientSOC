"""Generate synthetic enterprise logs (Scenarios A & B), ground-truth labels, and CIC-IDS subset."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from data.cicids_loader import load_cicids_subset
from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from data.generators.scenario_b import generate_scenario_b_events
from soc.models import Event


def events_to_dataframe(events: list[Event]) -> pd.DataFrame:
    """Serialize Event objects into a Parquet-friendly DataFrame."""
    records: list[dict[str, Any]] = []
    for evt in events:
        row = evt.model_dump()
        row["raw"] = json.dumps(row["raw"], sort_keys=True)
        records.append(row)
    return pd.DataFrame(records)


def build_labels_summary(
    seed: int,
    scenario_a_events: list[Event],
    scenario_b_events: list[Event],
) -> dict[str, Any]:
    """Extract ground-truth attack metadata for evaluation."""
    atk_a = [e for e in scenario_a_events if e.label == "attack_a"]
    atk_b = [e for e in scenario_b_events if e.label == "attack_b"]
    return {
        "seed": seed,
        "scenario_a": {
            "total_events": len(scenario_a_events),
            "attack_events": len(atk_a),
            "attack_event_ids": [e.id for e in atk_a],
            "first_attack_ts": min(e.ts for e in atk_a).isoformat(),
            "last_attack_ts": max(e.ts for e in atk_a).isoformat(),
            "target_user": atk_a[0].user,
        },
        "scenario_b": {
            "total_events": len(scenario_b_events),
            "attack_events": len(atk_b),
            "attack_event_ids": [e.id for e in atk_b],
            "first_attack_ts": min(e.ts for e in atk_b).isoformat(),
            "last_attack_ts": max(e.ts for e in atk_b).isoformat(),
            "target_user": atk_b[0].user,
        },
    }


def generate_all(
    seed: int,
    output_dir: Path = Path("data/generated"),
    raw_dir: Path = Path("data/raw"),
    cicids_rows: int = 5000,
) -> dict[str, Path]:
    """Generate scenario parquet datasets, ground-truth labels, and optional CIC-IDS subset."""
    output_dir.mkdir(parents=True, exist_ok=True)
    base_ts = datetime(2026, 1, 15, 0, 0, 0, tzinfo=timezone.utc)

    bg_events = generate_background_events(seed=seed, base_ts=base_ts)
    atk_a = generate_scenario_a_events(seed=seed, base_ts=base_ts)
    atk_b = generate_scenario_b_events(seed=seed, base_ts=base_ts)

    scen_a_all = sorted(bg_events + atk_a, key=lambda e: (e.ts, e.id))
    scen_b_all = sorted(bg_events + atk_b, key=lambda e: (e.ts, e.id))

    outputs: dict[str, Path] = {}
    scen_a_path = output_dir / "scenario_a_events.parquet"
    scen_b_path = output_dir / "scenario_b_events.parquet"
    labels_path = output_dir / "labels.json"

    events_to_dataframe(scen_a_all).to_parquet(scen_a_path, index=False)
    events_to_dataframe(scen_b_all).to_parquet(scen_b_path, index=False)
    labels_path.write_text(
        json.dumps(build_labels_summary(seed, scen_a_all, scen_b_all), indent=2),
        encoding="utf-8",
    )

    outputs["scenario_a"] = scen_a_path
    outputs["scenario_b"] = scen_b_path
    outputs["labels"] = labels_path

    if list(raw_dir.glob("*.csv")):
        cicids_df = load_cicids_subset(raw_dir=raw_dir, max_rows=cicids_rows, seed=seed)
        cicids_path = output_dir / "cicids_subset.parquet"
        cicids_df.to_parquet(cicids_path, index=False)
        outputs["cicids"] = cicids_path

    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate ResilientSOC datasets.")
    parser.add_argument("--seed", type=int, default=1, help="Random seed for reproducibility")
    parser.add_argument("--output-dir", type=Path, default=Path("data/generated"))
    parser.add_argument("--raw-dir", type=Path, default=Path("data/raw"))
    parser.add_argument("--cicids-rows", type=int, default=5000)
    args = parser.parse_args()

    outputs = generate_all(
        seed=args.seed,
        output_dir=args.output_dir,
        raw_dir=args.raw_dir,
        cicids_rows=args.cicids_rows,
    )
    for name, path in outputs.items():
        print(f"[OK] {name}: {path}")


if __name__ == "__main__":
    main()
