"""Multi-seed evaluation runner comparing rule_only, manual_analyst, and resilientsoc."""

from __future__ import annotations

import json
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import yaml

from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from data.generators.scenario_b import generate_scenario_b_events
from eval.baselines import (
    run_manual_analyst_baseline,
    run_resilientsoc_setup,
    run_rule_only_baseline,
)


def _load_eval_config(config_path: Path) -> dict[str, Any]:
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def run_evaluation(
    seeds: list[int] | None = None,
    output_dir: Path = Path("eval/results"),
    config_path: Path = Path("config.yaml"),
    use_llm: bool = False,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Run all 3 setups x N seeds on Scenarios A and B, saving CSV and JSON summaries."""
    cfg = _load_eval_config(config_path)
    eval_seeds = seeds or [int(s) for s in cfg["simulation"]["eval_seeds"]]
    approval_delay = int(cfg["simulation"]["approval_delay_seconds"])
    contamination = float(cfg["detection"]["anomaly_contamination"])
    base_ts = datetime(2026, 1, 15, 0, 0, 0, tzinfo=timezone.utc)

    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for seed in eval_seeds:
            bg = generate_background_events(seed=seed, base_ts=base_ts)
            scenarios = {
                "scenario_a": sorted(bg + generate_scenario_a_events(seed=seed, base_ts=base_ts), key=lambda e: (e.ts, e.id)),
                "scenario_b": sorted(bg + generate_scenario_b_events(seed=seed, base_ts=base_ts), key=lambda e: (e.ts, e.id)),
            }

            for scen_name, events in scenarios.items():
                setups = {
                    "rule_only": run_rule_only_baseline(events),
                    "manual_analyst": run_manual_analyst_baseline(
                        events, seed=seed, approval_delay_seconds=approval_delay, contamination=contamination,
                    ),
                    "resilientsoc": run_resilientsoc_setup(
                        events, seed=seed, work_dir=tmp_dir / f"{scen_name}_{seed}", config_path=config_path, use_llm=use_llm,
                    ),
                }
                for setup_name, metrics in setups.items():
                    rows.append({
                        "scenario": scen_name,
                        "setup": setup_name,
                        "seed": seed,
                        **asdict(metrics),
                    })

    per_seed_df = pd.DataFrame(rows)
    metric_cols = [
        "alert_volume", "incident_count", "tp_incidents", "fp_incidents",
        "fp_rate", "precision", "recall", "mttd_seconds", "mttr_seconds", "analyst_effort",
    ]
    agg_rows: list[dict[str, Any]] = []
    for (scen, setup), group in per_seed_df.groupby(["scenario", "setup"], sort=True):
        entry: dict[str, Any] = {"scenario": scen, "setup": setup, "n_seeds": len(group)}
        for col in metric_cols:
            vals = group[col].dropna()
            entry[f"{col}_mean"] = round(float(vals.mean()), 4) if not vals.empty else None
            entry[f"{col}_std"] = round(float(vals.std(ddof=0)), 4) if not vals.empty else None
        agg_rows.append(entry)

    summary_df = pd.DataFrame(agg_rows)

    output_dir.mkdir(parents=True, exist_ok=True)
    per_seed_df.to_csv(output_dir / "per_seed_results.csv", index=False)
    summary_df.to_csv(output_dir / "summary.csv", index=False)
    (output_dir / "summary.json").write_text(
        json.dumps(
            {
                "seeds": eval_seeds,
                "approval_delay_seconds_param": approval_delay,
                "use_llm": use_llm,
                "results": agg_rows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return per_seed_df, summary_df

