"""Unit and integration tests for Phase 9 evaluation metrics, baselines, and runner."""

from __future__ import annotations

import json
from pathlib import Path

from eval.runner import run_evaluation


def test_run_evaluation_produces_three_setups_and_files(tmp_path: Path) -> None:
    per_seed_df, summary_df = run_evaluation(seeds=[1, 2], output_dir=tmp_path, use_llm=False)

    # 2 seeds x 2 scenarios x 3 setups = 12 rows
    assert len(per_seed_df) == 12
    assert set(per_seed_df["setup"].unique()) == {"rule_only", "manual_analyst", "resilientsoc"}
    assert set(per_seed_df["scenario"].unique()) == {"scenario_a", "scenario_b"}
    assert len(summary_df) == 6

    assert (tmp_path / "per_seed_results.csv").exists()
    assert (tmp_path / "summary.csv").exists()
    assert (tmp_path / "summary.json").exists()

    summary_json = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert summary_json["seeds"] == [1, 2]
    assert summary_json["approval_delay_seconds_param"] == 300

    # ResilientSOC should achieve 1.0 recall and collapse alerts into fewer incidents than manual_analyst
    for scen in ("scenario_a", "scenario_b"):
        rs = summary_df[(summary_df["scenario"] == scen) & (summary_df["setup"] == "resilientsoc")].iloc[0]
        ma = summary_df[(summary_df["scenario"] == scen) & (summary_df["setup"] == "manual_analyst")].iloc[0]
        assert rs["recall_mean"] == 1.0
        assert rs["tp_incidents_mean"] == 1.0
        assert rs["incident_count_mean"] < ma["incident_count_mean"]
