"""Determinism and schema tests for Phase 2 data generators and CIC-IDS loader."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from data.cicids_loader import load_cicids_subset
from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from data.generators.scenario_b import generate_scenario_b_events
from scripts.make_data import generate_all


def test_background_generator_determinism() -> None:
    run1 = generate_background_events(seed=7, num_events=50)
    run2 = generate_background_events(seed=7, num_events=50)
    run3 = generate_background_events(seed=8, num_events=50)

    assert run1 == run2
    assert [e.ts for e in run1] != [e.ts for e in run3]
    assert all(e.label == "benign" for e in run1)


def test_scenario_a_and_b_determinism() -> None:
    a1 = generate_scenario_a_events(seed=1)
    a2 = generate_scenario_a_events(seed=1)
    a3 = generate_scenario_a_events(seed=2)
    assert a1 == a2
    assert a1 != a3
    assert all(e.label == "attack_a" for e in a1)
    assert any(e.event_type == "email_click" for e in a1)
    assert any(e.auth_result == "success" and e.src_country in {"RU", "KP", "IR"} for e in a1)

    b1 = generate_scenario_b_events(seed=1)
    b2 = generate_scenario_b_events(seed=1)
    b3 = generate_scenario_b_events(seed=2)
    assert b1 == b2
    assert b1 != b3
    assert all(e.label == "attack_b" for e in b1)
    assert any(e.dst_port == 445 for e in b1)


def test_cicids_loader_determinism_and_cleaning(tmp_path: Path) -> None:
    csv_path = tmp_path / "sample.csv"
    csv_path.write_text(
        "Flow ID, Src IP, Dst IP, Flow Duration, Total Fwd Packet, Label\n"
        "1,10.0.0.1,10.0.0.2,100,5,BENIGN\n"
        "2,10.0.0.1,10.0.0.3,200,10,Bot\n"
        "3,10.0.0.2,10.0.0.4,inf,2,BENIGN\n"
        "4,10.0.0.3,10.0.0.5,300,8,DDoS\n",
        encoding="utf-8",
    )
    df1 = load_cicids_subset(raw_dir=tmp_path, max_rows=2, seed=42)
    df2 = load_cicids_subset(raw_dir=tmp_path, max_rows=2, seed=42)

    assert df1.equals(df2)
    assert len(df1) == 2
    assert "is_attack" in df1.columns
    assert set(df1["is_attack"].unique()).issubset({0, 1})
    assert "Src IP" not in df1.columns


def test_generate_all_produces_parquet_and_labels(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "flows.csv").write_text(
        "Flow Duration,Total Fwd Packet,Label\n100,4,BENIGN\n250,12,PortScan\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "generated"
    outputs = generate_all(seed=1, output_dir=out_dir, raw_dir=raw_dir, cicids_rows=2)

    assert outputs["scenario_a"].exists()
    assert outputs["scenario_b"].exists()
    assert outputs["labels"].exists()
    assert outputs["cicids"].exists()

    df_a = pd.read_parquet(outputs["scenario_a"])
    df_b = pd.read_parquet(outputs["scenario_b"])
    labels = json.loads(outputs["labels"].read_text(encoding="utf-8"))

    assert (df_a["label"] == "attack_a").sum() == labels["scenario_a"]["attack_events"]
    assert (df_b["label"] == "attack_b").sum() == labels["scenario_b"]["attack_events"]

