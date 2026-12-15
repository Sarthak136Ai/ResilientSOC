"""Loader for CIC-IDS flow CSV subsets (used ONLY for the anomaly model)."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

NON_FEATURE_COLS = {"Flow ID", "Src IP", "Dst IP", "Timestamp", "Label", "raw_label", "is_attack"}


def load_cicids_subset(
    raw_dir: Path,
    max_rows: int = 5000,
    seed: int = 1,
    nrows_per_file: int = 50000,
) -> pd.DataFrame:
    """Load a deterministic, cleaned subset of CIC-IDS flow CSVs from raw_dir.

    Strictly separate from synthetic enterprise logs (Scenarios A and B).
    """
    csv_files = sorted(raw_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CIC-IDS CSV files found in {raw_dir}")

    per_file_cap = max(1, max_rows // len(csv_files))
    sampled_frames: list[pd.DataFrame] = []

    for idx, csv_path in enumerate(csv_files):
        df = pd.read_csv(csv_path, nrows=nrows_per_file, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        if "Label" not in df.columns:
            continue

        df["raw_label"] = df["Label"].astype(str).str.strip()
        df["is_attack"] = (df["raw_label"].str.upper() != "BENIGN").astype(int)

        # Keep numeric flow features + labels
        numeric_cols = [
            c for c in df.select_dtypes(include=[np.number]).columns if c not in NON_FEATURE_COLS
        ]
        keep_cols = numeric_cols + ["raw_label", "is_attack"]
        clean_df = df[keep_cols].replace([np.inf, -np.inf], np.nan).dropna()
        if clean_df.empty:
            continue

        take = min(per_file_cap, len(clean_df))
        sampled_frames.append(clean_df.sample(n=take, random_state=seed + idx))

    if not sampled_frames:
        raise ValueError(f"No valid CIC-IDS rows loaded from {raw_dir}")

    combined = pd.concat(sampled_frames, ignore_index=True)
    if len(combined) > max_rows:
        combined = combined.sample(n=max_rows, random_state=seed).reset_index(drop=True)
    return combined

