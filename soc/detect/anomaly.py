"""IsolationForest anomaly detectors for CIC-IDS flows and enterprise user behavior."""

from __future__ import annotations

import math
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score
from sklearn.preprocessing import StandardScaler

from soc.detect.rule_engine import extract_entities
from soc.models import Alert, Event


class FlowAnomalyDetector:
    """IsolationForest trained and evaluated strictly on CIC-IDS flow data."""

    def __init__(self, contamination: float = 0.02, seed: int = 42) -> None:
        self.contamination = contamination
        self.seed = seed
        self.scaler = StandardScaler()
        self.model = IsolationForest(contamination=contamination, random_state=seed)
        self.feature_cols: list[str] = []

    def fit(self, train_df: pd.DataFrame) -> None:
        """Fit scaler and IsolationForest on benign (or unlabeled) CIC-IDS flow features."""
        self.feature_cols = [
            c for c in train_df.select_dtypes(include=[np.number]).columns if c != "is_attack"
        ]
        benign_df = train_df[train_df["is_attack"] == 0] if "is_attack" in train_df.columns else train_df
        if benign_df.empty:
            benign_df = train_df
        x_scaled = self.scaler.fit_transform(benign_df[self.feature_cols].to_numpy())
        self.model.fit(x_scaled)

    def predict(self, df: pd.DataFrame) -> np.ndarray:
        """Return binary predictions (1 = anomaly, 0 = normal)."""
        x_scaled = self.scaler.transform(df[self.feature_cols].to_numpy())
        raw_preds = self.model.predict(x_scaled)
        return (raw_preds == -1).astype(int)

    def evaluate(self, test_df: pd.DataFrame) -> dict[str, float]:
        """Compute precision, recall, and anomaly rate on a labeled CIC-IDS split."""
        preds = self.predict(test_df)
        y_true = test_df["is_attack"].to_numpy()
        return {
            "precision": float(precision_score(y_true, preds, zero_division=0)),
            "recall": float(recall_score(y_true, preds, zero_division=0)),
            "anomaly_rate": float(preds.mean()),
        }


class BehaviorAnomalyDetector:
    """IsolationForest over enterprise Event behavioral features (Scenarios A & B)."""

    def __init__(self, contamination: float = 0.02, seed: int = 42) -> None:
        self.contamination = contamination
        self.seed = seed

    def _featurize(self, events: list[Event]) -> np.ndarray:
        seen_countries: dict[str, set[str]] = {}
        seen_devices: dict[str, set[str]] = {}
        rows: list[list[float]] = []

        for evt in events:
            user = evt.user or ""
            country_changed = 0.0
            device_changed = 0.0
            if user and evt.src_country:
                prev_c = seen_countries.setdefault(user, set())
                if prev_c and evt.src_country not in prev_c:
                    country_changed = 1.0
                prev_c.add(evt.src_country)
            if user and evt.device_id:
                prev_d = seen_devices.setdefault(user, set())
                if prev_d and evt.device_id not in prev_d:
                    device_changed = 1.0
                prev_d.add(evt.device_id)

            is_off_hour = 1.0 if evt.ts.hour < 6 or evt.ts.hour >= 21 else 0.0
            is_auth_fail = 1.0 if evt.auth_result == "failure" else 0.0
            is_lateral_port = 1.0 if evt.dst_port in {445, 5985, 3389, 22} else 0.0
            bytes_log = math.log1p(evt.bytes_sent or 0)
            is_susp_proc = 1.0 if (evt.process_name or "").lower() in {"psexec.exe", "wmic.exe", "powershell.exe"} else 0.0

            rows.append([
                float(evt.ts.hour),
                is_off_hour,
                is_auth_fail,
                country_changed,
                device_changed,
                is_lateral_port,
                bytes_log,
                is_susp_proc,
            ])

        return np.asarray(rows, dtype=float)

    def detect(self, events: list[Event], score_threshold: float | None = None) -> list[Alert]:
        """Fit on the event stream and emit Alerts for anomalous events."""
        if not events:
            return []
        ordered = sorted(events, key=lambda e: (e.ts, e.id))
        features = self._featurize(ordered)
        scaler = StandardScaler()
        x_scaled = scaler.fit_transform(features)

        model = IsolationForest(contamination=self.contamination, random_state=self.seed)
        model.fit(x_scaled)
        preds = model.predict(x_scaled)
        scores = model.decision_function(x_scaled)

        alerts: list[Alert] = []
        for idx, evt in enumerate(ordered):
            is_anom = preds[idx] == -1
            if score_threshold is not None:
                is_anom = is_anom and (scores[idx] <= score_threshold)
            if is_anom:
                alerts.append(
                    Alert(
                        id=f"alt-iforest-{len(alerts) + 1:04d}",
                        ts=evt.ts,
                        event_ids=[evt.id],
                        detector="model",
                        rule_id="isolation_forest_behavior",
                        severity="medium",
                        entities=extract_entities([evt]),
                    )
                )
        return alerts

