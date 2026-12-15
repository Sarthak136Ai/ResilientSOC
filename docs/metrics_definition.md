# Metric Definitions

All metrics in ResilientSOC are computed using **simulated event timestamps** (`Event.ts`, `Alert.ts`, `Action.ts`), never wall-clock time. Multi-seed evaluations report **mean +/- std** across all configured seeds.

## Incident & Detection Metrics

- **True-Positive (TP) Incident**: An `Incident` containing at least one `Alert` whose `event_ids` reference an injected attack event (`label` in `{"attack_a", "attack_b"}`).
- **False-Positive (FP) Incident**: An `Incident` containing only alerts triggered by `benign` events.
- **Alert Volume**: Total number of `Alert` objects emitted during a run.
- **False-Positive (FP) Rate**: Fraction of emitted alerts (or incidents, reported separately) that contain no attack events.
- **Precision**: `TP_incidents / (TP_incidents + FP_incidents)` (0.0 if denominator is 0).
- **Recall**: Fraction of injected attack scenarios (or attack events, reported per scenario) covered by at least one TP incident.

## Timing Metrics

- **MTTD (Mean Time to Detect)**: Elapsed simulated time from the **first attacker event** (ground truth) to the **first alert** inside a TP incident.
- **MTTR (Mean Time to Respond)**: Elapsed simulated time from **detection time** (first alert in the TP incident) to **response action executed** (`Action.status == "executed"`).
  - *Note*: For actions requiring human approval, MTTR includes `approval_delay_seconds` from `config.yaml`. **Approval delay is a configurable simulation parameter, not an empirical measurement.**

## Operational Effort

- **Analyst Effort**: Mean number of alerts reviewed per true-positive incident (`total_alerts_in_reviewed_incidents / max(TP_incidents, 1)`).

