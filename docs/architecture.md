# ResilientSOC Architecture

ResilientSOC is an AI-assisted, human-governed cyber-resilience prototype designed for reproducible benchmarking against rule-only and manual-analyst baselines.

## Pipeline Overview

```
Synthetic Logs ──▶ Ingest ──▶ Detect (Sigma Rules + IsolationForest)
                                      │
                                      ▼
Audit & Feedback ◀── Connectors ◀── Policy Gate ◀── Triage (Ollama / Fallback) ◀── Correlate
```

1. **Ingest (`soc/ingest.py`)**: Loads normalized `Event` records with simulated timestamps (`ts`).
2. **Detect (`soc/detect/`)**:
   - **Rule Engine (`rule_engine.py`)**: Evaluates deterministic YAML rules (`rules/*.yaml`).
   - **Anomaly Detector (`anomaly.py`)**: `IsolationForest` trained on CIC-IDS flow data (for flow-level baseline) and user-behavior features; kept strictly separate from synthetic scenario evaluation datasets.
3. **Correlate (`soc/correlate.py`)**: Builds an entity graph (`networkx`) over alerts within a configurable time window and extracts connected components into `Incident` objects.
4. **Triage (`soc/triage/`)**:
   - **LLM Agent (`agent.py`)**: Queries local Ollama (`config.yaml` model, temperature 0, JSON schema structured output) with read-only tools (`tools.py`, max 4 calls). All log/email fields are isolated as untrusted data (`sanitize.py`).
   - **Fallback (`fallback.py`)**: Deterministic template triage used when Ollama is disabled, unreachable, or fails schema validation after one retry.
   - **Cache (`cache.py`)**: Disk cache keyed by `hash(incident_content + model + prompt_version)`.
5. **Policy Gate (`soc/policy.py`)**: Deterministic engine mapping `Verdict.recommended_actions` against `playbooks/*.yaml` and risk levels:
   - Low risk -> auto-executed via mock connectors.
   - Medium/High risk -> queued as `pending` for human approval.
6. **Connectors (`soc/connectors/`)**: Mock SIEM, EDR, and firewall connectors that mutate simulated state and emit log records.
7. **Audit & Feedback (`soc/audit.py`, `soc/feedback.py`, `soc/store.py`)**: Append-only JSONL decision log, SQLite state store, and analyst false-positive feedback loop.

## Non-Negotiable Invariants

- **LLM recommends, code decides**: The LLM never executes actions directly; `policy.py` enforces playbooks and risk gates.
- **Untrusted data isolation**: Log and email strings are placed in delimited data blocks, never prompt instructions, and outputs must pass Pydantic `Verdict` validation.
- **End-to-end determinism**: Every generator, model, and evaluation run is seeded; all metrics use simulated timestamps rather than wall-clock time.

