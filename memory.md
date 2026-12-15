# ResilientSOC: Agent Memory
Last updated: 2026-12-14

## Current status
Phase: 10 (complete — all 10 phases done)
In progress: none
Next step: Optional live Ollama evaluation (`py -3.14 scripts/check_ollama.py` && `py -3.14 scripts/run_eval.py --use-llm`) on a host with Ollama running.

## Completed
- Phase 1: Repo skeleton, `config.yaml`, `pyproject.toml`, `soc/models.py`, `docs/architecture.md`, `docs/metrics_definition.md`, `scripts/check_ollama.py`, `tests/test_models.py` (6/6).
- Phase 2: `data/generators/background.py`, `scenario_a.py`, `scenario_b.py`, `data/cicids_loader.py`, `scripts/make_data.py`, `tests/test_data.py` (4/4).
- Phase 3: `soc/ingest.py`, 6 YAML rules (`soc/detect/rules/`), `soc/detect/rule_engine.py`, `soc/detect/anomaly.py`, `tests/test_rules.py` (9/9).
- Phase 4: `soc/correlate.py`, `tests/test_correlate.py` (3/3).
- Phase 5: `soc/triage/` (`fallback.py`, `sanitize.py`, `prompts.py`, `cache.py`, `tools.py`, `agent.py`), `tests/test_injection.py` (6/6).
- Phase 6: `playbooks/*.yaml`, `soc/policy.py`, `soc/connectors/`, `soc/audit.py`, `soc/store.py`, `soc/pipeline.py`, `tests/test_policy.py` (2/2), `tests/test_pipeline_e2e.py` (2/2).
- Phase 7: `soc/feedback.py`, `tests/test_feedback.py` (1/1).
- Phase 8: Flask web console (`app/shared.py`, `app/main.py`, `app/static/style.css`, `app/templates/{base,incidents,incident_detail,approvals,metrics}.html`, `tests/test_app.py`). Replaced Streamlit with a custom Swiss/industrial light-theme Flask UI.
- Phase 9: `eval/metrics.py`, `eval/baselines.py`, `eval/runner.py`, `scripts/run_eval.py`, `tests/test_eval.py` (1/1; 34/34 total).
- Phase 10: `docs/adversarial_robustness.md` (actual injection test results), `docs/governance.md` (NIST AI RMF 1.0 & CSF 2.0), `docs/business_value.md` (IBM Cost of a Data Breach 2024 + actual 5-seed simulation results).

## Decisions made
- Use `py -3.14` (Python 3.14.6) to satisfy the Python 3.11+ requirement.
- Serialize `Event.raw` as a JSON string in Parquet; `scripts/make_data.py` prepends repo root to `sys.path`.
- Kept `FlowAnomalyDetector` (CIC-IDS) and `BehaviorAnomalyDetector` (enterprise `Event`) separate.
- Enforce `sanitize_verdict` on every `Verdict`; escalate `block_ip` on internal `10.*` addresses to `high` risk in `policy.py`.
- Close SQLite connections explicitly in `SOCStore._connect()` via `@contextmanager`.

## Known issues / TODO
- `py -3.14 scripts/check_ollama.py` returned exit code 1 (`Port 11434 not allowed for HTTP (status code: 403)`) in this sandboxed environment; live Ollama inference was not run here.

## How to run
- Generate data: `py -3.14 scripts/make_data.py --seed 1`
- Run evaluation: `py -3.14 scripts/run_eval.py`
- Run all tests: `py -3.14 -m pytest -v`
- Run web console: `py -3.14 app/main.py` (then open http://127.0.0.1:5000)
- Check Ollama: `py -3.14 scripts/check_ollama.py`

## Notes for next session
- All 10 phases are complete and 34/34 tests pass. To benchmark with live `qwen2.5:7b-instruct`, run `ollama serve`, `ollama pull qwen2.5:7b-instruct`, then `py -3.14 scripts/run_eval.py --use-llm`.
