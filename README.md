# ResilientSOC

An AI-assisted, human-governed cyber-resilience prototype for reproducible SOC benchmarking.

## Quickstart

1. Verify Python 3.11+ and dependencies (`pip install -e .[dev]`).
2. Check local Ollama availability:
   ```bash
   python scripts/check_ollama.py
   ```
3. Run tests:
   ```bash
   pytest tests/test_models.py
   ```

See [docs/architecture.md](docs/architecture.md) and [docs/metrics_definition.md](docs/metrics_definition.md) for design and evaluation details.

