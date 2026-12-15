"""Verify that the local Ollama server is running and the configured model is available."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import ollama
import yaml


def load_llm_config(config_path: Path) -> dict[str, Any]:
    """Load the LLM section from config.yaml."""
    with config_path.open("r", encoding="utf-8") as handle:
        data: dict[str, Any] = yaml.safe_load(handle)
    return data["llm"]


def check_ollama(config_path: Path = Path("config.yaml")) -> int:
    """Check Ollama server connectivity and model availability. Returns exit code."""
    llm_cfg = load_llm_config(config_path)
    host: str = llm_cfg["host"]
    model: str = llm_cfg["model"]

    client = ollama.Client(host=host)
    try:
        response = client.list()
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Cannot reach Ollama server at {host}: {exc}")
        print("Fix: Start Ollama with `ollama serve` (or launch the Ollama desktop app).")
        return 1

    available: list[str] = []
    for item in response.get("models", []):
        name = item.get("model") or item.get("name")
        if name:
            available.append(name)

    if model not in available and not any(m.startswith(f"{model}:") for m in available):
        print(f"[ERROR] Model '{model}' is not pulled on {host}.")
        print(f"Available models: {available or ['(none)']}")
        print(f"Fix: Run `ollama pull {model}`")
        return 1

    print(f"[OK] Ollama server at {host} is reachable and model '{model}' is available.")
    return 0


if __name__ == "__main__":
    sys.exit(check_ollama())

