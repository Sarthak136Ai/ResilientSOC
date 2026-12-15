"""Disk cache for LLM triage verdicts keyed by hash(incident_content + model + prompt_version)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from soc.models import Verdict


def compute_cache_key(incident_content: str, model: str, prompt_version: str) -> str:
    """Compute deterministic SHA-256 cache key."""
    material = f"{prompt_version}\n{model}\n{incident_content}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class VerdictCache:
    """Simple JSON-on-disk cache for Verdict objects."""

    def __init__(self, cache_dir: Path = Path("data/generated/llm_cache")) -> None:
        self.cache_dir = cache_dir

    def _path_for(self, key: str) -> Path:
        return self.cache_dir / f"{key}.json"

    def get(self, key: str) -> Verdict | None:
        path = self._path_for(key)
        if not path.exists():
            return None
        return Verdict.model_validate_json(path.read_text(encoding="utf-8"))

    def put(self, key: str, verdict: Verdict) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._path_for(key).write_text(verdict.model_dump_json(indent=2), encoding="utf-8")

