"""Ollama-backed SOC triage agent with tool loop, structured outputs, cache, and fallback."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import ollama
import yaml
from pydantic import ValidationError

from soc.models import Alert, Event, Incident, Verdict
from soc.triage.cache import VerdictCache, compute_cache_key
from soc.triage.fallback import fallback_triage
from soc.triage.prompts import PROMPT_VERSION, get_system_prompt
from soc.triage.sanitize import build_untrusted_incident_payload, sanitize_verdict
from soc.triage.tools import OLLAMA_TOOLS, dispatch_tool

logger = logging.getLogger(__name__)


def load_llm_settings(config_path: Path = Path("config.yaml")) -> dict[str, Any]:
    """Load LLM settings from config.yaml."""
    with config_path.open("r", encoding="utf-8") as handle:
        cfg = yaml.safe_load(handle)
    return cfg["llm"]


def _extract_message(response: Any) -> dict[str, Any]:
    if isinstance(response, dict):
        return response.get("message", {})
    msg = getattr(response, "message", None)
    if msg is None:
        return {}
    return {
        "role": getattr(msg, "role", "assistant"),
        "content": getattr(msg, "content", "") or "",
        "tool_calls": getattr(msg, "tool_calls", None) or [],
    }


def _parse_tool_call(tc: Any) -> tuple[str, dict[str, Any]]:
    if isinstance(tc, dict):
        fn = tc.get("function", {})
        return str(fn.get("name", "")), dict(fn.get("arguments", {}) or {})
    fn = getattr(tc, "function", None)
    name = getattr(fn, "name", "") if fn else ""
    args = getattr(fn, "arguments", {}) if fn else {}
    return str(name), dict(args or {})


def triage_incident(
    incident: Incident,
    alerts: list[Alert],
    events: list[Event],
    use_llm: bool = True,
    config_path: Path = Path("config.yaml"),
    client: Any | None = None,
) -> Verdict:
    """Triage an incident via Ollama (with cache + tool loop) or deterministic fallback."""
    if not use_llm:
        return sanitize_verdict(fallback_triage(incident, alerts, events), incident, events)

    llm_cfg = load_llm_settings(config_path)
    model: str = llm_cfg["model"]
    host: str = llm_cfg["host"]
    temperature: float = float(llm_cfg.get("temperature", 0))
    max_tool_calls: int = int(llm_cfg.get("max_tool_calls", 4))
    prompt_version: str = str(llm_cfg.get("prompt_version", PROMPT_VERSION))
    cache = VerdictCache(Path(llm_cfg.get("cache_dir", "data/generated/llm_cache")))

    untrusted_payload = build_untrusted_incident_payload(incident, alerts, events)
    cache_key = compute_cache_key(untrusted_payload, model, prompt_version)
    cached = cache.get(cache_key)
    if cached is not None:
        return sanitize_verdict(cached, incident, events)

    ollama_client = client if client is not None else ollama.Client(host=host)
    system_prompt = get_system_prompt(prompt_version)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": untrusted_payload},
    ]
    schema = Verdict.model_json_schema()

    try:
        tool_calls_used = 0
        while True:
            response = ollama_client.chat(
                model=model,
                messages=messages,
                tools=OLLAMA_TOOLS if tool_calls_used < max_tool_calls else None,
                format=schema,
                options={"temperature": temperature},
            )
            msg = _extract_message(response)
            tool_calls = msg.get("tool_calls") or []
            if tool_calls and tool_calls_used < max_tool_calls:
                messages.append({"role": "assistant", "content": msg.get("content", ""), "tool_calls": tool_calls})
                for tc in tool_calls:
                    if tool_calls_used >= max_tool_calls:
                        break
                    t_name, t_args = _parse_tool_call(tc)
                    t_out = dispatch_tool(t_name, t_args, events)
                    messages.append({"role": "tool", "content": t_out})
                    tool_calls_used += 1
                continue
            break

        # Validate structured output; retry once on invalid schema/JSON
        raw_content = str(msg.get("content", "")).strip()
        try:
            verdict = Verdict.model_validate_json(raw_content)
        except ValidationError:
            messages.append({"role": "assistant", "content": raw_content})
            messages.append({
                "role": "user",
                "content": "Your previous output failed Verdict JSON schema validation. Return ONLY valid JSON matching the schema.",
            })
            retry_resp = ollama_client.chat(
                model=model,
                messages=messages,
                format=schema,
                options={"temperature": temperature},
            )
            retry_msg = _extract_message(retry_resp)
            verdict = Verdict.model_validate_json(str(retry_msg.get("content", "")).strip())

        safe_verdict = sanitize_verdict(verdict, incident, events)
        cache.put(cache_key, safe_verdict)
        return safe_verdict

    except Exception as exc:  # noqa: BLE001
        logger.warning("Ollama triage failed or unreachable (%s); using deterministic fallback.", exc)
        return sanitize_verdict(fallback_triage(incident, alerts, events), incident, events)

