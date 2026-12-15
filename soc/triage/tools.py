"""Mocked read-only enrichment tools for the SOC triage agent."""

from __future__ import annotations

import json
from typing import Any

from data.generators.background import DEFAULT_USERS, INTERNAL_SERVERS
from soc.models import Event

_USER_DIRECTORY: dict[str, dict[str, str]] = {u["user"]: u for u in DEFAULT_USERS}
_HOST_DIRECTORY: dict[str, dict[str, str]] = {
    **{u["host"]: {"host": u["host"], "ip": u["ip"], "role": "workstation", "owner": u["user"]} for u in DEFAULT_USERS},
    **{s["host"]: {"host": s["host"], "ip": s["ip"], "role": "server", "owner": "infra"} for s in INTERNAL_SERVERS},
}


def lookup_user(username: str) -> dict[str, Any]:
    """Return mocked enterprise directory metadata for a user."""
    profile = _USER_DIRECTORY.get(username)
    if not profile:
        return {"found": False, "username": username}
    return {
        "found": True,
        "username": username,
        "home_country": profile["country"],
        "primary_host": profile["host"],
        "known_device_id": profile["device_id"],
    }


def get_login_history(username: str, events: list[Event]) -> dict[str, Any]:
    """Return recent auth_login events for username from the simulated event stream."""
    logins = [
        {
            "ts": e.ts.isoformat(),
            "ip": e.ip,
            "country": e.src_country,
            "device_id": e.device_id,
            "result": e.auth_result,
        }
        for e in events
        if e.user == username and e.event_type == "auth_login"
    ]
    return {"username": username, "recent_logins": logins[-10:]}


def check_ip_reputation(ip: str) -> dict[str, Any]:
    """Return mocked IP threat-intel reputation."""
    if ip.startswith("10."):
        return {"ip": ip, "scope": "internal", "reputation": "benign", "score": 0}
    if ip.startswith("203.0.113."):
        return {"ip": ip, "scope": "external", "reputation": "suspicious_scanner", "score": 85}
    return {"ip": ip, "scope": "external", "reputation": "unknown", "score": 25}


def get_host_info(hostname: str) -> dict[str, Any]:
    """Return mocked asset inventory info for a host."""
    info = _HOST_DIRECTORY.get(hostname)
    if not info:
        return {"found": False, "hostname": hostname}
    return {"found": True, **info}


OLLAMA_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "lookup_user",
            "description": "Look up a user's home country, primary workstation, and known device ID.",
            "parameters": {
                "type": "object",
                "properties": {"username": {"type": "string"}},
                "required": ["username"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_login_history",
            "description": "Get recent login history for a username.",
            "parameters": {
                "type": "object",
                "properties": {"username": {"type": "string"}},
                "required": ["username"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_ip_reputation",
            "description": "Check mocked threat-intelligence reputation for an IP address.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_host_info",
            "description": "Get asset role and owner information for a hostname.",
            "parameters": {
                "type": "object",
                "properties": {"hostname": {"type": "string"}},
                "required": ["hostname"],
            },
        },
    },
]


def dispatch_tool(name: str, arguments: dict[str, Any], events: list[Event]) -> str:
    """Execute a read-only triage tool and return JSON-encoded output."""
    if name == "lookup_user":
        res = lookup_user(str(arguments.get("username", "")))
    elif name == "get_login_history":
        res = get_login_history(str(arguments.get("username", "")), events)
    elif name == "check_ip_reputation":
        res = check_ip_reputation(str(arguments.get("ip", "")))
    elif name == "get_host_info":
        res = get_host_info(str(arguments.get("hostname", "")))
    else:
        res = {"error": f"Unknown tool: {name}"}
    return json.dumps(res, sort_keys=True)

