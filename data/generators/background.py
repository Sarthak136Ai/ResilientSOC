"""Deterministic background enterprise log generator with realistic noise."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from soc.models import Event

DEFAULT_USERS: list[dict[str, str]] = [
    {"user": "alice", "host": "ws-01", "ip": "10.0.2.11", "country": "US", "device_id": "dev-001"},
    {"user": "bob", "host": "ws-02", "ip": "10.0.2.12", "country": "US", "device_id": "dev-002"},
    {"user": "charlie", "host": "ws-03", "ip": "10.0.2.13", "country": "GB", "device_id": "dev-003"},
    {"user": "diana", "host": "ws-04", "ip": "10.0.2.14", "country": "CA", "device_id": "dev-004"},
    {"user": "evan", "host": "ws-05", "ip": "10.0.2.15", "country": "US", "device_id": "dev-005"},
    {"user": "fiona", "host": "ws-06", "ip": "10.0.2.16", "country": "DE", "device_id": "dev-006"},
    {"user": "george", "host": "ws-07", "ip": "10.0.2.17", "country": "US", "device_id": "dev-007"},
    {"user": "hannah", "host": "ws-08", "ip": "10.0.2.18", "country": "GB", "device_id": "dev-008"},
    {"user": "ivan", "host": "ws-09", "ip": "10.0.2.19", "country": "US", "device_id": "dev-009"},
    {"user": "julia", "host": "ws-10", "ip": "10.0.2.20", "country": "CA", "device_id": "dev-010"},
]

INTERNAL_SERVERS: list[dict[str, str]] = [
    {"host": "srv-web-01", "ip": "10.0.1.10"},
    {"host": "srv-app-01", "ip": "10.0.1.15"},
    {"host": "srv-app-02", "ip": "10.0.1.16"},
    {"host": "srv-db-01", "ip": "10.0.1.20"},
    {"host": "dc-01", "ip": "10.0.1.5"},
]

BENIGN_SENDERS: list[str] = [
    "hr@corp-internal.example",
    "it-helpdesk@corp-internal.example",
    "newsletter@trusted-vendor.example",
    "billing@cloud-provider.example",
]

BENIGN_PROCESSES: list[str] = ["chrome.exe", "outlook.exe", "teams.exe", "svchost.exe"]
BENIGN_PORTS: list[int] = [80, 443, 53, 8080]


def generate_background_events(
    seed: int,
    base_ts: datetime | None = None,
    num_events: int = 300,
) -> list[Event]:
    """Generate deterministic benign enterprise events over a 24-hour simulated window."""
    rng = random.Random(seed)
    start = base_ts or datetime(2026, 1, 15, 0, 0, 0, tzinfo=timezone.utc)
    events: list[Event] = []

    for idx in range(num_events):
        profile = rng.choice(DEFAULT_USERS)
        kind = rng.choices(["auth", "email", "network"], weights=[0.45, 0.20, 0.35], k=1)[0]

        # Most activity occurs during business hours (08:00-18:00), with ~8% off-hours noise.
        if rng.random() < 0.92:
            hour = rng.randint(8, 17)
        else:
            hour = rng.choice([1, 2, 3, 21, 22, 23])
        minute = rng.randint(0, 59)
        second = rng.randint(0, 59)
        ts = start + timedelta(hours=hour, minutes=minute, seconds=second)
        evt_id = f"bg-{seed}-{idx:05d}"

        if kind == "auth":
            # ~7% benign failed login noise; ~2% benign travel/VPN country noise
            auth_result = "failure" if rng.random() < 0.07 else "success"
            country = profile["country"]
            if rng.random() < 0.02:
                country = rng.choice(["FR", "NL", "JP"])
            events.append(
                Event(
                    id=evt_id,
                    ts=ts,
                    source="auth_idp",
                    user=profile["user"],
                    host=profile["host"],
                    ip=profile["ip"],
                    event_type="auth_login",
                    label="benign",
                    src_country=country,
                    device_id=profile["device_id"],
                    auth_result=auth_result,
                    raw={"note": "benign_auth", "mfa": auth_result == "success"},
                )
            )
        elif kind == "email":
            sender = rng.choice(BENIGN_SENDERS)
            clicked = rng.random() < 0.25
            events.append(
                Event(
                    id=evt_id,
                    ts=ts,
                    source="email_gateway",
                    user=profile["user"],
                    host=profile["host"],
                    ip=profile["ip"],
                    event_type="email_click" if clicked else "email_received",
                    label="benign",
                    email_sender=sender,
                    email_subject="Weekly company digest",
                    url_clicked="https://intranet.corp-internal.example/news" if clicked else None,
                    raw={"note": "benign_email"},
                )
            )
        else:
            srv = rng.choice(INTERNAL_SERVERS)
            events.append(
                Event(
                    id=evt_id,
                    ts=ts,
                    source="edr_network",
                    user=profile["user"],
                    host=profile["host"],
                    ip=profile["ip"],
                    event_type="net_connect",
                    label="benign",
                    src_host=profile["host"],
                    dst_host=srv["host"],
                    src_ip=profile["ip"],
                    dst_ip=srv["ip"],
                    dst_port=rng.choice(BENIGN_PORTS),
                    protocol="TCP",
                    process_name=rng.choice(BENIGN_PROCESSES),
                    bytes_sent=rng.randint(256, 8192),
                    raw={"note": "benign_net"},
                )
            )

    events.sort(key=lambda e: (e.ts, e.id))
    return events

