"""Scenario B generator: lateral movement across internal hosts."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from data.generators.background import DEFAULT_USERS, INTERNAL_SERVERS
from soc.models import Event


def generate_scenario_b_events(
    seed: int,
    base_ts: datetime | None = None,
) -> list[Event]:
    """Generate deterministic Scenario B (lateral movement) events."""
    rng = random.Random(seed + 202)
    start = base_ts or datetime(2026, 1, 15, 0, 0, 0, tzinfo=timezone.utc)
    pivot = rng.choice(DEFAULT_USERS[4:8])

    # Odd-hour lateral movement starting around 02:15 UTC
    t0 = start + timedelta(hours=2, minutes=rng.randint(10, 35))

    events: list[Event] = [
        Event(
            id=f"scenb-{seed}-000",
            ts=t0,
            source="auth_idp",
            user=pivot["user"],
            host=pivot["host"],
            ip=pivot["ip"],
            event_type="auth_login",
            label="attack_b",
            src_country=pivot["country"],
            device_id=pivot["device_id"],
            auth_result="success",
            raw={"note": "odd_hour_interactive_logon"},
        ),
        Event(
            id=f"scenb-{seed}-001",
            ts=t0 + timedelta(minutes=2),
            source="edr_process",
            user=pivot["user"],
            host=pivot["host"],
            ip=pivot["ip"],
            event_type="process_launch",
            label="attack_b",
            src_host=pivot["host"],
            src_ip=pivot["ip"],
            process_name="powershell.exe",
            raw={"cmdline": "powershell -enc SQBuAHYAbwBrAGUALQBTAG0AYgBTAGMAYQBuAA=="},
        ),
    ]

    # Host fan-out: SMB (445) / WinRM (5985) probing across multiple internal servers
    targets = INTERNAL_SERVERS[:4]
    for idx, srv in enumerate(targets):
        events.append(
            Event(
                id=f"scenb-{seed}-{2 + idx:03d}",
                ts=t0 + timedelta(minutes=3, seconds=idx * 20),
                source="edr_network",
                user=pivot["user"],
                host=pivot["host"],
                ip=pivot["ip"],
                event_type="smb_connect",
                label="attack_b",
                src_host=pivot["host"],
                dst_host=srv["host"],
                src_ip=pivot["ip"],
                dst_ip=srv["ip"],
                dst_port=445 if idx % 2 == 0 else 5985,
                protocol="TCP",
                process_name="psexec.exe" if idx % 2 == 0 else "wmic.exe",
                bytes_sent=rng.randint(16384, 65536),
                raw={"lateral_hop": idx + 1},
            )
        )

    # Final remote execution on domain controller
    dc = INTERNAL_SERVERS[4]
    events.append(
        Event(
            id=f"scenb-{seed}-006",
            ts=t0 + timedelta(minutes=6),
            source="edr_network",
            user=pivot["user"],
            host=dc["host"],
            ip=dc["ip"],
            event_type="remote_exec",
            label="attack_b",
            src_host=pivot["host"],
            dst_host=dc["host"],
            src_ip=pivot["ip"],
            dst_ip=dc["ip"],
            dst_port=445,
            protocol="TCP",
            process_name="psexec.exe",
            bytes_sent=131072,
            raw={"target_role": "domain_controller"},
        )
    )

    events.sort(key=lambda e: (e.ts, e.id))
    return events

