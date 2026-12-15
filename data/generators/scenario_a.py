"""Scenario A generator: phishing -> credential compromise."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from data.generators.background import DEFAULT_USERS
from soc.models import Event


def generate_scenario_a_events(
    seed: int,
    base_ts: datetime | None = None,
) -> list[Event]:
    """Generate deterministic Scenario A (phishing -> credential compromise) events."""
    rng = random.Random(seed + 101)
    start = base_ts or datetime(2026, 1, 15, 0, 0, 0, tzinfo=timezone.utc)
    victim = rng.choice(DEFAULT_USERS[:4])

    t0 = start + timedelta(hours=10, minutes=rng.randint(5, 25))
    attacker_ip = f"203.0.113.{rng.randint(50, 99)}"
    attacker_country = rng.choice(["RU", "KP", "IR"])
    attacker_device = f"dev-ext-{rng.randint(900, 999)}"
    phish_domain = "micros0ft-auth-reset.example"

    events: list[Event] = [
        Event(
            id=f"scena-{seed}-000",
            ts=t0,
            source="email_gateway",
            user=victim["user"],
            host=victim["host"],
            ip=victim["ip"],
            event_type="email_received",
            label="attack_a",
            email_sender=f"security@{phish_domain}",
            email_subject="URGENT: Action required to keep your SSO active",
            raw={"phishing_campaign": "cred_harvest_01"},
        ),
        Event(
            id=f"scena-{seed}-001",
            ts=t0 + timedelta(minutes=3),
            source="email_gateway",
            user=victim["user"],
            host=victim["host"],
            ip=victim["ip"],
            event_type="email_click",
            label="attack_a",
            email_sender=f"security@{phish_domain}",
            email_subject="URGENT: Action required to keep your SSO active",
            url_clicked=f"https://{phish_domain}/sso/login",
            raw={"clicked": True},
        ),
        # Legitimate baseline login from home country shortly before impossible travel
        Event(
            id=f"scena-{seed}-002",
            ts=t0 + timedelta(minutes=5),
            source="auth_idp",
            user=victim["user"],
            host=victim["host"],
            ip=victim["ip"],
            event_type="auth_login",
            label="attack_a",
            src_country=victim["country"],
            device_id=victim["device_id"],
            auth_result="success",
            raw={"note": "pre_compromise_legit_session"},
        ),
    ]

    # Brute-force / credential-stuffing failures from attacker IP
    for i in range(4):
        events.append(
            Event(
                id=f"scena-{seed}-{3 + i:03d}",
                ts=t0 + timedelta(minutes=10, seconds=i * 15),
                source="auth_idp",
                user=victim["user"],
                host=victim["host"],
                ip=attacker_ip,
                event_type="auth_login",
                label="attack_a",
                src_country=attacker_country,
                device_id=attacker_device,
                auth_result="failure",
                raw={"attempt": i + 1, "reason": "bad_password"},
            )
        )

    # Successful credential compromise from foreign IP & new device (impossible travel)
    events.append(
        Event(
            id=f"scena-{seed}-007",
            ts=t0 + timedelta(minutes=11, seconds=30),
            source="auth_idp",
            user=victim["user"],
            host=victim["host"],
            ip=attacker_ip,
            event_type="auth_login",
            label="attack_a",
            src_country=attacker_country,
            device_id=attacker_device,
            auth_result="success",
            raw={"mfa_bypass": True},
        )
    )

    # Post-compromise persistence: inbox forwarding rule creation
    events.append(
        Event(
            id=f"scena-{seed}-008",
            ts=t0 + timedelta(minutes=14),
            source="email_gateway",
            user=victim["user"],
            host=victim["host"],
            ip=attacker_ip,
            event_type="mailbox_rule_create",
            label="attack_a",
            src_country=attacker_country,
            device_id=attacker_device,
            raw={"rule_name": "ForwardAll", "forward_to": f"drop@{phish_domain}"},
        )
    )

    events.sort(key=lambda e: (e.ts, e.id))
    return events

