"""End-to-end pipeline tests for Phase 6 (detect -> correlate -> triage -> policy -> connectors -> audit)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from data.generators.scenario_b import generate_scenario_b_events
from soc.audit import AuditLogger
from soc.pipeline import approve_action, run_pipeline
from soc.store import SOCStore


def test_pipeline_e2e_scenario_a_auto_executes_low_and_queues_high(tmp_path: Path) -> None:
    events = sorted(
        generate_background_events(seed=1) + generate_scenario_a_events(seed=1),
        key=lambda e: (e.ts, e.id),
    )
    db_path = tmp_path / "soc.db"
    audit_path = tmp_path / "audit.jsonl"

    result = run_pipeline(
        events=events,
        use_llm=False,
        seed=1,
        db_path=db_path,
        audit_path=audit_path,
    )

    executed = [a for a in result.actions if a.status == "executed"]
    pending = [a for a in result.actions if a.status == "pending"]

    assert len(executed) > 0
    assert len(pending) > 0
    # Low-risk external block_ip auto-executed; high-risk disable_user queued
    assert len(result.connectors.firewall.blocked_ips) >= 1
    assert len(result.connectors.siem.disabled_users) == 0

    store = SOCStore(db_path)
    assert len(store.get_actions(status="pending")) == len(pending)

    audit = AuditLogger(audit_path)
    entries = audit.read_all()
    assert any(e["event"] == "action_executed" for e in entries)
    assert any(e["event"] == "policy_pending" for e in entries)

    # Approve one pending disable_user action
    high_act = next(a for a in pending if a.type == "disable_user")
    inc_id = next(r["incident_id"] for r in store.get_actions(status="pending") if r["id"] == high_act.id)
    approved = approve_action(
        high_act, inc_id, "analyst_1", True, high_act.ts + timedelta(minutes=5),
        result.connectors, audit, store,
    )
    assert approved.status == "executed"
    assert high_act.target in result.connectors.siem.disabled_users


def test_pipeline_e2e_scenario_b_queues_host_isolation(tmp_path: Path) -> None:
    events = sorted(
        generate_background_events(seed=1) + generate_scenario_b_events(seed=1),
        key=lambda e: (e.ts, e.id),
    )
    db_path = tmp_path / "soc_b.db"
    audit_path = tmp_path / "audit_b.jsonl"

    result = run_pipeline(
        events=events,
        use_llm=False,
        seed=1,
        db_path=db_path,
        audit_path=audit_path,
    )

    pending_isolate = [a for a in result.actions if a.status == "pending" and a.type == "isolate_host"]
    assert len(pending_isolate) >= 1
    assert len(result.connectors.edr.isolated_hosts) == 0

