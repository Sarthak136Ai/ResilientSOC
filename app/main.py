"""ResilientSOC Flask Web Application."""

from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any

from flask import Flask, flash, redirect, render_template, request, url_for

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.shared import (
    get_audit,
    get_connector_hub,
    get_store,
    load_config,
    set_connector_hub,
)
from data.generators.background import generate_background_events
from data.generators.scenario_a import generate_scenario_a_events
from data.generators.scenario_b import generate_scenario_b_events
from soc.feedback import derive_tuning_from_feedback, record_fp_feedback
from soc.ingest import load_events_from_parquet
from soc.models import Action
from soc.pipeline import approve_action, run_pipeline


def create_app() -> Flask:
    """Create and configure the ResilientSOC Flask application."""
    flask_app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    flask_app.secret_key = "resilientsoc-local-analyst-console"

    @flask_app.context_processor
    def inject_nav_context() -> dict[str, Any]:
        store = get_store()
        cfg = load_config()
        pending_count = len(store.get_actions(status="pending"))
        return {
            "pending_count": pending_count,
            "default_seed": int(cfg["simulation"]["default_seed"]),
            "active_path": request.path,
        }

    @flask_app.route("/")
    def index() -> Any:
        return redirect(url_for("incidents_page"))

    @flask_app.route("/run", methods=["POST"])
    def run_pipeline_route() -> Any:
        cfg = load_config()
        scenario = request.form.get("scenario", "scenario_a")
        if scenario not in {"scenario_a", "scenario_b"}:
            flash("Invalid scenario selection.", "error")
            return redirect(url_for("incidents_page"))

        try:
            seed = max(1, int(request.form.get("seed", cfg["simulation"]["default_seed"])))
        except ValueError:
            seed = int(cfg["simulation"]["default_seed"])

        use_llm = request.form.get("use_llm") == "on"
        apply_feedback = request.form.get("apply_feedback") == "on"

        parquet_path = REPO_ROOT / "data" / "generated" / f"{scenario}_events.parquet"
        if parquet_path.exists():
            events = load_events_from_parquet(parquet_path)
        else:
            bg = generate_background_events(seed=seed)
            atk = (
                generate_scenario_a_events(seed=seed)
                if scenario == "scenario_a"
                else generate_scenario_b_events(seed=seed)
            )
            events = sorted(bg + atk, key=lambda e: (e.ts, e.id))
        suppressed = None
        contamination = None
        if apply_feedback:
            tuning = derive_tuning_from_feedback(
                get_store(),
                base_contamination=float(cfg["detection"]["anomaly_contamination"]),
            )
            suppressed = tuning.suppressed_rules
            contamination = tuning.anomaly_contamination

        result = run_pipeline(
            events=events,
            use_llm=use_llm,
            seed=seed,
            config_path=REPO_ROOT / "config.yaml",
            db_path=get_store().db_path,
            audit_path=get_audit().log_path,
            suppressed_rules=suppressed,
            anomaly_contamination=contamination,
        )
        set_connector_hub(result.connectors)
        flash(
            f"Processed {scenario} (seed {seed}): {len(result.incidents)} incidents, {len(result.actions)} actions.",
            "success",
        )
        return redirect(url_for("incidents_page"))

    @flask_app.route("/incidents")
    def incidents_page() -> str:
        store = get_store()
        incidents = store.get_incidents()
        rows: list[dict[str, Any]] = []
        for inc in incidents:
            verdict = store.get_verdict(inc.id)
            rows.append({
                "id": inc.id,
                "status": inc.status,
                "first_ts": inc.first_ts.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "last_ts": inc.last_ts.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "alert_count": len(inc.alert_ids),
                "confidence": verdict.confidence if verdict else None,
                "techniques": verdict.attack_techniques if verdict else [],
                "summary": verdict.summary if verdict else "",
                "entities": inc.entities[:5],
                "extra_entities": max(0, len(inc.entities) - 5),
            })
        return render_template("incidents.html", incidents=rows)

    @flask_app.route("/incidents/<incident_id>")
    def incident_detail_page(incident_id: str) -> Any:
        store = get_store()
        incidents = store.get_incidents()
        incident = next((i for i in incidents if i.id == incident_id), None)
        if incident is None:
            flash(f"Incident '{incident_id}' not found.", "error")
            return redirect(url_for("incidents_page"))

        verdict = store.get_verdict(incident.id)
        all_alerts = {a.id: a for a in store.get_alerts()}
        inc_alerts = sorted(
            (all_alerts[aid] for aid in incident.alert_ids if aid in all_alerts),
            key=lambda a: (a.ts, a.id),
        )
        rule_choices = sorted({a.rule_id for a in inc_alerts})
        inc_actions = [a for a in store.get_actions() if a["incident_id"] == incident.id]

        return render_template(
            "incident_detail.html",
            incident=incident,
            verdict=verdict,
            alerts=inc_alerts,
            rule_choices=rule_choices,
            actions=inc_actions,
            all_incident_ids=[i.id for i in incidents],
        )

    @flask_app.route("/incidents/<incident_id>/feedback", methods=["POST"])
    def incident_feedback_route(incident_id: str) -> Any:
        store = get_store()
        audit = get_audit()
        incidents = store.get_incidents()
        incident = next((i for i in incidents if i.id == incident_id), None)
        if incident is None:
            flash(f"Incident '{incident_id}' not found.", "error")
            return redirect(url_for("incidents_page"))

        rule_id = request.form.get("rule_id", "").strip()
        note = request.form.get("note", "Benign enterprise activity").strip() or "Benign enterprise activity"
        if not rule_id:
            flash("Select a rule to mark as false positive.", "error")
            return redirect(url_for("incident_detail_page", incident_id=incident_id))

        record_fp_feedback(
            store=store,
            audit=audit,
            incident_id=incident.id,
            rule_id=rule_id,
            note=note,
            ts=incident.last_ts,
        )
        flash(f"Recorded false-positive feedback for '{rule_id}' on {incident.id}.", "success")
        return redirect(url_for("incident_detail_page", incident_id=incident_id))

    @flask_app.route("/approvals")
    def approvals_page() -> str:
        store = get_store()
        audit = get_audit()
        pending = store.get_actions(status="pending")
        all_actions = store.get_actions()
        audit_entries = list(reversed(audit.read_all()[-25:]))
        return render_template(
            "approvals.html",
            pending=pending,
            all_actions=all_actions,
            audit_entries=audit_entries,
        )

    @flask_app.route("/approvals/<action_id>/decide", methods=["POST"])
    def decide_action_route(action_id: str) -> Any:
        store = get_store()
        audit = get_audit()
        hub = get_connector_hub()
        cfg = load_config()
        delay_sec = int(cfg["simulation"]["approval_delay_seconds"])

        pending = store.get_actions(status="pending")
        row = next((r for r in pending if r["id"] == action_id), None)
        if row is None:
            flash(f"Pending action '{action_id}' not found.", "error")
            return redirect(url_for("approvals_page"))

        decision = request.form.get("decision", "reject")
        approve = decision == "approve"
        act = Action(
            id=row["id"],
            type=row["type"],
            target=row["target"],
            risk_level=row["risk_level"],
            status=row["status"],
            decided_by=row["decided_by"],
            reason=row["reason"],
            ts=row["ts"],
        )
        action_ts = act.ts + timedelta(seconds=delay_sec) if approve else act.ts
        approve_action(act, row["incident_id"], "human_analyst", approve, action_ts, hub, audit, store)
        verb = "Approved and executed" if approve else "Rejected"
        flash(f"{verb} {act.type} on {act.target}.", "success")
        return redirect(url_for("approvals_page"))

    @flask_app.route("/metrics")
    def metrics_page() -> str:
        store = get_store()
        alerts = store.get_alerts()
        incidents = store.get_incidents()
        actions = store.get_actions()
        feedback = store.get_feedback()

        status_counts = Counter(a["status"] for a in actions)
        executed_count = status_counts.get("executed", 0)

        summary_path = REPO_ROOT / "eval" / "results" / "summary.json"
        eval_summary = None
        if summary_path.exists():
            eval_summary = json.loads(summary_path.read_text(encoding="utf-8"))

        return render_template(
            "metrics.html",
            alert_volume=len(alerts),
            incident_count=len(incidents),
            executed_count=executed_count,
            feedback_count=len(feedback),
            status_counts=sorted(status_counts.items()),
            eval_summary=eval_summary,
        )

    return flask_app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
