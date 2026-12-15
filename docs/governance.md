# Governance & Human Oversight

ResilientSOC is designed around a **human-governed** security operations model aligned with the **NIST AI Risk Management Framework (AI RMF 1.0)** and **NIST Cybersecurity Framework (CSF) 2.0** *Govern* functions, which require clear accountability, risk-proportional human oversight, and continuous review rather than autonomous AI execution.

## Governance Controls
1. **Separation of Recommendation and Execution:**
   - The LLM triage agent ([soc/triage/agent.py](file:///c:/Users/hp/OneDrive/Desktop/ResilientSOC/soc/triage/agent.py)) only produces a `Verdict` with `confidence` and `uncertainty[]` flags.
   - Deterministic code ([soc/policy.py](file:///c:/Users/hp/OneDrive/Desktop/ResilientSOC/soc/policy.py)) evaluates every `RecommendedAction` against versioned YAML playbooks (`playbooks/*.yaml`).
2. **Risk-Tiered Approval Gate:**
   - **Low risk** (`notify_analyst`, external `block_ip` in `credential_compromise`): auto-executed via mock connectors (`status="auto"` -> `"executed"`).
   - **Medium / High risk** (`revoke_sessions`, `disable_user`, `isolate_host`, or internal `10.*` `block_ip`): queued as `pending` until a human analyst approves or rejects in the dashboard ([app/pages/approvals.py](file:///c:/Users/hp/OneDrive/Desktop/ResilientSOC/app/pages/approvals.py)).
   - **Disallowed actions**: rejected by `policy_engine` (`status="rejected"`).
3. **Append-Only Audit Trail ([soc/audit.py](file:///c:/Users/hp/OneDrive/Desktop/ResilientSOC/soc/audit.py)):**
   - Every triage decision, policy gate outcome, human approval/rejection, connector execution, and analyst FP feedback event is appended to `audit.jsonl` with actor, action, target, reason, and simulated timestamp.
4. **Analyst Feedback Governance ([soc/feedback.py](file:///c:/Users/hp/OneDrive/Desktop/ResilientSOC/soc/feedback.py)):**
   - Analysts can mark false positives; suppression and anomaly contamination adjustments are derived transparently from stored feedback in SQLite rather than opaque model weights.

