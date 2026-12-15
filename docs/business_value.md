# Business Value

## Industry Context (Published Sources)
- According to the **IBM Cost of a Data Breach Report 2024** (conducted with the Ponemon Institute), the global average cost of a data breach reached **\$4.88 million** in 2024, and organizations making extensive use of security AI and automation experienced an average cost saving of **\$2.2 million** compared to organizations deploying none, alongside shorter breach identification and containment lifecycles.
- **NIST CSF 2.0** and **NIST AI RMF 1.0** emphasize that automation must be paired with explicit *Govern* controls and risk-proportional human oversight to prevent high-impact operational errors.

## Observed Prototype Results (5-Seed Simulation)
In our 5-seed benchmark (`seeds = [1, 2, 3, 4, 5]`, `use_llm = False`, simulated clock, `eval/results/summary.json`), ResilientSOC demonstrated:
- **Alert-to-Incident Consolidation:**
  - **Scenario A (Phishing -> Credential Compromise):** 19.2 alerts/run (mean) collapsed into **11.4 incidents** (**40.6%** fewer triage items than alert-by-alert `manual_analyst` review), with **1.0** TP incident and **1.0** recall.
  - **Scenario B (Lateral Movement):** 19.6 alerts/run (mean) collapsed into **8.8 incidents** (**55.1%** fewer triage items than `manual_analyst`), with **1.0** TP incident and **1.0** recall.
- **False-Positive Reduction via Feedback (Scenario A, seed 1):** Recording analyst FP feedback reduced alerts from **15 -> 5** and incidents from **10 -> 3** while preserving 1/1 TP incident detection.
- **Governed Containment:** Low-risk actions auto-execute immediately, while high-risk actions (`disable_user`, `isolate_host`) remain gated behind human approval (`approval_delay_seconds = 300` is a configurable simulation parameter, not an empirical measurement).

