# Data Directory

- `data/raw/`: Place the CIC-IDS flow subset here (gitignored). Used **only** to train/test the IsolationForest anomaly model.
- `data/generated/`: Output directory for synthetic enterprise logs and ground-truth labels (gitignored).
- `data/generators/`: Deterministic synthetic log generators (`background.py`, `scenario_a.py`, `scenario_b.py`).

