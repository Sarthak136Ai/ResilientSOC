"""CLI to execute the multi-seed ResilientSOC benchmark evaluation."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from eval.runner import run_evaluation


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ResilientSOC multi-seed evaluation.")
    parser.add_argument("--seeds", type=int, nargs="+", default=None, help="Override eval_seeds from config.yaml")
    parser.add_argument("--use-llm", action="store_true", help="Enable Ollama LLM triage (defaults to deterministic fallback)")
    parser.add_argument("--output-dir", type=Path, default=Path("eval/results"))
    args = parser.parse_args()

    _, summary_df = run_evaluation(
        seeds=args.seeds,
        output_dir=args.output_dir,
        use_llm=args.use_llm,
    )
    print(summary_df.to_string(index=False))


if __name__ == "__main__":
    main()

