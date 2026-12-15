"""Export a larger, deterministic SaaS telemetry benchmark using project scenarios."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.experiments.dataset import generate_benchmark_dataset  # noqa: E402

DEFAULT_OUTPUT = ROOT / "experiments" / "datasets" / "behavior_synthetic_1275.jsonl"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--cycles", type=int, default=15, help="Repeat the seven paper-derived personas on separate days")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    if args.cycles < 1:
        parser.error("--cycles must be at least 1")
    events = generate_benchmark_dataset(seed=args.seed, size_multiplier=args.cycles)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as stream:
        for event in events:
            stream.write(json.dumps({
                "event_id": event.event_id,
                "user_id": event.user_id,
                "timestamp": event.timestamp.isoformat(),
                "saas_app": event.saas_app,
                "action": event.action,
                "resource_id": event.resource_id,
                "resource_name": event.resource_name,
                "content_sample": event.content_sample,
                "ground_truth_anomaly": event.is_ground_truth_anomaly,
                "ground_truth_category": event.ground_truth_category,
                "source": "generated_synthetic_project_scenario",
            }, ensure_ascii=False) + "\n")
    positives = sum(event.is_ground_truth_anomaly for event in events)
    apps = sorted({event.saas_app for event in events})
    print(f"Wrote {len(events)} synthetic events ({positives} anomalous, {len(events) - positives} benign)")
    print(f"SaaS sources: {', '.join(apps)} | seed={args.seed} | cycles={args.cycles} | output={args.output}")


if __name__ == "__main__":
    main()
