"""Exhaustively evaluate the documented sensitive external-share policy matrix."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from itertools import product
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.risk.contextual_leakage import has_contextual_leakage_signal  # noqa: E402


def run_matrix() -> dict[str, Any]:
    actions = ("SHARE", "PERMISSION_CHANGE", "DOWNLOAD", "MODIFY")
    scopes = (None, "private", "internal", "external", "shared_external", "public")
    recipients = (None, [], ["external@example.org"])
    scores = (0, 19, 20, 60)
    critical_flags = (False, True)
    role_flags = (False, True)
    confusion: Counter[str] = Counter()
    by_dimension: dict[str, Counter[str]] = {
        "external_share": Counter(), "role_mismatch": Counter(), "critical_credential": Counter()
    }
    cases = 0

    for action, scope, external_recipients, score, critical, mismatch in product(
        actions, scopes, recipients, scores, critical_flags, role_flags
    ):
        event = {"action": action}
        file_doc = {"sharing_scope": scope, "external_recipients": external_recipients}
        privacy = {"sensitivity_score": score, "critical_credentials_detected": critical}
        anomaly = {"role_mismatch": mismatch}
        expected_sensitive = score >= 20 or critical
        expected_share = action in {"SHARE", "PERMISSION_CHANGE"} and (
            scope in {"public", "external", "shared_external"} or bool(external_recipients)
        )
        expected = expected_sensitive and (mismatch or expected_share)
        predicted = has_contextual_leakage_signal(event, file_doc, privacy, anomaly)
        label = "tp" if expected and predicted else "fp" if predicted else "fn" if expected else "tn"
        confusion[label] += 1
        for dim, active in (("external_share", expected_share), ("role_mismatch", mismatch),
                            ("critical_credential", critical)):
            key = "positive" if active else "negative"
            by_dimension[dim][f"{key}_{label}"] += 1
        cases += 1

    tp, fp, tn, fn = (confusion[k] for k in ("tp", "fp", "tn", "fn"))
    return {
        "cases": cases,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(tp / (tp + fp), 4) if tp + fp else 1.0,
        "recall": round(tp / (tp + fn), 4) if tp + fn else 1.0,
        "accuracy": round((tp + tn) / cases, 4) if cases else 0.0,
        "scope": "Exhaustive conformance test of this project's explicit policy matrix; synthetic contexts, not an estimate of real-world permission detection accuracy.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "experiments/results/phase_b_improved/permission_sharing_eval.json")
    args = parser.parse_args()
    report = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "policy_eval": run_matrix()}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"Saved: {args.output}")


if __name__ == "__main__":
    main()
