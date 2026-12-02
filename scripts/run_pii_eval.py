"""Independent blind PII evaluation across all 9 IEEE paper entity categories.

Evaluates both PresidioAnalyzerEngine (when available) and RegexAnalyzerEngine on
fresh held-out synthetic documents covering:
  AADHAAR, US_SSN, CREDIT_CARD, PASSWORD, EMAIL_ADDRESS, PHONE_NUMBER,
  PERSON, IP_ADDRESS, DATE_TIME
plus clean non-PII negative control documents.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine  # noqa: E402

TARGET_ENTITIES: Tuple[str, ...] = (
    "AADHAAR",
    "US_SSN",
    "CREDIT_CARD",
    "PASSWORD",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "PERSON",
    "IP_ADDRESS",
    "DATE_TIME",
)


@dataclass(frozen=True)
class PIISample:
    sample_id: str
    text: str
    expected_entities: Set[str]


def build_blind_pii_dataset() -> List[PIISample]:
    """Held-out evaluation corpus spanning all 9 required entities + negative controls."""
    return [
        PIISample(
            sample_id="BLIND_01_CARD",
            text="Billing settlement authorization for corporate card 4111-2222-3333-4444.",
            expected_entities={"CREDIT_CARD"},
        ),
        PIISample(
            sample_id="BLIND_02_SSN_EMAIL",
            text="HR onboarding packet for taxpayer 123-45-6789; send receipt to hr.onboarding@acme-corp.org.",
            expected_entities={"US_SSN", "EMAIL_ADDRESS"},
        ),
        PIISample(
            sample_id="BLIND_03_AADHAAR_PHONE",
            text="Resident verification ID 2345 6789 0123; callback +1-415-555-0199.",
            expected_entities={"AADHAAR", "PHONE_NUMBER"},
        ),
        PIISample(
            sample_id="BLIND_04_PASSWORD_IP",
            text="Staging host 10.24.18.92 deployment credentials password=S3cur3!Vault99.",
            expected_entities={"IP_ADDRESS", "PASSWORD"},
        ),
        PIISample(
            sample_id="BLIND_05_PERSON_DATE",
            text="Michael Carter approved the quarterly audit memo on March 14, 2026.",
            expected_entities={"PERSON", "DATE_TIME"},
        ),
        PIISample(
            sample_id="BLIND_06_AMEX_EMAIL_IP",
            text="Merchant backup 3782-822463-10005 reported by billing@vendor-hub.io from 172.16.40.8.",
            expected_entities={"CREDIT_CARD", "EMAIL_ADDRESS", "IP_ADDRESS"},
        ),
        PIISample(
            sample_id="BLIND_07_MC_PASSWORD_PERSON",
            text="Elena Rostova submitted test card 5500-0000-0000-0004 with pwd=RotateKey42!",
            expected_entities={"PERSON", "CREDIT_CARD", "PASSWORD"},
        ),
        PIISample(
            sample_id="BLIND_08_SSN_PHONE_DATE",
            text="Claimant SSN 987-65-4321 called (650) 555-0148 on November 2, 2025.",
            expected_entities={"US_SSN", "PHONE_NUMBER", "DATE_TIME"},
        ),
        PIISample(
            sample_id="BLIND_09_NEG_CLEAN_1",
            text="Quarterly infrastructure sprint backlog contains configuration checklists and unit test guidelines.",
            expected_entities=set(),
        ),
        PIISample(
            sample_id="BLIND_10_NEG_CLEAN_2",
            text="Documentation updates cover storage limits, retry windows, and service health endpoints.",
            expected_entities=set(),
        ),
    ]


def evaluate_pii_engine(engine: Any, dataset: List[PIISample] | None = None) -> Dict[str, Any]:
    """Compute per-entity and macro TP, FP, FN, TN, Precision, Recall, F1, Accuracy, FNR."""
    samples = dataset or build_blind_pii_dataset()
    counts: Dict[str, Dict[str, int]] = {
        ent: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for ent in TARGET_ENTITIES
    }

    per_sample: List[Dict[str, Any]] = []
    for sample in samples:
        findings = engine.analyze(sample.text)
        detected = {item.entity_type for item in findings if item.entity_type in TARGET_ENTITIES}
        for ent in TARGET_ENTITIES:
            in_truth = ent in sample.expected_entities
            in_pred = ent in detected
            if in_truth and in_pred:
                counts[ent]["tp"] += 1
            elif not in_truth and in_pred:
                counts[ent]["fp"] += 1
            elif in_truth and not in_pred:
                counts[ent]["fn"] += 1
            else:
                counts[ent]["tn"] += 1
        per_sample.append({
            "sample_id": sample.sample_id,
            "expected": sorted(sample.expected_entities),
            "detected": sorted(detected),
        })

    per_entity_metrics: Dict[str, Dict[str, float | int]] = {}
    for ent, c in counts.items():
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        accuracy = (tp + tn) / (tp + tn + fp + fn)
        fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
        per_entity_metrics[ent] = {
            **c,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "accuracy": round(accuracy, 4),
            "fnr": round(fnr, 4),
        }

    total_tp = sum(c["tp"] for c in counts.values())
    total_fp = sum(c["fp"] for c in counts.values())
    total_fn = sum(c["fn"] for c in counts.values())
    total_tn = sum(c["tn"] for c in counts.values())
    micro_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    micro_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    micro_f1 = (2 * micro_p * micro_r / (micro_p + micro_r)) if (micro_p + micro_r) > 0 else 0.0
    micro_acc = (total_tp + total_tn) / (total_tp + total_tn + total_fp + total_fn)
    micro_fnr = total_fn / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0

    return {
        "engine": getattr(engine, "engine_name", type(engine).__name__),
        "sample_count": len(samples),
        "micro": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "tn": total_tn,
            "precision": round(micro_p, 4),
            "recall": round(micro_r, 4),
            "f1": round(micro_f1, 4),
            "accuracy": round(micro_acc, 4),
            "fnr": round(micro_fnr, 4),
        },
        "per_entity": per_entity_metrics,
        "samples": per_sample,
    }


def main():
    report: Dict[str, Any] = {}
    report["regex"] = evaluate_pii_engine(RegexAnalyzerEngine())
    try:
        presidio_engine = PresidioAnalyzerEngine()
        report["presidio"] = evaluate_pii_engine(presidio_engine)
    except Exception as exc:
        report["presidio_error"] = str(exc)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
