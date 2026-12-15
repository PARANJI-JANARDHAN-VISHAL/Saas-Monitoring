"""Evaluate local text detectors on project-generated and public synthetic PII sets."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine  # noqa: E402

DATA_DIR = ROOT / "experiments" / "datasets"
OUTPUT_DIR = ROOT / "experiments" / "results"
PUBLIC_LABEL_MAP = {
    "GIVENNAME": "PERSON",
    "SURNAME": "PERSON",
    "EMAIL": "EMAIL_ADDRESS",
    "TELEPHONENUM": "PHONE_NUMBER",
    "DATE": "DATE_TIME",
    "CREDITCARDNUMBER": "CREDIT_CARD",
}
PROJECT_TYPES = {"AADHAAR", "US_SSN", "CREDIT_CARD", "PASSWORD", "EMAIL_ADDRESS", "PHONE_NUMBER", "PERSON", "IP_ADDRESS", "DATE_TIME"}


def rows(path: Path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def evaluate(engine: Any, source_path: Path, public: bool) -> dict[str, Any]:
    counts: Counter[tuple[str, str]] = Counter()
    record_count = 0
    positive_records = 0
    ignored_labels: Counter[str] = Counter()
    labels = set(PUBLIC_LABEL_MAP.values()) if public else PROJECT_TYPES
    for row in rows(source_path):
        record_count += 1
        if public:
            expected = set()
            for entity in row.get("entities", []):
                mapped = PUBLIC_LABEL_MAP.get(str(entity.get("entity_type", "")).upper())
                if mapped:
                    expected.add(mapped)
                else:
                    ignored_labels[str(entity.get("entity_type", "UNKNOWN"))] += 1
        else:
            expected = set(row.get("expected_entity_types", [])) & labels
        detected = {item.entity_type for item in engine.analyze(row["text"]) if item.entity_type in labels}
        positive_records += bool(expected)
        for label in labels:
            truth, prediction = label in expected, label in detected
            if truth and prediction:
                counts[(label, "tp")] += 1
            elif truth and not prediction:
                counts[(label, "fn")] += 1
            elif prediction and not truth:
                counts[(label, "fp")] += 1
            else:
                counts[(label, "tn")] += 1
    tp = sum(counts[(label, "tp")] for label in labels)
    fp = sum(counts[(label, "fp")] for label in labels)
    fn = sum(counts[(label, "fn")] for label in labels)
    tn = sum(counts[(label, "tn")] for label in labels)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    per_label = {}
    for label in sorted(labels):
        ctp, cfp, cfn, ctn = (counts[(label, key)] for key in ("tp", "fp", "fn", "tn"))
        p = ctp / (ctp + cfp) if ctp + cfp else 1.0
        r = ctp / (ctp + cfn) if ctp + cfn else 1.0
        per_label[label] = {
            "tp": ctp, "fp": cfp, "fn": cfn, "tn": ctn,
            "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0,
        }
    return {
        "dataset": source_path.name,
        "dataset_kind": "public_synthetic" if public else "project_generated_synthetic",
        "records": record_count,
        "records_with_evaluated_entities": positive_records,
        "evaluated_labels": sorted(labels),
        "entity_label_pairs": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "micro": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
            "accuracy": round((tp + tn) / (tp + fp + fn + tn), 4) if tp + fp + fn + tn else 0.0,
        },
        "per_label": per_label,
        "ignored_public_source_label_mentions": sum(ignored_labels.values()),
        "ignored_public_source_label_counts": dict(sorted(ignored_labels.items())),
        "scoring_note": "Document-level entity-type presence; this does not measure exact span boundaries. Public labels are mapped only where equivalent; unsupported labels are excluded.",
    }


def main() -> None:
    public_path = DATA_DIR / "openpii_english_sample_1000.jsonl"
    generated_path = DATA_DIR / "expanded_pii_synthetic.jsonl"
    report: dict[str, Any] = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "method": "Same local analyzer applied independently to each dataset; no model is trained on these examples.",
        "results": {},
    }
    engines = [("regex", RegexAnalyzerEngine)]
    try:
        engines.append(("presidio", PresidioAnalyzerEngine))
    except Exception as exc:
        report["presidio_import_error"] = str(exc)
    for engine_name, engine_class in engines:
        try:
            engine = engine_class()
            report["results"][engine_name] = {
                "openpii_english": evaluate(engine, public_path, public=True),
                "project_generated": evaluate(engine, generated_path, public=False),
            }
        except Exception as exc:
            report["results"][engine_name] = {"error": f"{type(exc).__name__}: {exc}"}
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    output_path = OUTPUT_DIR / f"expanded_pii_eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"Saved: {output_path}")


if __name__ == "__main__":
    main()
