"""Evaluate OCR and role rules on labeled synthetic fixtures without storing text."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.behavior.role_analytics import assess_role_activity
from app.privacy.ocr import extract_document_text, get_ocr_status
from app.privacy.presidio_analyzer import get_analyzer, get_engine_name

SHARED_LABELS = {
    "GIVENNAME": "PERSON", "SURNAME": "PERSON", "EMAIL": "EMAIL_ADDRESS",
    "TELEPHONENUM": "PHONE_NUMBER", "DATE": "DATE_TIME",
    "CREDITCARDNUMBER": "CREDIT_CARD",
}


def normalize(text: str) -> str:
    return " ".join(text.casefold().split())


def edit_distance(a: str, b: str) -> int:
    """Levenshtein distance using one row of memory."""
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        next_row = [i]
        for j, cb in enumerate(b, 1):
            next_row.append(min(next_row[-1] + 1, row[j] + 1, row[j - 1] + (ca != cb)))
        row = next_row
    return row[-1]


def classification(pairs: list[tuple[bool, bool]]) -> dict:
    counts = Counter((truth, pred) for truth, pred in pairs)
    tp, fp, tn, fn = (counts[key] for key in ((True, True), (False, True), (False, False), (True, False)))
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=round(precision, 4),
                recall=round(recall, 4),
                f1=round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0,
                accuracy=round((tp + tn) / len(pairs), 4) if pairs else None)


def evaluate_ocr(folder: Path, limit: int | None = None) -> dict:
    import pymupdf
    analyzer = get_analyzer()
    rows = [json.loads(line) for line in (folder / "manifest.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    # Interleave positives and negatives so a limited run contains both.
    if limit is not None:
        positives = [r for r in rows if r["is_sensitive"]]
        negatives = [r for r in rows if not r["is_sensitive"]]
        rows = [r for pair in zip(positives, negatives) for r in pair][:limit]
    results = {}
    for kind, key in (("png", "image_file"), ("pdf", "scanned_pdf_file")):
        baseline, enhanced = [], []
        label_pairs = {label: [] for label in sorted(set(SHARED_LABELS.values()))}
        chars = edits = failures = 0
        started = time.perf_counter()
        for row in rows:
            path = folder / row[key]
            truth = bool(row["is_sensitive"])
            # Native PDF text is the baseline. Images have no native text layer.
            native = ""
            if kind == "pdf":
                with pymupdf.open(path) as document:
                    native = "\n".join(page.get_text() for page in document)
            baseline.append((truth, bool(analyzer.analyze(text=native))))
            try:
                extracted = extract_document_text(path.read_bytes(), path.name).text
                expected = normalize(row["expected_text"])
                edits += edit_distance(expected, normalize(extracted))
                chars += len(expected)
                detected = {item.entity_type for item in analyzer.analyze(text=extracted)}
                enhanced.append((truth, bool(detected)))
            except Exception:
                failures += 1
                # A failed scan is a missed detection for positive examples.
                enhanced.append((truth, False))
                detected = set()
            expected_labels = {SHARED_LABELS[label] for label in row["expected_entity_types"] if label in SHARED_LABELS}
            for label, pairs in label_pairs.items():
                pairs.append((label in expected_labels, label in detected))
        pooled = [pair for pairs in label_pairs.values() for pair in pairs]
        results[kind] = {
            "documents": len(rows), "native_text_only": classification(baseline),
            "ocr_then_pii": classification(enhanced), "extraction_failures": failures,
            "character_error_rate_successful": round(edits / chars, 4) if chars else None,
            "shared_type_document_micro": classification(pooled),
            "shared_type_document_metrics": {label: classification(pairs) for label, pairs in label_pairs.items()},
            "elapsed_seconds": round(time.perf_counter() - started, 3),
        }
    return results


# Manually specified scenario labels. The expected result is never passed to the detector.
ROLE_CASES = [
    ("DEVELOPER", "API deployment repository", False),
    ("DEVELOPER", "Software build report", False),
    ("DEVELOPER", "Quarterly tax invoice", True),
    ("DEVELOPER", "Employee benefits register", True),
    ("DEVELOPER", "Payroll register", True),
    ("HR", "Employee onboarding register", False),
    ("HR", "Payroll compensation report", False),
    ("HR", "Repository deployment keys", True),
    ("HR", "Bank statement ledger", True),
    ("FINANCE", "Accounts payable invoice", False),
    ("FINANCE", "Payroll payment report", False),
    ("FINANCE", "Candidate recruitment notes", True),
    ("FINANCE", "Source code repository", True),
    ("HR", "Employee onboarding and finance invoices", True),
    ("FINANCE", "Payroll and candidate interviews", True),
    ("DEVELOPER", "Meeting agenda", False),
]


def evaluate_roles() -> dict:
    pairs = []
    for role, resource, truth in ROLE_CASES:
        event = {"user_id": "synthetic-user", "source": "provider_api",
                 "metadata": {"identity_verified": True}, "action": "DOWNLOAD",
                 "resource_name": resource}
        result = assess_role_activity(role, event)
        pairs.append((truth, result["role_mismatch"]))
    return {"cases": len(pairs), "role_rules": classification(pairs),
            "baseline_no_role_signal": classification([(truth, False) for truth, _ in pairs]),
            "scope": "Hand-authored rule regression cases; not an independent population estimate."}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int)
    parser.add_argument("--output", type=Path, default=ROOT / "experiments/results/phase_b/enhancements.json")
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    status = get_ocr_status()
    if not status["available"]:
        raise SystemExit("Tesseract is unavailable. OCR evaluation was not run.")
    report = {"timestamp_utc": datetime.now(timezone.utc).isoformat(),
              "pii_engine": get_engine_name(), "ocr_engine": status.get("version"),
              "ocr": evaluate_ocr(ROOT / "experiments/datasets/ocr_synthetic_scans", args.limit),
              "roles": evaluate_roles(),
              "limitations": ["Synthetic labeled documents and hand-authored role cases.",
                              "Presence of any PII and mapped shared entity types are scored per document, without span matching.",
                              "Shared labels map OpenPII names, email, phone, date and card categories to project labels.",
                              "PNG and PDF versions share source text and are not independent samples.",
                              "No live SaaS traffic or external notification delivery is measured."]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
