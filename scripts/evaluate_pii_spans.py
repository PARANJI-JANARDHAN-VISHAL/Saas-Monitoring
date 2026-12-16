"""Score PII span coverage on labeled OpenPII JSONL without emitting source text."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine  # noqa: E402

LABEL_MAP = {
    "GIVENNAME": "PERSON",
    "SURNAME": "PERSON",
    "PERSON": "PERSON",
    "EMAIL": "EMAIL_ADDRESS",
    "EMAIL_ADDRESS": "EMAIL_ADDRESS",
    "TELEPHONENUM": "PHONE_NUMBER",
    "PHONE_NUMBER": "PHONE_NUMBER",
    "DATE": "DATE_TIME",
    "DATE_TIME": "DATE_TIME",
    "CREDITCARDNUMBER": "CREDIT_CARD",
    "CREDIT_CARD": "CREDIT_CARD",
}
LABELS = tuple(sorted(set(LABEL_MAP.values())))


def _entities(row: dict[str, Any]) -> list[tuple[str, int, int]]:
    spans = []
    for entity in row.get("entities", row.get("privacy_mask", [])):
        raw_label = str(entity.get("entity_type", entity.get("label", ""))).upper()
        mapped = LABEL_MAP.get(raw_label)
        if not mapped:
            continue
        start, end = int(entity["start"]), int(entity["end"])
        if 0 <= start < end <= len(row["text"]):
            spans.append((mapped, start, end))
    return spans


def _entity_spans_for_exact_match(row: dict[str, Any]) -> list[tuple[str, int, int]]:
    """Map labels to the app taxonomy and coalesce contiguous name components.

    OpenPII may annotate a single full name as adjacent GIVENNAME and SURNAME
    spans, while this application exposes one PERSON entity. Coalesce only
    whitespace-separated name components for entity-level span/count scoring.
    Character masks continue to use the original annotation spans.
    """
    text = str(row.get("text", row.get("source_text", "")))
    components: list[tuple[str, int, int, str]] = []
    for entity in row.get("entities", row.get("privacy_mask", [])):
        raw_label = str(entity.get("entity_type", entity.get("label", ""))).upper()
        mapped = LABEL_MAP.get(raw_label)
        start, end = int(entity["start"]), int(entity["end"])
        if mapped and 0 <= start < end <= len(text):
            components.append((mapped, start, end, raw_label))
    components.sort(key=lambda item: (item[1], item[2]))

    merged: list[tuple[str, int, int, str]] = []
    name_labels = {"PERSON", "GIVENNAME", "SURNAME", "PERSON_COMPONENTS"}
    for label, start, end, raw_label in components:
        if (
            merged
            and label == "PERSON"
            and merged[-1][0] == "PERSON"
            and raw_label in name_labels
            and merged[-1][3] in name_labels
            and text[merged[-1][2]:start].isspace()
        ):
            previous = merged[-1]
            merged[-1] = ("PERSON", previous[1], end, "PERSON_COMPONENTS")
        else:
            merged.append((label, start, end, raw_label))
    return [(label, start, end) for label, start, end, _ in merged]


def _mark(mask: bytearray, start: int, end: int) -> None:
    mask[start:end] = b"\x01" * (end - start)


def _score(counts: Counter[str]) -> dict[str, Any]:
    tp, fp, fn, tn = (counts[k] for k in ("tp", "fp", "fn", "tn"))
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return {
        "tp_characters": tp,
        "fp_characters": fp,
        "fn_characters": fn,
        "tn_characters": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4)
        if precision + recall else 0.0,
    }


def evaluate(engine: Any, dataset: Path) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    per_label: dict[str, Counter[str]] = {label: Counter() for label in LABELS}
    exact = Counter()
    document_counts: Counter[str] = Counter()
    exact_count_documents = 0
    records = positives = supported_entities = ignored_entities = 0

    with dataset.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            text = str(row.get("text", row.get("source_text", "")))
            if not text:
                continue
            records += 1
            row_with_text = {**row, "text": text}
            gold_character_spans = _entities(row_with_text)
            gold_spans = _entity_spans_for_exact_match(row_with_text)
            source_entities = row.get("entities", row.get("privacy_mask", []))
            supported_entities += len(gold_spans)
            ignored_entities += max(0, len(source_entities) - len(gold_character_spans))

            predictions = []
            for item in engine.analyze(text=text, language="en"):
                label = LABEL_MAP.get(str(item.entity_type).upper())
                if label and 0 <= item.start < item.end <= len(text):
                    predictions.append((label, int(item.start), int(item.end)))

            gold_masks = {label: bytearray(len(text)) for label in LABELS}
            pred_masks = {label: bytearray(len(text)) for label in LABELS}
            for label, start, end in gold_character_spans:
                _mark(gold_masks[label], start, end)
            for label, start, end in predictions:
                _mark(pred_masks[label], start, end)

            gold_any = any(any(mask) for mask in gold_masks.values())
            pred_any = any(any(mask) for mask in pred_masks.values())
            positives += bool(gold_any)
            document_counts["tp"] += bool(gold_any and pred_any)
            document_counts["fp"] += bool(not gold_any and pred_any)
            document_counts["fn"] += bool(gold_any and not pred_any)
            document_counts["tn"] += bool(not gold_any and not pred_any)

            gold_exact = set(gold_spans)
            pred_exact = set(predictions)
            exact_count_documents += len(gold_exact) == len(pred_exact)
            exact["tp"] += len(gold_exact & pred_exact)
            exact["fp"] += len(pred_exact - gold_exact)
            exact["fn"] += len(gold_exact - pred_exact)

            for label in LABELS:
                gold_mask, pred_mask = gold_masks[label], pred_masks[label]
                tp = sum(1 for g, p in zip(gold_mask, pred_mask) if g and p)
                fp = sum(1 for g, p in zip(gold_mask, pred_mask) if not g and p)
                fn = sum(1 for g, p in zip(gold_mask, pred_mask) if g and not p)
                tn = len(text) - tp - fp - fn
                for key, value in (("tp", tp), ("fp", fp), ("fn", fn), ("tn", tn)):
                    per_label[label][key] += value
                    counts[key] += value

    return {
        "dataset": dataset.name,
        "records": records,
        "documents_with_supported_pii": positives,
        "supported_gold_entities": supported_entities,
        "ignored_gold_entities_outside_shared_taxonomy": ignored_entities,
        "character_micro": _score(counts),
        "character_by_type": {label: _score(values) for label, values in per_label.items()},
        "exact_span": {
            "tp": exact["tp"], "fp": exact["fp"], "fn": exact["fn"],
            "precision": round(exact["tp"] / (exact["tp"] + exact["fp"]), 4)
            if exact["tp"] + exact["fp"] else 1.0,
            "recall": round(exact["tp"] / (exact["tp"] + exact["fn"]), 4)
            if exact["tp"] + exact["fn"] else 1.0,
        },
        "entity_count_accuracy": round(exact_count_documents / records, 4) if records else 0.0,
        "document_presence": {
            "tp": document_counts["tp"], "fp": document_counts["fp"],
            "tn": document_counts["tn"], "fn": document_counts["fn"],
            "accuracy": round((document_counts["tp"] + document_counts["tn"]) / records, 4)
            if records else 0.0,
            "precision": round(document_counts["tp"] / (document_counts["tp"] + document_counts["fp"]), 4)
            if document_counts["tp"] + document_counts["fp"] else 1.0,
            "recall": round(document_counts["tp"] / (document_counts["tp"] + document_counts["fn"]), 4)
            if document_counts["tp"] + document_counts["fn"] else 1.0,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--engines", nargs="+", choices=("regex", "presidio"), default=["regex", "presidio"])
    args = parser.parse_args()
    report: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "scoring": "Character-level micro coverage over supported PII types; exact spans and document presence are supplementary.",
        "dataset_provenance": "Dataset and split provenance are recorded in each source row.",
        "results": {},
    }
    for name in args.engines:
        engine = RegexAnalyzerEngine() if name == "regex" else PresidioAnalyzerEngine()
        report["results"][name] = evaluate(engine, args.dataset)
    encoded = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded)


if __name__ == "__main__":
    main()
