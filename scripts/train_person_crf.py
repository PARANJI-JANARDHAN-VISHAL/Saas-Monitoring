"""Train the small OpenPII PII sequence recognizer used by the regex engine."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)
ENTITY_MAP = {
    "PERSON": "PERSON", "GIVENNAME": "PERSON", "SURNAME": "PERSON",
    "EMAIL": "EMAIL_ADDRESS", "EMAIL_ADDRESS": "EMAIL_ADDRESS",
    "TELEPHONENUM": "PHONE_NUMBER", "PHONE_NUMBER": "PHONE_NUMBER",
    "DATE": "DATE_TIME", "DATE_TIME": "DATE_TIME",
    "CREDITCARDNUMBER": "CREDIT_CARD", "CREDIT_CARD": "CREDIT_CARD",
}


def _shape(word: str) -> str:
    value = "".join(
        "X" if char.isupper() else "x" if char.islower() else "d" if char.isdigit() else char
        for char in word
    )
    value = re.sub(r"X{2,}", "XX", value)
    value = re.sub(r"x{2,}", "xx", value)
    value = re.sub(r"d{2,}", "dd", value)
    return value[:12]


def _features(words: list[str], index: int) -> dict:
    word = words[index]
    result = {
        "bias": 1.0,
        "lower": word.lower(),
        "shape": _shape(word),
        "len": str(min(len(word), 15)),
        "istitle": word.istitle(),
        "isupper": word.isupper(),
        "isdigit": word.isdigit(),
        "prefix2": word[:2].lower(),
        "suffix2": word[-2:].lower(),
        "suffix3": word[-3:].lower(),
    }
    for offset, name in ((-2, "p2"), (-1, "p1"), (1, "n1"), (2, "n2")):
        position = index + offset
        if 0 <= position < len(words):
            neighbor = words[position]
            result[f"{name}.lower"] = neighbor.lower()
            result[f"{name}.shape"] = _shape(neighbor)
            result[f"{name}.istitle"] = neighbor.istitle()
            result[f"{name}.isdigit"] = neighbor.isdigit()
        else:
            result["BOS" if offset < 0 else "EOS"] = True
    return result


def _training_rows(dataset: Path):
    with dataset.open(encoding="utf-8") as source:
        for line in source:
            if not line.strip():
                continue
            row = json.loads(line)
            text = str(row.get("text", row.get("source_text", "")))
            tokens = [(match.group(), match.start(), match.end()) for match in TOKEN_RE.finditer(text)]
            mask: list[str | None] = [None] * len(text)
            for entity in row.get("entities", row.get("privacy_mask", [])):
                label = ENTITY_MAP.get(str(entity.get("entity_type", entity.get("label", ""))).upper())
                start, end = int(entity["start"]), int(entity["end"])
                if label and 0 <= start < end <= len(text):
                    for position in range(start, end):
                        mask[position] = label
            words = [token[0] for token in tokens]
            labels: list[str] = []
            previous_type = None
            for _, start, end in tokens:
                types = [item for item in mask[start:end] if item]
                entity_type = max(set(types), key=types.count) if types else None
                labels.append("O" if entity_type is None else ("I-" + entity_type if entity_type == previous_type else "B-" + entity_type))
                previous_type = entity_type
            if words:
                yield [_features(words, index) for index in range(len(words))], labels


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        type=Path,
        default=ROOT / "experiments/datasets/openpii_train_combined_20261216.jsonl",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "backend/app/privacy/models/pii_sequence.crfsuite",
    )
    parser.add_argument("--c1", type=float, default=0.1, help="L1 regularization")
    parser.add_argument("--c2", type=float, default=0.1, help="L2 regularization")
    parser.add_argument("--max-iterations", type=int, default=200)
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT / "backend"))
    import pycrfsuite

    trainer = pycrfsuite.Trainer(verbose=False)
    count = 0
    for features, labels in _training_rows(args.dataset):
        trainer.append(features, labels)
        count += 1
    trainer.set_params(
        {
            "c1": args.c1,
            "c2": args.c2,
            "max_iterations": args.max_iterations,
            "feature.possible_transitions": True,
        }
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    trainer.train(str(args.output))
    print(f"Trained {args.output.stat().st_size} byte PII sequence model on {count} documents.")


if __name__ == "__main__":
    main()
