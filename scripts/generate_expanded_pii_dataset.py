"""Generate a reproducible, synthetic PII benchmark for local detector evaluation.

No real personal information is read or emitted. The generated records use reserved
email/IP/phone examples and clearly fictional names. This is a supplemental benchmark,
not a replacement for evaluation on a separately downloaded public corpus.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "experiments" / "datasets" / "expanded_pii_synthetic.jsonl"

FIRST_NAMES = ["Avery", "Jordan", "Morgan", "Riley", "Casey", "Taylor", "Cameron", "Quinn", "Reese", "Dakota"]
LAST_NAMES = ["Example", "Sample", "Fiction", "Demo", "Test", "Mock", "Synthetic", "Placeholder", "Training", "Benchmark"]
TEMPLATES = {
    "PERSON": ["Contact {value} about the quarterly access review.", "The fictional employee listed for this test is {value}.", "Please route the mock request to {value}; this is benchmark data."],
    "EMAIL_ADDRESS": ["Send the test notice to {value}.", "Mock account contact: {value} (synthetic benchmark record).", "The fictional mailbox {value} received the access report."],
    "PHONE_NUMBER": ["Call the reserved test number {value} for this mock workflow.", "Synthetic directory entry: {value}.", "The benchmark contact number is {value}; it is not a real subscriber."],
    "DATE_TIME": ["The test record uses date {value}.", "Mock review scheduled for {value}; no real person is involved.", "Benchmark timestamp reference: {value}."],
    "CREDIT_CARD": ["Sandbox payment card {value} is used only in this synthetic example.", "Mock transaction references test card {value}.", "The payment test fixture contains {value}; do not use for a real purchase."],
    "US_SSN": ["Synthetic SSN-format test value {value} (not assigned for real use).", "Mock payroll fixture identifier: {value}.", "Test-only employee identifier {value}; generated benchmark content."],
    "AADHAAR": ["Synthetic Aadhaar-format test value {value}; not linked to a person.", "Mock identity fixture contains {value} for detector evaluation.", "Benchmark-only Aadhaar-format number: {value}."],
    "PASSWORD": ["The disposable test credential is password={value}.", "Mock secret fixture: pwd:{value} (rotate after benchmark).", "Synthetic configuration example uses password: {value}."],
    "IP_ADDRESS": ["Documentation-only endpoint {value} appears in this test record.", "Mock audit source IP: {value}.", "Synthetic log entry from reserved address {value}."],
}
NEGATIVE_TEXTS = [
    "The deployment pipeline validates container health before promotion.",
    "Storage replication completed within the configured service objective.",
    "The policy engine checks request metadata before forwarding the operation.",
    "A scheduled maintenance window begins after the weekly release review.",
    "The audit export contains aggregate counts and no personal records.",
    "Retry handling uses bounded exponential backoff for transient errors.",
    "The access review groups permissions by application and team.",
    "Metrics are retained according to the configured workspace policy.",
    "The test runner validates pagination, sorting, and response schemas.",
    "A backup verification job checks checksums across storage regions.",
]


def make_values(rng: random.Random, index: int) -> dict[str, str]:
    first = FIRST_NAMES[index % len(FIRST_NAMES)]
    last = LAST_NAMES[(index // len(FIRST_NAMES)) % len(LAST_NAMES)]
    month = (index % 12) + 1
    day = (index % 27) + 1
    year = 1980 + (index % 30)
    phone = f"+1-202-555-01{index % 100:02d}"
    # RFC 2606 example domains and RFC 5737 documentation-only address ranges.
    email = f"{first.lower()}.{last.lower()}{index % 97}@example.org"
    ip = f"192.0.2.{(index % 254) + 1}"
    # Known payment-processor test PANs; these are published sandbox fixtures.
    cards = ["4111111111111111", "4242424242424242", "5555555555554444", "378282246310005"]
    card = cards[index % len(cards)]
    # Clearly synthetic, non-production identifiers, generated solely for regex tests.
    ssn = f"900-{(index % 99) + 1:02d}-{(index % 9999) + 1:04d}"
    aadhaar = f"{(2000 + index) % 9000 + 1000:04d} {(3000 + index * 7) % 9000 + 1000:04d} {(4000 + index * 13) % 9000 + 1000:04d}"
    password = f"MockOnly-{index:04d}-Rotate!"
    return {
        "PERSON": f"{first} {last}",
        "EMAIL_ADDRESS": email,
        "PHONE_NUMBER": phone,
        "DATE_TIME": f"{month:02d}/{day:02d}/{year}",
        "CREDIT_CARD": card,
        "US_SSN": ssn,
        "AADHAAR": aadhaar,
        "PASSWORD": password,
        "IP_ADDRESS": ip,
    }


def add_entity(text: str, value: str, entity_type: str, entities: list[dict[str, Any]]) -> str:
    start = text.find(value)
    if start < 0:
        raise ValueError(f"Generated value missing from text: {entity_type}")
    entities.append({"entity_type": entity_type, "value": value, "start": start, "end": start + len(value)})
    return text


def generate(seed: int = 20261213, per_type: int = 100, negatives: int = 100, mixed: int = 100) -> list[dict[str, Any]]:
    if min(per_type, negatives, mixed) < 0 or per_type < 1:
        raise ValueError("per-type count must be positive; other counts cannot be negative")
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    index = 0
    for entity_type, templates in TEMPLATES.items():
        for sample_i in range(per_type):
            values = make_values(rng, index)
            value = values[entity_type]
            text = rng.choice(templates).format(value=value)
            entities: list[dict[str, Any]] = []
            add_entity(text, value, entity_type, entities)
            rows.append({"sample_id": f"SYN-{entity_type}-{sample_i + 1:04d}", "source": "generated_synthetic", "language": "en", "text": text, "entities": entities, "expected_entity_types": [entity_type], "is_sensitive": True})
            index += 1

    entity_types = list(TEMPLATES)
    for sample_i in range(mixed):
        values = make_values(rng, index)
        chosen = rng.sample(entity_types, k=2 + (sample_i % 3))
        parts: list[str] = []
        for entity_type in chosen:
            parts.append(f"{entity_type.replace('_', ' ').lower()}: {values[entity_type]}")
        text = "Synthetic SaaS audit fixture. " + "; ".join(parts) + ". This record is generated for defensive detector evaluation."
        entities = []
        for entity_type in chosen:
            add_entity(text, values[entity_type], entity_type, entities)
        rows.append({"sample_id": f"SYN-MIX-{sample_i + 1:04d}", "source": "generated_synthetic", "language": "en", "text": text, "entities": entities, "expected_entity_types": sorted(set(chosen)), "is_sensitive": True})
        index += 1

    for sample_i in range(negatives):
        rows.append({"sample_id": f"SYN-NEG-{sample_i + 1:04d}", "source": "generated_synthetic_negative", "language": "en", "text": NEGATIVE_TEXTS[sample_i % len(NEGATIVE_TEXTS)], "entities": [], "expected_entity_types": [], "is_sensitive": False})
    rng.shuffle(rows)
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--per-type", type=int, default=100, help="Single-entity samples per detector type (default: 100)")
    parser.add_argument("--negatives", type=int, default=100)
    parser.add_argument("--mixed", type=int, default=100)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    rows = generate(args.seed, args.per_type, args.negatives, args.mixed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"Wrote {len(rows)} synthetic records to {args.output}")
    print(f"Positive: {sum(row['is_sensitive'] for row in rows)} | Negative: {sum(not row['is_sensitive'] for row in rows)} | Seed: {args.seed}")


if __name__ == "__main__":
    main()
