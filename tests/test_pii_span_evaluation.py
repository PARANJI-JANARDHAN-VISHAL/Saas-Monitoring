import json

from scripts.evaluate_pii_spans import evaluate


class _FixtureEngine:
    def analyze(self, text, language="en"):
        from app.privacy.presidio_analyzer import PIIEntity

        if text == "mail: alice@example.com":
            start = text.index("alice@example.com")
            return [PIIEntity("EMAIL_ADDRESS", start, len(text), 0.99)]
        if text == "no PII here":
            return [PIIEntity("PERSON", 0, 2, 0.5)]
        return []


def test_entity_count_accuracy_is_exact_count_per_document(tmp_path):
    source = tmp_path / "mini.jsonl"
    rows = [
        {
            "text": "mail: alice@example.com",
            "entities": [{"entity_type": "EMAIL", "start": 6, "end": 23}],
        },
        {"text": "no PII here", "entities": []},
    ]
    source.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")

    report = evaluate(_FixtureEngine(), source)

    assert report["entity_count_accuracy"] == 0.5
    assert report["exact_span"]["tp"] == 1
    assert report["document_presence"]["accuracy"] == 0.5


def test_adjacent_given_and_surname_are_one_person_for_span_and_count_scoring(tmp_path):
    source = tmp_path / "name-components.jsonl"
    text = "Alice Smith updated the report"
    rows = [{
        "text": text,
        "entities": [
            {"entity_type": "GIVENNAME", "start": 0, "end": 5},
            {"entity_type": "SURNAME", "start": 6, "end": 11},
        ],
    }]
    source.write_text(json.dumps(rows[0]), encoding="utf-8")

    class _NameEngine:
        def analyze(self, text, language="en"):
            from app.privacy.presidio_analyzer import PIIEntity

            return [PIIEntity("PERSON", 0, 11, 0.9)]

    report = evaluate(_NameEngine(), source)

    assert report["entity_count_accuracy"] == 1.0
    assert report["exact_span"]["tp"] == 1
    # Keep component whitespace outside the character-level gold mask.
    assert report["character_by_type"]["PERSON"]["fp_characters"] == 1
