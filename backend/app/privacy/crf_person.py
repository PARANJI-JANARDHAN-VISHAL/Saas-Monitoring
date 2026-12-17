"""Compact CRF sequence recognizer used by the low-memory PII engine."""

from __future__ import annotations

from pathlib import Path
import re
import threading
from typing import Any

_TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)
_MODEL_PATH = Path(__file__).with_name("models") / "pii_sequence.crfsuite"
_LOCAL = threading.local()
_MISSING = object()


class ScoredPIISpans(list):
    """List-compatible sequence spans with token-label confidence metadata."""

    def __init__(self, spans: list[tuple[str, int, int]], confidences: dict[tuple[str, int, int], float]):
        super().__init__(spans)
        self.confidences = confidences


def _shape(word: str) -> str:
    value = "".join(
        "X" if char.isupper() else "x" if char.islower() else "d" if char.isdigit() else char
        for char in word
    )
    value = re.sub(r"X{2,}", "XX", value)
    value = re.sub(r"x{2,}", "xx", value)
    value = re.sub(r"d{2,}", "dd", value)
    return value[:12]


def _features(tokens: list[str], index: int) -> dict[str, Any]:
    word = tokens[index]
    result: dict[str, Any] = {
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
        if 0 <= position < len(tokens):
            neighbor = tokens[position]
            result[f"{name}.lower"] = neighbor.lower()
            result[f"{name}.shape"] = _shape(neighbor)
            result[f"{name}.istitle"] = neighbor.istitle()
            result[f"{name}.isdigit"] = neighbor.isdigit()
        else:
            result["BOS" if offset < 0 else "EOS"] = True
    return result


def _tagger():
    tagger = getattr(_LOCAL, "tagger", _MISSING)
    if tagger is not _MISSING:
        return tagger
    if not _MODEL_PATH.is_file():
        _LOCAL.tagger = None
        return None
    try:
        import pycrfsuite

        tagger = pycrfsuite.Tagger()
        tagger.open(str(_MODEL_PATH))
    except Exception:
        tagger = None
    _LOCAL.tagger = tagger
    return tagger


def recognize_pii_spans(text: str) -> list[tuple[str, int, int]] | None:
    """Return CRF entity spans, or None when the optional model is unavailable."""
    tagger = _tagger()
    if tagger is None:
        return None
    tokens = [(match.group(), match.start(), match.end()) for match in _TOKEN_RE.finditer(text)]
    if not tokens:
        return []
    labels = tagger.tag([_features([token[0] for token in tokens], i) for i in range(len(tokens))])
    spans: list[tuple[str, int, int]] = []
    confidences: dict[tuple[str, int, int], float] = {}
    start: int | None = None
    start_index: int | None = None
    entity_type: str | None = None
    for index, label in enumerate([*labels, "O"]):
        is_entity = label.startswith(("B-", "I-"))
        current_type = label[2:] if is_entity else None
        starts_new = label.startswith("B-") or current_type != entity_type
        if is_entity and (start is None or starts_new):
            if start is not None:
                end = tokens[index - 1][2]
                if not any(char in text[start:end] for char in "\r\n"):
                    span = (entity_type or "PERSON", start, end)
                    spans.append(span)
                    confidences[span] = min(
                        float(tagger.marginal(labels[position], position))
                        for position in range(start_index, index)
                    ) if start_index is not None else 0.0
            start = tokens[index][1]
            start_index = index
            entity_type = current_type
        elif not is_entity and start is not None:
            end = tokens[index - 1][2]
            # A single model span must not bridge headings or adjacent lines.
            if not any(char in text[start:end] for char in "\r\n"):
                span = (entity_type or "PERSON", start, end)
                spans.append(span)
                confidences[span] = min(
                    float(tagger.marginal(labels[position], position))
                    for position in range(start_index, index)
                ) if start_index is not None else 0.0
            start = None
            start_index = None
            entity_type = None
    return ScoredPIISpans(spans, confidences)


def recognize_person_spans(text: str) -> list[tuple[int, int]] | None:
    """Compatibility helper for callers that only need person spans."""
    spans = recognize_pii_spans(text)
    if spans is None:
        return None
    return [(start, end) for entity_type, start, end in spans if entity_type == "PERSON"]


def is_person_model_available() -> bool:
    return _tagger() is not None
