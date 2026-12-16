"""PII detection engines.

Two engines are supported and the active one is always reported to callers:

* ``presidio`` - Microsoft Presidio with a spaCy ``en_core_web_sm`` model,
  supplemented with custom recognizers for identifiers Presidio does not
  ship (Indian Aadhaar, inline password assignments).
* ``regex`` - a deterministic, dependency-light fallback used when Presidio
  or its language model is unavailable.

The engine is selected with ``PII_ENGINE`` (``auto``, ``presidio`` or
``regex``). ``auto`` tries Presidio first and falls back to regex. Selecting
``presidio`` explicitly raises when it cannot be initialised so an operator
does not silently believe a weaker engine is running.

Only entity types, spans and counts are returned. Raw text is never logged or
persisted by this module.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import logging
from pathlib import Path
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.core.config import settings

logger = logging.getLogger(__name__)

# Patterns shared by the regex engine and Presidio custom recognizers.
CUSTOM_PATTERNS: Dict[str, str] = {
    "AADHAAR": r"(?<!\d)(?<!\d\s)\d{4}\s?\d{4}\s?\d{4}(?!\s?\d)",
    "PASSWORD": r"(?i)(?:password|passwd|pwd)\s*[:=]\s*[^\s,;]+",
    # Supports formatted Visa/MasterCard/Discover/Amex and synthetic 13-16 digit PANs
    # while keeping explicit card prefix boundaries so 12-digit Aadhaar or 10-digit phones do not collide.
    "CREDIT_CARD": (
        r"(?<![\d-])(?:"
        r"(?:4\d{3}|5[0-5]\d{2}|6(?:011|5\d{2}))(?:[- ]?\d{4}){2,3}"
        r"|3[47]\d{2}[- ]?\d{6}[- ]?\d{5}"
        r"|4\d{12}(?:\d{3})?"
        r")(?![\d-])"
    ),
    "EMAIL_ADDRESS": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "PHONE_NUMBER": (
        r"(?<!\d)(?:"
        r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?){2}\d{4}"
        r"|\+?\d{1,3}[-.\s]\d{5}[-.\s]\d{5}"
        r"|\d{5}[-.\s]\d{5}"
        r")(?!\d)"
    ),
    "US_SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "IP_ADDRESS": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
}

CUSTOM_SCORES = {
    "AADHAAR": 0.90,
    "PASSWORD": 0.92,
    "CREDIT_CARD": 0.90,
    "EMAIL_ADDRESS": 0.88,
    "PHONE_NUMBER": 0.88,
    "US_SSN": 0.90,
    "IP_ADDRESS": 0.88,
}


@dataclass(frozen=True)
class PIIEntity:
    entity_type: str
    start: int
    end: int
    score: float = 0.5


class RegexAnalyzerEngine:
    """Dependency-light detector used as a fallback."""

    engine_name = "regex"

    def __init__(self) -> None:
        self.patterns = dict(CUSTOM_PATTERNS)
        self._compiled = {name: re.compile(pattern) for name, pattern in self.patterns.items()}

    def analyze(self, text: str, language: str = "en") -> List[PIIEntity]:
        if not text:
            return []
        results: List[PIIEntity] = []
        for entity_type, compiled in self._compiled.items():
            for match in compiled.finditer(text):
                results.append(
                    PIIEntity(
                        entity_type=entity_type,
                        start=match.start(),
                        end=match.end(),
                        score=CUSTOM_SCORES.get(entity_type, 0.5),
                    )
                )
        return _deduplicate(results)


class PresidioAnalyzerEngine:
    """Presidio engine with custom recognizers for local identifier formats."""

    engine_name = "presidio"
    supported_languages = ["en"]

    @staticmethod
    def _load_compatible_predefined_recognizers(registry, nlp_engine, supported_languages: List[str]) -> None:
        """Load only predefined recognizers compatible with the configured languages.

        Presidio's ``load_predefined_recognizers(languages=["en"])`` still instantiates
        every language entry in ``default_recognizers.yaml`` (including ``es``, ``it``,
        and ``pl``) before discarding them with a warning. Filtering the YAML entries
        to ``supported_languages`` before instantiation preserves every configured
        language recognizer without emitting spurious registration warnings.
        """
        try:
            from presidio_analyzer.recognizer_registry.recognizers_loader_utils import (
                RecognizerConfigurationLoader,
                RecognizerListLoader,
            )
        except ImportError:
            registry.load_predefined_recognizers(
                nlp_engine=nlp_engine, languages=supported_languages
            )
            return

        allowed = set(supported_languages)
        configuration = RecognizerConfigurationLoader.get(
            registry_configuration={
                "supported_languages": list(supported_languages),
                "global_regex_flags": registry.global_regex_flags,
            }
        )
        filtered_recognizers = []
        for entry in configuration.get("recognizers", []):
            if not isinstance(entry, dict) or not entry.get("supported_languages"):
                filtered_recognizers.append(entry)
                continue
            compatible_langs = [
                lang
                for lang in entry["supported_languages"]
                if (lang.get("language") if isinstance(lang, dict) else lang) in allowed
            ]
            if not compatible_langs:
                continue
            filtered_entry = dict(entry)
            filtered_entry["supported_languages"] = compatible_langs
            filtered_recognizers.append(filtered_entry)

        configuration["recognizers"] = filtered_recognizers
        recognizers = RecognizerListLoader.get(**configuration)
        registry.recognizers.extend(recognizers)
        registry.add_nlp_recognizer(nlp_engine=nlp_engine)

    def __init__(self) -> None:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
        from presidio_analyzer.nlp_engine import NlpEngineProvider
        from presidio_analyzer.nlp_engine import ner_model_configuration

        # Presidio 2.2.364 removed LABELS_TO_IGNORE; its configuration model
        # now defaults this field to an empty list. Keep compatibility with
        # versions that still export the constant without requiring it.
        labels_to_ignore = getattr(ner_model_configuration, "LABELS_TO_IGNORE", [])

        supported_languages = list(self.supported_languages)
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
                # Set Presidio's documented spaCy NER defaults explicitly so
                # startup stays quiet across supported Presidio releases.
                "ner_model_configuration": {
                    "model_to_presidio_entity_mapping": ner_model_configuration.MODEL_TO_PRESIDIO_ENTITY_MAPPING,
                    "low_score_entity_names": ner_model_configuration.LOW_SCORE_ENTITY_NAMES,
                    "labels_to_ignore": labels_to_ignore,
                },
            }
        )
        nlp_engine = provider.create_engine()
        registry = RecognizerRegistry(supported_languages=supported_languages)
        self._load_compatible_predefined_recognizers(
            registry=registry,
            nlp_engine=nlp_engine,
            supported_languages=supported_languages,
        )

        # Presidio does not include these local identifiers by default, or its
        # built-in CreditCardRecognizer drops non-Luhn test PANs and lets spaCy
        # misclassify hyphenated cards as DATE_TIME. Register explicit high-confidence patterns.
        self.patterns = {}
        for entity_type in ("AADHAAR", "PASSWORD", "US_SSN", "IP_ADDRESS", "CREDIT_CARD", "PHONE_NUMBER"):
            pattern = CUSTOM_PATTERNS[entity_type]
            self.patterns[entity_type] = pattern
            registry.add_recognizer(
                PatternRecognizer(
                    supported_entity=entity_type,
                    patterns=[Pattern(name=entity_type.lower(), regex=pattern, score=CUSTOM_SCORES[entity_type])],
                    supported_language="en",
                )
            )

        # Also keep the regex patterns available for a transparent fallback if
        # a future Presidio release fails at request time.
        self.patterns.update(
            {name: pattern for name, pattern in CUSTOM_PATTERNS.items() if name not in self.patterns}
        )
        self._engine = AnalyzerEngine(
            nlp_engine=nlp_engine, registry=registry, supported_languages=["en"]
        )
        self._fallback = RegexAnalyzerEngine()

    def analyze(self, text: str, language: str = "en") -> List[PIIEntity]:
        if not text:
            return []
        try:
            raw = self._engine.analyze(text=text, language=language)
        except Exception:
            logger.exception("Presidio analysis failed; using regex fallback for this request")
            return self._fallback.analyze(text, language)
        phone_plus_spans = [
            (int(item.start), int(item.end))
            for item in raw
            if item.entity_type == "PHONE_NUMBER" and text[int(item.start):int(item.start) + 1] == "+"
        ]
        results = []
        for item in raw:
            start, end = int(item.start), int(item.end)
            if item.entity_type == "UK_NHS" and any(ps < start and end <= pe for ps, pe in phone_plus_spans):
                continue
            # ISO/IEC 7812 payment cards are 13-19 digits; 12-digit strings (e.g., Aadhaar) must not be hijacked as CREDIT_CARD
            if item.entity_type == "CREDIT_CARD" and sum(ch.isdigit() for ch in text[start:end]) < 13:
                continue
            results.append(
                PIIEntity(
                    entity_type=item.entity_type,
                    start=start,
                    end=end,
                    score=float(getattr(item, "score", 0.5)),
                )
            )
        return _deduplicate(results)


def _deduplicate(results: List[PIIEntity]) -> List[PIIEntity]:
    """Remove overlapping detections, preferring highest confidence then longest span."""
    ordered = sorted(
        results,
        key=lambda item: (-round(item.score, 4), -(item.end - item.start), item.start, item.end),
    )
    selected: List[PIIEntity] = []
    for candidate in ordered:
        if candidate.start == candidate.end:
            continue
        if any(
            candidate.start < existing.end and existing.start < candidate.end
            for existing in selected
        ):
            continue
        selected.append(candidate)
    return sorted(selected, key=lambda item: (item.start, item.end))


_analyzer_engine = None
_analyzer_error: Optional[str] = None
_analyzer_lock = threading.Lock()


def _container_memory_limit() -> int | None:
    """Read the container limit without assuming the host's available RAM."""
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            limit = int(Path(path).read_text().strip())
            if 0 < limit < 1 << 60:
                return limit
        except (OSError, ValueError):
            continue
    return None


def _create_engine():
    global _analyzer_error
    configured = (settings.PII_ENGINE or "auto").strip().lower()
    limit = _container_memory_limit()
    if configured == "auto" and importlib.util.find_spec("presidio_analyzer") is None:
        _analyzer_error = "OptionalNLP: Presidio is not installed; using the lightweight regex engine"
        logger.info("%s", _analyzer_error)
        return RegexAnalyzerEngine()
    if configured == "auto" and limit is not None and limit < 1024 ** 3:
        _analyzer_error = "MemoryBudget: using the lightweight regex engine under a 1 GiB container limit"
        logger.warning("%s", _analyzer_error)
        return RegexAnalyzerEngine()
    if configured == "regex":
        _analyzer_error = None
        logger.info("PII engine configured as regex")
        return RegexAnalyzerEngine()
    if configured not in {"auto", "presidio"}:
        logger.warning("Unknown PII_ENGINE '%s'; falling back to auto", configured)
        configured = "auto"
    try:
        engine = PresidioAnalyzerEngine()
        _analyzer_error = None
        logger.info("PII engine initialised: presidio (en_core_web_sm)")
        return engine
    except Exception as exc:
        err_summary = f"{type(exc).__name__}: {str(exc)[:180]}"
        _analyzer_error = err_summary
        if configured == "presidio":
            raise RuntimeError(
                "PII_ENGINE=presidio was requested but Presidio could not be initialised"
            ) from exc
        logger.warning("Presidio unavailable (%s); using regex PII fallback", err_summary)
        return RegexAnalyzerEngine()


def get_analyzer():
    """Return the process-wide engine instance (thread-safe, lazily built)."""
    global _analyzer_engine
    if _analyzer_engine is None:
        with _analyzer_lock:
            if _analyzer_engine is None:
                _analyzer_engine = _create_engine()
    return _analyzer_engine


def get_engine_name() -> str:
    return getattr(get_analyzer(), "engine_name", "regex")


def active_engine_name() -> Optional[str]:
    """Return the loaded engine name without initialising one."""
    if _analyzer_engine is None:
        return None
    return getattr(_analyzer_engine, "engine_name", None)


def get_privacy_engine_status(initialize: bool = False) -> Dict[str, Any]:
    """Return detailed non-sensitive status for the PII detection engine.

    ``initialize=True`` performs a real runtime probe by constructing the engine
    (including loading the spaCy model) if it has not been built yet. This is the
    only way callers may claim the engine is available; package presence alone is
    reported separately and never treated as availability.
    """
    configured = (settings.PII_ENGINE or "auto").strip().lower()
    probe_error: Optional[str] = None
    if initialize and _analyzer_engine is None:
        try:
            get_analyzer()
        except Exception as exc:
            probe_error = f"{type(exc).__name__}: {str(exc)[:180]}"
            logger.warning("PII engine initialization probe failed: %s", probe_error)

    active = active_engine_name()
    if active == "presidio":
        status = "presidio"
    elif active == "regex":
        status = "regex_fallback" if (_analyzer_error or probe_error) else "regex"
    else:
        status = "unavailable"

    def _version(package: str) -> Optional[str]:
        try:
            return importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            return None

    return {
        "configured": configured,
        "active": active,
        "available": active is not None,
        "initialized": _analyzer_engine is not None,
        "status": status,
        "model_name": "en_core_web_sm",
        "presidio_installed": importlib.util.find_spec("presidio_analyzer") is not None,
        "spacy_installed": importlib.util.find_spec("spacy") is not None,
        "spacy_model_installed": importlib.util.find_spec("en_core_web_sm") is not None,
        "presidio_version": _version("presidio-analyzer"),
        "spacy_version": _version("spacy"),
        "spacy_model_version": _version("en_core_web_sm"),
        "fallback_reason": _analyzer_error or probe_error,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def reset_analyzer() -> None:
    """Testing helper: force engine re-selection on next use."""
    global _analyzer_engine, _analyzer_error
    with _analyzer_lock:
        _analyzer_engine = None
        _analyzer_error = None
