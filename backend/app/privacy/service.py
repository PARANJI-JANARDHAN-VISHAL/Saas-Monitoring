import asyncio
import threading
from typing import Dict, List

from app.core.config import settings
from app.database.mongodb import get_database
from app.privacy.presidio_analyzer import get_analyzer, get_engine_name
from app.privacy.schemas import EntitySummary, PrivacyAnalysisRequest, PrivacyFindingModel
from app.privacy.sensitivity import (
    calculate_sensitivity_score,
    classify_entity_sensitivity,
    determine_risk_category,
    evaluate_sensitivity_policy,
)

_analysis_lock = threading.Lock()


def _detect_entities(text: str, chunk_size: int):
    # Presidio/spaCy is synchronous and shares a model instance. Keep inference
    # off the ASGI event loop and serialize access to the shared model.
    with _analysis_lock:
        analyzer = get_analyzer()
        if len(text) <= chunk_size:
            return analyzer.analyze(text=text, language="en")
        overlap = min(256, max(1, chunk_size // 2))
        step = max(1, chunk_size - overlap)
        unique_spans = set()
        for start in range(0, len(text), step):
            for result in analyzer.analyze(text=text[start:start + chunk_size], language="en"):
                unique_spans.add((result.entity_type, start + result.start, start + result.end))
        # Chunk overlap can yield differently sized spans for the same entity
        # near a boundary (for example, a long card number). Merge overlapping
        # same-type spans so one source value contributes only one finding.
        merged = []
        for entity_type, span_start, span_end in sorted(unique_spans, key=lambda item: (item[0], item[1], item[2])):
            if merged and merged[-1][0] == entity_type and span_start < merged[-1][2]:
                previous_type, previous_start, previous_end = merged[-1]
                merged[-1] = (previous_type, previous_start, max(previous_end, span_end))
            else:
                merged.append((entity_type, span_start, span_end))
        # A chunk can start inside a payment card, causing the sequence model
        # to interpret part of that PAN as a phone number. Once another
        # overlapping chunk identifies the full card, discard the contained
        # phone fragment so one value cannot contribute two findings.
        card_spans = [
            (start, end)
            for entity_type, start, end in merged
            if entity_type == "CREDIT_CARD"
        ]
        return [
            item
            for item in merged
            if item[0] != "PHONE_NUMBER"
            or not any(start < item[2] and item[1] < end for start, end in card_spans)
        ]


async def analyze_text(
    request: PrivacyAnalysisRequest,
    user_id: str,
    *,
    source: str = "manual_text",
    ocr_engine: str | None = None,
    file_type: str | None = None,
    page_count: int | None = None,
    allow_large_text: bool = False,
) -> PrivacyFindingModel:
    """Detect PII in controlled text and persist only derived metadata.

    The caller must supply the server-assigned ``user_id``. Raw text never
    leaves this function except as transient in-memory data.
    """
    if not user_id:
        raise ValueError("An owning user is required.")
    chunk_size = max(1, int(settings.PII_MAX_TEXT_LENGTH))
    maximum_length = (
        settings.PII_MAX_FILE_TEXT_LENGTH if allow_large_text else chunk_size
    )
    if len(request.text) > maximum_length:
        raise ValueError(f"Text exceeds the maximum length of {maximum_length} characters.")

    results = await asyncio.to_thread(_detect_entities, request.text, chunk_size)

    entity_counts: Dict[str, int] = {}
    for result in results:
        entity_type = result[0] if isinstance(result, tuple) else result.entity_type
        entity_counts[entity_type] = entity_counts.get(entity_type, 0) + 1

    high_count = 0
    moderate_count = 0
    low_count = 0
    entity_summaries: List[EntitySummary] = []

    for entity_type, count in sorted(entity_counts.items()):
        sensitivity = classify_entity_sensitivity(entity_type)
        if sensitivity == "HIGH":
            high_count += count
        elif sensitivity == "MODERATE":
            moderate_count += count
        elif sensitivity == "LOW":
            low_count += count
        # UNKNOWN entities are recorded but intentionally carry no score weight.
        entity_summaries.append(
            EntitySummary(entity_type=entity_type, sensitivity=sensitivity, count=count)
        )

    score = calculate_sensitivity_score(high_count, moderate_count, low_count)
    policy = evaluate_sensitivity_policy(score, list(entity_counts.keys()))
    finding = PrivacyFindingModel(
        file_id=request.file_id,
        event_id=request.event_id,
        user_id=user_id,
        entities=entity_summaries,
        high_count=high_count,
        moderate_count=moderate_count,
        low_count=low_count,
        sensitivity_score=score,
        category=str(policy["category"]),
        critical_credentials_detected=bool(policy["critical_credentials_detected"]),
        policy_action=str(policy["policy_action"]),
        engine=get_engine_name(),
        source=source,
        ocr_engine=ocr_engine,
        file_type=file_type,
        page_count=page_count,
        text_length=len(request.text),
    )

    db = get_database()
    if db is not None:
        await db.pii_findings.insert_one(finding.model_dump())

    return finding
