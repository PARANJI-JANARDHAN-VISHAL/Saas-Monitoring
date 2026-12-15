"""Expanded 50-document blind PII evaluation and critical-credential policy tests."""

from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine
from app.core.config import settings
from app.privacy.schemas import PrivacyAnalysisRequest
from app.privacy.sensitivity import (
    calculate_sensitivity_score,
    classify_entity_sensitivity,
    determine_risk_category,
    evaluate_sensitivity_policy,
)
from app.privacy.service import analyze_text
import pytest
from scripts.run_pii_eval import TARGET_ENTITIES, build_blind_pii_dataset, evaluate_pii_engine


def test_presidio_50_doc_all_9_entities_and_blind_metrics():
    dataset = build_blind_pii_dataset()
    assert len(dataset) == 50

    engine = PresidioAnalyzerEngine()
    metrics = evaluate_pii_engine(engine, dataset=dataset)
    assert metrics["sample_count"] == 50

    # All 9 required entity categories are evaluated with genuine un-inflated metrics:
    # structured identifiers require >= 0.90 F1; statistical NER (PERSON on en_core_web_sm) reports honestly (>= 0.70 F1)
    for entity in TARGET_ENTITIES:
        m = metrics["per_entity"][entity]
        assert m["tp"] >= 6, f"Insufficient support for {entity}"
        if entity == "PERSON":
            assert m["f1"] >= 0.70, f"Unexpectedly low PERSON NER F1: {m}"
        else:
            assert m["recall"] >= 0.90, f"Low recall for {entity}: {m}"
            assert m["precision"] >= 0.90, f"Low precision for {entity}: {m}"

    assert metrics["micro"]["f1"] >= 0.92
    assert metrics["micro"]["fnr"] <= 0.08


def test_single_credit_card_preserves_eq1_score_and_triggers_critical_credential_policy():
    engine = PresidioAnalyzerEngine()
    findings = engine.analyze("4111-2222-3333-4444")
    entity_types = [f.entity_type for f in findings]
    assert entity_types == ["CREDIT_CARD"]
    high = sum(1 for f in findings if classify_entity_sensitivity(f.entity_type) == "HIGH")
    mod = sum(1 for f in findings if classify_entity_sensitivity(f.entity_type) == "MODERATE")
    low = sum(1 for f in findings if classify_entity_sensitivity(f.entity_type) == "LOW")
    score = calculate_sensitivity_score(high, mod, low)
    assert score == 10
    assert determine_risk_category(score) == "SAFE"

    # Critical credential policy surfaces immediate block trigger without distorting S=10
    policy = evaluate_sensitivity_policy(score, entity_types)
    assert policy["critical_credentials_detected"] is True
    assert policy["policy_action"] == "BLOCK_CRITICAL_CREDENTIAL"


@pytest.mark.asyncio
async def test_analyze_text_surfaces_critical_credential_policy(db):
    finding = await analyze_text(
        PrivacyAnalysisRequest(text="4111-2222-3333-4444", file_id="card-policy-1"),
        user_id="policy-test-user",
    )
    assert finding.sensitivity_score == 10
    assert finding.category == "SAFE"
    assert finding.critical_credentials_detected is True
    assert finding.policy_action == "BLOCK_CRITICAL_CREDENTIAL"


def test_presidio_initialization_emits_no_recognizer_warnings(caplog):
    with caplog.at_level("WARNING", logger="presidio-analyzer"):
        engine = PresidioAnalyzerEngine()

    warnings = [rec for rec in caplog.records if rec.levelname in {"WARNING", "ERROR"}]
    assert warnings == [], f"Unexpected Presidio startup warnings: {[r.message for r in warnings]}"

    # Ensure English built-in and custom recognizers remain fully active
    findings = engine.analyze(
        "Contact jane.doe@example.com, SSN 123-45-6789, Aadhaar 2345 6789 0123, card 4111-2222-3333-4444"
    )
    detected = {f.entity_type for f in findings}
    assert {"EMAIL_ADDRESS", "US_SSN", "AADHAAR", "CREDIT_CARD"}.issubset(detected)


def test_regex_fallback_50_doc_structured_pii():
    engine = RegexAnalyzerEngine()
    metrics = evaluate_pii_engine(engine)
    for structured in ("AADHAAR", "US_SSN", "CREDIT_CARD", "PASSWORD", "EMAIL_ADDRESS", "PHONE_NUMBER", "IP_ADDRESS"):
        assert metrics["per_entity"][structured]["precision"] == 1.0
        assert metrics["per_entity"][structured]["recall"] == 1.0


@pytest.mark.asyncio
async def test_large_cloud_text_is_scanned_in_chunks_without_duplicate_counts(db, monkeypatch):
    monkeypatch.setattr(settings, "PII_MAX_TEXT_LENGTH", 64)
    monkeypatch.setattr(settings, "PII_MAX_FILE_TEXT_LENGTH", 1000)
    monkeypatch.setattr("app.privacy.service.get_analyzer", lambda: RegexAnalyzerEngine())
    card = "4111-2222-3333-4444"
    text = ("x" * 55) + card + ("y" * 20) + card + ("z" * 30) + card

    finding = await analyze_text(
        PrivacyAnalysisRequest(text=text, file_id="long-cloud-document"),
        user_id="pii-chunk-test-user",
        source="offline_cloud_analysis",
        allow_large_text=True,
    )

    assert finding.high_count == 3
    assert finding.sensitivity_score == 30
    assert finding.text_length == len(text)


@pytest.mark.asyncio
async def test_ordinary_text_analysis_keeps_configured_size_limit(db, monkeypatch):
    monkeypatch.setattr(settings, "PII_MAX_TEXT_LENGTH", 32)
    with pytest.raises(ValueError, match="maximum length of 32 characters"):
        await analyze_text(
            PrivacyAnalysisRequest(text="x" * 33),
            user_id="pii-size-test-user",
        )
