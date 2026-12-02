"""Blind PII evaluation tests across all 9 required IEEE entity types."""

from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine
from app.privacy.sensitivity import (
    calculate_sensitivity_score,
    classify_entity_sensitivity,
    determine_risk_category,
)
from scripts.run_pii_eval import TARGET_ENTITIES, evaluate_pii_engine


def test_presidio_all_9_entities_and_blind_metrics():
    engine = PresidioAnalyzerEngine()
    metrics = evaluate_pii_engine(engine)

    # Verify all 9 required entity types are evaluated and detected accurately
    for entity in TARGET_ENTITIES:
        assert entity in metrics["per_entity"]
        assert metrics["per_entity"][entity]["recall"] >= 0.9, f"Low recall for {entity}: {metrics['per_entity'][entity]}"

    # Structured entities must have zero FPs; DATE_TIME NER may see benign temporal words like "Quarterly"
    assert metrics["micro"]["recall"] >= 0.95
    assert metrics["micro"]["f1"] >= 0.90
    assert metrics["micro"]["fnr"] <= 0.05


def test_single_credit_card_not_misclassified_as_date_time():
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


def test_regex_fallback_blind_structured_pii():
    engine = RegexAnalyzerEngine()
    metrics = evaluate_pii_engine(engine)
    for structured in ("AADHAAR", "US_SSN", "CREDIT_CARD", "PASSWORD", "EMAIL_ADDRESS", "PHONE_NUMBER", "IP_ADDRESS"):
        assert metrics["per_entity"][structured]["f1"] == 1.0
