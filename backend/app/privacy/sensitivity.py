HIGH_SENSITIVITY_ENTITIES = [
    "CREDIT_CARD",
    "AADHAAR",
    "PASSWORD",
    "US_SSN",
    "CRYPTO",
    "IBAN_CODE",
    "US_BANK_NUMBER"
]

MODERATE_SENSITIVITY_ENTITIES = [
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "US_PASSPORT",
    "US_DRIVER_LICENSE",
    "UK_NHS"
]

LOW_SENSITIVITY_ENTITIES = [
    "PERSON",
    "IP_ADDRESS",
    "DATE_TIME",
    "LOCATION",
    "NRP", # Nationality, religious or political group
    "MEDICAL_LICENSE",
    "URL"
]

def classify_entity_sensitivity(entity_type: str) -> str:
    """Returns HIGH, MODERATE, LOW or UNKNOWN based on entity type."""
    if entity_type in HIGH_SENSITIVITY_ENTITIES:
        return "HIGH"
    if entity_type in MODERATE_SENSITIVITY_ENTITIES:
        return "MODERATE"
    if entity_type in LOW_SENSITIVITY_ENTITIES:
        return "LOW"
    return "UNKNOWN"

def calculate_sensitivity_score(high_count: int, moderate_count: int, low_count: int) -> int:
    """Calculates S = min(10H + 5M + 1L, 100)"""
    score = (10 * high_count) + (5 * moderate_count) + (1 * low_count)
    return min(score, 100)

def determine_risk_category(score: int) -> str:
    """Classify document sensitivity tier strictly from S = min(10H + 5M + 1L, 100).

    Paper thresholds (IEEE Access 2026):
      - SAFE: S < 20
      - SENSITIVE: 20 <= S < 60
      - HIGH_RISK: S >= 60

    Note: Inline enforcement policies (see app.services.inline_enforcement)
    also treat explicit critical credential leaks (e.g. plaintext PASSWORD,
    unencrypted SSH/API key material, or single card exports to untrusted
    external domains) as policy-blockable triggers independently of S so a
    single leaked secret does not artificially inflate S above 10.
    """
    if score < 20:
        return "SAFE"
    elif score < 60:
        return "SENSITIVE"
    else:
        return "HIGH_RISK"
