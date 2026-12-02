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


CRITICAL_CREDENTIAL_ENTITIES = frozenset(HIGH_SENSITIVITY_ENTITIES)


def has_critical_credentials(entity_types: list[str] | set[str] | tuple[str, ...]) -> bool:
    """Return True if any critical credential identifier (HIGH sensitivity) is present."""
    return any(str(ent).upper() in CRITICAL_CREDENTIAL_ENTITIES for ent in entity_types)


def evaluate_sensitivity_policy(score: int, entity_types: list[str] | set[str] | tuple[str, ...]) -> dict[str, object]:
    """Combine numeric IEEE Eq. (1) tiering with Section III-D(3) critical-credential blocking.

    Preserves ``S = min(10H + 5M + 1L, 100)`` and strict numeric category thresholds
    while ensuring even a single leaked critical credential (e.g. 1 CREDIT_CARD with S=10)
    surfaces ``critical_credentials_detected=True`` and ``policy_action="BLOCK_CRITICAL_CREDENTIAL"``.
    """
    category = determine_risk_category(score)
    critical = has_critical_credentials(entity_types)
    if score >= 60 or critical:
        policy_action = "BLOCK_CRITICAL_CREDENTIAL" if (critical and score < 60) else "BLOCK_HIGH_RISK"
    elif score >= 20:
        policy_action = "ALERT"
    else:
        policy_action = "ALLOW"
    return {
        "sensitivity_score": score,
        "category": category,
        "critical_credentials_detected": critical,
        "policy_action": policy_action,
    }
