"""Focused unit and integration test suite for real-time SaaS token identity validation.

Validates all 13 required scenarios + mandatory security corrections:
  1. Valid, verifiable identity (valid RS256 JWT, valid signature, issuer, audience -> VERIFIED).
  2. Invalid token (tampered claims/structure -> INVALID).
  3. Expired token (past exp -> EXPIRED).
  4. Missing token (no Authorization header -> MISSING).
  5. Malformed token (garbage/corrupt characters -> INVALID).
  6. Unverifiable opaque token (Google ya29... / opaque -> UNVERIFIED).
  7. Invalid JWT signature (tampered signature / wrong key -> INVALID).
  8. Invalid issuer or audience (untrusted issuer or audience mismatch -> INVALID).
  9. Google Drive identity handling (OIDC JWT vs opaque token).
  10. Microsoft Graph / OneDrive identity handling (upn, preferred_username, email).
  11. Authorization header and token leakage prevention (zero raw tokens in logs or metadata).
  12. Backward compatibility with existing event payloads.
  13. Downstream risk and anomaly pipeline compatibility.
  14. Anti-forgery verification: clients cannot forge identity_status=VERIFIED or identity_verified=True.
  15. Unavailable validation services or unconfigured JWKS keys treated safely as UNVERIFIED.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict
from unittest.mock import AsyncMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest
from httpx import AsyncClient

from app.api.events import create_event
from app.main import app
from app.models.event import ActionEnum, EventModel
from app.proxy.event_mapper import EventMapper
from app.services.token_validator import (
    IdentityValidationStatus,
    SaaSTokenValidator,
    generate_identity_proof,
    verify_identity_proof,
)


@pytest.fixture(scope="module")
def rsa_key_pair():
    """Generate a persistent RSA keypair for JWT signing tests."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, pub_pem


@pytest.fixture(autouse=True)
def clean_trusted_keys():
    """Ensure trusted keys are cleared before and after each test."""
    SaaSTokenValidator.clear_trusted_keys()
    yield
    SaaSTokenValidator.clear_trusted_keys()


def create_signed_jwt(
    private_key,
    claims: Dict,
    kid: str = "key-test-1",
    alg: str = "RS256",
) -> str:
    headers = {"kid": kid}
    return jwt.encode(claims, private_key, algorithm=alg, headers=headers)


# -----------------------------------------------------------------------------
# 1. Valid, Verifiable Identity
# -----------------------------------------------------------------------------
def test_valid_verifiable_microsoft_jwt(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    SaaSTokenValidator.register_trusted_key("key-test-1", pub_pem)

    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://login.microsoftonline.com/common/v2.0",
        "aud": "https://graph.microsoft.com",
        "upn": "alice@contoso.com",
        "sub": "user_alice_001",
        "exp": (now + timedelta(hours=1)).timestamp(),
        "nbf": (now - timedelta(minutes=5)).timestamp(),
    }
    token = create_signed_jwt(priv_key, claims, kid="key-test-1")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.VERIFIED
    assert res.user_id == "alice@contoso.com"
    assert res.session_id.startswith("session_")
    assert res.reason == "verified_onedrive_jwt"
    assert res.evidence_proof is not None
    assert verify_identity_proof(res.status.value, res.user_id, res.session_id, "onedrive", res.evidence_proof)


# -----------------------------------------------------------------------------
# 2. Invalid Token (Tampered structure / payload)
# -----------------------------------------------------------------------------
def test_invalid_tampered_token():
    headers = {"Authorization": "Bearer invalid.tampered.token"}
    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.INVALID
    assert res.user_id is None
    assert "malformed" in res.reason


# -----------------------------------------------------------------------------
# 3. Expired Token
# -----------------------------------------------------------------------------
def test_expired_token(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    SaaSTokenValidator.register_trusted_key("key-test-1", pub_pem)

    past = datetime.now(timezone.utc) - timedelta(hours=2)
    claims = {
        "iss": "https://login.microsoftonline.com/common/v2.0",
        "aud": "https://graph.microsoft.com",
        "upn": "bob@contoso.com",
        "exp": past.timestamp(),
    }
    token = create_signed_jwt(priv_key, claims, kid="key-test-1")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.EXPIRED
    assert res.user_id is None
    assert res.reason == "token_expired"


# -----------------------------------------------------------------------------
# 4. Missing Token
# -----------------------------------------------------------------------------
def test_missing_token():
    headers = {"Accept": "application/json"}
    res = SaaSTokenValidator.validate_request_identity(headers, "google_drive")
    assert res.status == IdentityValidationStatus.MISSING
    assert res.user_id is None
    assert res.reason == "missing_authorization_header"


# -----------------------------------------------------------------------------
# 5. Malformed Token
# -----------------------------------------------------------------------------
def test_malformed_token():
    # Non-bearer or corrupted authorization string
    headers = {"Authorization": "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="}
    res = SaaSTokenValidator.validate_request_identity(headers, "google_drive")
    assert res.status == IdentityValidationStatus.INVALID
    assert res.reason == "malformed_authorization_header"


# -----------------------------------------------------------------------------
# 6. Unverifiable Opaque Token (e.g. Google ya29... token)
# -----------------------------------------------------------------------------
def test_unverifiable_opaque_token():
    opaque_token = "ya29.a0AfH6SMTestOpaqueGoogleDriveToken1234567890abcdef"
    headers = {"Authorization": f"Bearer {opaque_token}"}
    res = SaaSTokenValidator.validate_request_identity(headers, "google_drive")

    assert res.status == IdentityValidationStatus.UNVERIFIED
    assert res.user_id is None
    assert res.session_id.startswith("session_")
    assert res.reason == "opaque_token_unverified"


# -----------------------------------------------------------------------------
# 7. Invalid JWT Signature (Tampered or wrong key)
# -----------------------------------------------------------------------------
def test_invalid_jwt_signature(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    # Register a different RSA key as the trusted key
    other_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pub_pem = other_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    SaaSTokenValidator.register_trusted_key("key-test-1", other_pub_pem)

    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://login.microsoftonline.com/common/v2.0",
        "aud": "https://graph.microsoft.com",
        "upn": "charlie@contoso.com",
        "exp": (now + timedelta(hours=1)).timestamp(),
    }
    # Sign with priv_key, but validator has other_pub_pem
    token = create_signed_jwt(priv_key, claims, kid="key-test-1")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.INVALID
    assert res.user_id is None
    assert "signature" in res.reason


# -----------------------------------------------------------------------------
# 8. Invalid Issuer or Audience
# -----------------------------------------------------------------------------
def test_invalid_issuer(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    SaaSTokenValidator.register_trusted_key("key-test-1", pub_pem)

    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://attacker.com/evil_auth",
        "aud": "https://graph.microsoft.com",
        "upn": "david@contoso.com",
        "exp": (now + timedelta(hours=1)).timestamp(),
    }
    token = create_signed_jwt(priv_key, claims, kid="key-test-1")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.INVALID
    assert res.reason == "untrusted_microsoft_issuer"


def test_invalid_audience(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    SaaSTokenValidator.register_trusted_key("key-test-1", pub_pem)

    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://login.microsoftonline.com/common/v2.0",
        "aud": "https://other-service.attacker.org",
        "upn": "david@contoso.com",
        "exp": (now + timedelta(hours=1)).timestamp(),
    }
    token = create_signed_jwt(priv_key, claims, kid="key-test-1")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.INVALID
    assert res.reason == "invalid_audience"


# -----------------------------------------------------------------------------
# 9. Google Drive Identity Handling (OIDC JWT)
# -----------------------------------------------------------------------------
def test_google_drive_oidc_jwt(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    SaaSTokenValidator.register_trusted_key("google-key-1", pub_pem)

    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://accounts.google.com",
        "aud": "https://accounts.google.com",
        "email": "analyst@enterprise-sample.com",
        "sub": "google_sub_9988",
        "exp": (now + timedelta(hours=1)).timestamp(),
    }
    token = create_signed_jwt(priv_key, claims, kid="google-key-1")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "google_drive")
    assert res.status == IdentityValidationStatus.VERIFIED
    assert res.user_id == "analyst@enterprise-sample.com"
    assert res.reason == "verified_google_drive_jwt"


# -----------------------------------------------------------------------------
# 10. Microsoft Graph / OneDrive Identity Handling (Claims resolution)
# -----------------------------------------------------------------------------
def test_microsoft_graph_preferred_username_fallback(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    SaaSTokenValidator.register_trusted_key("ms-key-1", pub_pem)

    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://sts.windows.net/test-tenant-id/",
        "aud": "https://graph.microsoft.com",
        "preferred_username": "soc_lead@tenant.onmicrosoft.com",
        "sub": "oid_abc123",
        "exp": (now + timedelta(hours=1)).timestamp(),
    }
    token = create_signed_jwt(priv_key, claims, kid="ms-key-1")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.VERIFIED
    assert res.user_id == "soc_lead@tenant.onmicrosoft.com"


# -----------------------------------------------------------------------------
# 11. Authorization-Header and Token Leakage Prevention
# -----------------------------------------------------------------------------
def test_authorization_header_redacted_in_proxy_event(rsa_key_pair):
    priv_key, pub_pem = rsa_key_pair
    SaaSTokenValidator.register_trusted_key("key-1", pub_pem)

    secret_raw_token = create_signed_jwt(
        priv_key,
        {
            "iss": "https://login.microsoftonline.com/common/v2.0",
            "aud": "https://graph.microsoft.com",
            "upn": "secret_user@contoso.com",
            "exp": (datetime.now(timezone.utc) + timedelta(hours=1)).timestamp(),
        },
        kid="key-1",
    )
    headers = {
        "Authorization": f"Bearer {secret_raw_token}",
        "Cookie": "session_id=secret_cookie_val",
        "X-API-Key": "secret_api_key_val",
        "Accept": "application/json",
    }

    event = EventMapper.create_event_from_request(
        method="GET",
        url="https://graph.microsoft.com/v1.0/drives/d1/items/doc1",
        headers=headers,
    )

    serialized = str(event.model_dump())
    assert secret_raw_token not in serialized
    assert "secret_cookie_val" not in serialized
    assert "secret_api_key_val" not in serialized
    assert event.metadata["headers"]["Authorization"] == "[REDACTED]"
    assert event.metadata["headers"]["Cookie"] == "[REDACTED]"
    assert event.metadata["headers"]["X-API-Key"] == "[REDACTED]"
    assert event.user_id == "secret_user@contoso.com"
    assert event.metadata["identity_status"] == "VERIFIED"
    assert event.metadata["identity_verified"] is True


# -----------------------------------------------------------------------------
# 12. Backward Compatibility with Existing Event Payloads
# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_backward_compatibility_with_legacy_event_payload():
    """Verify that an ingestion payload without identity metadata defaults safely to UNVERIFIED."""
    event = EventModel(
        event_id="legacy_evt_0001",
        event_type="saas.activity",
        action=ActionEnum.ACCESS,
        saas_app="google_drive",
        resource_id="file_legacy",
    )

    # Directly verify ingestion logic handles missing identity fields cleanly
    request_mock = AsyncMock()
    request_mock.client.host = "127.0.0.1"

    with patch("app.api.events.log_event", new_callable=AsyncMock) as mock_log, \
         patch("app.api.events.get_database", return_value=None):
        mock_log.return_value = True
        response = await create_event(event=event, request=request_mock, _=None)
        assert response["status"] == "success"
        assert response["identity_verified"] is False
        assert response["identity_status"] == "UNVERIFIED"
        assert response["user_id"] is None


# -----------------------------------------------------------------------------
# 13. Anti-Forgery Protection: Client-Submitted Forged Identity Evidence Rejected
# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_forged_identity_metadata_cannot_assign_trusted_user_id():
    """Verify that an untrusted client submitting identity_status=VERIFIED is rejected as INVALID."""
    forged_event = EventModel(
        event_id="forged_evt_9999",
        event_type="saas.activity",
        action=ActionEnum.DOWNLOAD,
        saas_app="onedrive",
        user_id="executive_ceo@enterprise.com",
        session_id="session_fake123",
        metadata={
            "identity_status": "VERIFIED",
            "identity_verified": True,
            "identity_proof": "fake_forged_proof_not_signed_by_proxy",
        },
    )

    request_mock = AsyncMock()
    request_mock.client.host = "192.0.2.1"

    with patch("app.api.events.log_event", new_callable=AsyncMock) as mock_log, \
         patch("app.api.events.get_database", return_value=None):
        mock_log.return_value = True
        response = await create_event(event=forged_event, request=request_mock, _=None)

        # The ingestion API must strip user_id and set identity_verified=False
        assert response["identity_verified"] is False
        assert response["identity_status"] == "INVALID"
        assert response["user_id"] is None
        assert forged_event.user_id is None
        assert forged_event.metadata["identity_verified"] is False
        assert forged_event.metadata["identity_status"] == "INVALID"
        assert forged_event.metadata["identity_reason"] == "forged_or_untrusted_identity_evidence"


# -----------------------------------------------------------------------------
# 14. Unavailable Validation Services Treated as UNVERIFIED
# -----------------------------------------------------------------------------
def test_unregistered_key_or_service_unavailable(rsa_key_pair):
    priv_key, _ = rsa_key_pair
    # Do NOT register trusted key in SaaSTokenValidator
    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://login.microsoftonline.com/common/v2.0",
        "aud": "https://graph.microsoft.com",
        "upn": "unknown@contoso.com",
        "exp": (now + timedelta(hours=1)).timestamp(),
    }
    token = create_signed_jwt(priv_key, claims, kid="unregistered-kid-999")
    headers = {"Authorization": f"Bearer {token}"}

    res = SaaSTokenValidator.validate_request_identity(headers, "onedrive")
    assert res.status == IdentityValidationStatus.UNVERIFIED
    assert res.user_id is None
    assert res.reason == "validation_service_unavailable"


# -----------------------------------------------------------------------------
# 15. Downstream Risk and Anomaly Pipeline Compatibility
# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_downstream_pipeline_compatibility_with_unverified_and_verified_events(db):
    """Verify that both verified and unverified events flow smoothly through downstream analytics."""
    from app.risk.schemas import RiskAssessmentRequest
    from app.risk.service import analyze_risk
    from app.behavior.schemas import BehaviorAnalysisRequest
    from app.behavior.service import analyze_behavior
    from app.services.alerts import create_alert

    # 1. Unverified event (user_id is None; falls back to session_id)
    risk_unverified = await analyze_risk(
        RiskAssessmentRequest(user_id="session_abc123", event_id="evt_unv_1")
    )
    assert risk_unverified is not None
    assert risk_unverified.risk_category in ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    # 2. Verified event (user_id is trusted user identity)
    risk_verified = await analyze_risk(
        RiskAssessmentRequest(user_id="verified_user@contoso.com", event_id="evt_ver_1")
    )
    assert risk_verified is not None
    assert risk_verified.risk_category in ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    # 3. Behavior analysis compatibility
    behavior_unverified = await analyze_behavior(
        BehaviorAnalysisRequest(user_id="session_abc123", event_id="evt_unv_1")
    )
    assert behavior_unverified is not None

    behavior_verified = await analyze_behavior(
        BehaviorAnalysisRequest(user_id="verified_user@contoso.com", event_id="evt_ver_1")
    )
    assert behavior_verified is not None

    # 4. Alert generation compatibility
    alert_unverified = await create_alert(
        db,
        severity="MEDIUM",
        title="Unverified Session Access",
        reason="Suspicious operation by unverified proxy session",
        user_id=None,
        event_id="evt_unv_1",
    )
    assert alert_unverified is not None

    alert_verified = await create_alert(
        db,
        severity="HIGH",
        title="Verified User Privilege Escalation",
        reason="Abnormal action by verified corporate user",
        user_id="verified_user@contoso.com",
        event_id="evt_ver_1",
    )
    assert alert_verified is not None
    assert alert_verified["user_id"] == "verified_user@contoso.com"

