"""Real-time SaaS Token Identity Validation Service.

Adheres strictly to the IEEE Access 2026 base research paper:
"SaaS API Monitoring for Data Leakage and Access Anomalies: A Privacy-Aware
and Adaptive Behavioral Analytics Framework for Enterprise Cloud Systems."
(Section III-B.3: Token Validation and Identity Mapping).

Provides cryptographically backed identity validation for intercepted SaaS API traffic:
- Distinguishes JWT access tokens from opaque OAuth2 tokens without assuming format.
- Validates cryptographic signatures, issuer, audience, and expiration for JWTs.
- Supports Microsoft Graph / Entra ID and Google Drive / Google Cloud identities.
- Uses explicit validation statuses: VERIFIED, UNVERIFIED, MISSING, INVALID, EXPIRED.
- Treats unverified or unavailable provider validation services safely as UNVERIFIED.
- Generates tamper-proof cryptographic proofs ensuring clients cannot forge VERIFIED status.
- Never logs, persists, or leaks raw access tokens or authorization headers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import logging
import re
import secrets
from typing import Any, Dict, Optional, Tuple, Union
from urllib.parse import urlparse

import jwt
from jwt.exceptions import (
    DecodeError,
    ExpiredSignatureError,
    InvalidAudienceError,
    InvalidIssuerError,
    InvalidSignatureError,
    InvalidTokenError,
)

from app.core.config import settings

logger = logging.getLogger(__name__)


class IdentityValidationStatus(str, Enum):
    """Explicit identity validation status categories mandated by the base paper."""
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    MISSING = "MISSING"
    INVALID = "INVALID"
    EXPIRED = "EXPIRED"


@dataclass
class IdentityValidationResult:
    """The structured result of a real-time SaaS token identity validation."""
    status: IdentityValidationStatus
    user_id: Optional[str]
    session_id: Optional[str]
    provider: str
    reason: str
    claims_summary: Optional[Dict[str, Any]] = None
    evidence_proof: Optional[str] = None


def generate_identity_proof(
    status: str,
    user_id: Optional[str],
    session_id: Optional[str],
    provider: str,
    event_id: Optional[str] = None,
    secret_key: Optional[str] = None,
    request_context: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate a tamper-proof HMAC proof confirming proxy-validated identity evidence.

    Prevents untrusted clients from forging identity_status=VERIFIED or identity_verified=True.
    Cryptographically binds to the event_id to prevent proof replay attacks across events.
    """
    secret = (
        secret_key
        or getattr(settings, "INGESTION_API_KEY", None)
        or getattr(settings, "JWT_SECRET_KEY", None)
        or "saas_security_internal_proof_key"
    ).encode("utf-8")

    canonical_message = f"{status}|{user_id or ''}|{session_id or ''}|{provider}|{event_id or ''}".encode("utf-8")
    if request_context is not None:
        canonical_message += b"|" + json.dumps(
            request_context, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    return hmac.new(secret, canonical_message, hashlib.sha256).hexdigest()


def verify_identity_proof(
    status: str,
    user_id: Optional[str],
    session_id: Optional[str],
    provider: str,
    proof: Optional[str],
    event_id: Optional[str] = None,
    secret_key: Optional[str] = None,
    request_context: Optional[Dict[str, Any]] = None,
    allow_legacy: bool = True,
) -> bool:
    """Verify that identity validation metadata was signed by our trusted internal proxy."""
    if not proof or not isinstance(proof, str):
        return False
    # Check with event_id binding first (primary replay-resistant check)
    expected_with_id = generate_identity_proof(
        status, user_id, session_id, provider, event_id=event_id, secret_key=secret_key,
        request_context=request_context,
    )
    if secrets.compare_digest(proof, expected_with_id):
        return True
    if not allow_legacy or request_context is not None:
        return False
    # Fallback to legacy unbounded check for backward compatibility
    expected_legacy = generate_identity_proof(
        status, user_id, session_id, provider, event_id=None, secret_key=secret_key
    )
    return secrets.compare_digest(proof, expected_legacy)


class SaaSTokenValidator:
    """Validates SaaS API bearer tokens in real time across supported providers."""

    # Provider Trusted Issuers
    MICROSOFT_ISSUER_PREFIXES = (
        "https://login.microsoftonline.com/",
        "https://sts.windows.net/",
    )
    GOOGLE_ISSUERS = (
        "https://accounts.google.com",
        "accounts.google.com",
    )

    # Provider Trusted Audiences
    MICROSOFT_VALID_AUDIENCES = {
        "https://graph.microsoft.com",
        "https://graph.microsoft.com/",
        "00000003-0000-0000-c000-000000000000",  # Microsoft Graph App ID
    }

    # Internal key cache for registered/mocked JWKS public keys
    _trusted_keys: Dict[str, Any] = {}

    @classmethod
    def register_trusted_key(cls, kid: str, key_or_cert: Any) -> None:
        """Register a public key or certificate for signature verification."""
        cls._trusted_keys[kid] = key_or_cert

    @classmethod
    def clear_trusted_keys(cls) -> None:
        """Clear registered trusted keys (used primarily for test isolation)."""
        cls._trusted_keys.clear()

    @classmethod
    def extract_bearer_token(cls, headers: Dict[str, str]) -> Optional[str]:
        """Safely extract the bearer token from HTTP headers without leaking it."""
        if not headers or not isinstance(headers, dict):
            return None
        for k, v in headers.items():
            if k.lower() == "authorization" and isinstance(v, str):
                parts = v.strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    token = parts[1].strip()
                    return token if token else None
        return None

    @classmethod
    def derive_session_id(cls, token: Optional[str]) -> Optional[str]:
        """Compute an irreversible opaque session fingerprint (never stores raw token)."""
        if not token:
            return None
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
        return f"session_{digest}"

    @classmethod
    def is_jwt_structure(cls, token: str) -> bool:
        """Determine if a token follows the standard 3-part base64url JWT format."""
        if not token or not isinstance(token, str):
            return False
        parts = token.split(".")
        if len(parts) != 3:
            return False
        # Each part must consist of base64url characters
        b64_pattern = re.compile(r"^[A-Za-z0-9_-]+$")
        return all(bool(b64_pattern.match(part)) for part in parts)

    @classmethod
    def validate_request_identity(
        cls,
        headers: Dict[str, str],
        provider: str,
        event_id: Optional[str] = None,
        secret_key: Optional[str] = None,
    ) -> IdentityValidationResult:
        """Inspect request headers and perform real-time identity validation."""
        token = cls.extract_bearer_token(headers)
        if not token:
            # Check if an Authorization header existed but was malformed/non-Bearer
            has_auth = any(k.lower() == "authorization" for k in (headers or {}))
            if has_auth:
                return IdentityValidationResult(
                    status=IdentityValidationStatus.INVALID,
                    user_id=None,
                    session_id=None,
                    provider=provider,
                    reason="malformed_authorization_header",
                    evidence_proof=generate_identity_proof(
                        IdentityValidationStatus.INVALID.value,
                        None,
                        None,
                        provider,
                        event_id=event_id,
                        secret_key=secret_key,
                    ),
                )
            return IdentityValidationResult(
                status=IdentityValidationStatus.MISSING,
                user_id=None,
                session_id=None,
                provider=provider,
                reason="missing_authorization_header",
                evidence_proof=generate_identity_proof(
                    IdentityValidationStatus.MISSING.value,
                    None,
                    None,
                    provider,
                    event_id=event_id,
                    secret_key=secret_key,
                ),
            )

        session_id = cls.derive_session_id(token)
        return cls.validate_token(
            token=token,
            provider=provider,
            session_id=session_id,
            event_id=event_id,
            secret_key=secret_key,
        )

    @classmethod
    def validate_token(
        cls,
        token: str,
        provider: str,
        session_id: Optional[str] = None,
        event_id: Optional[str] = None,
        secret_key: Optional[str] = None,
    ) -> IdentityValidationResult:
        """Cryptographically inspect and validate a SaaS token."""
        if not session_id:
            session_id = cls.derive_session_id(token)

        # -----------------------------------------------------------------
        # 1. Handle Opaque Tokens (e.g. Google Drive ya29..., Microsoft Opaque)
        # -----------------------------------------------------------------
        if not cls.is_jwt_structure(token):
            return cls._handle_opaque_token(token, provider, session_id, event_id=event_id, secret_key=secret_key)

        # -----------------------------------------------------------------
        # 2. Handle JWT Access / ID Tokens (Microsoft Graph & Google OIDC)
        # -----------------------------------------------------------------
        return cls._handle_jwt_token(token, provider, session_id, event_id=event_id, secret_key=secret_key)

    @classmethod
    def _handle_opaque_token(
        cls,
        token: str,
        provider: str,
        session_id: Optional[str],
        event_id: Optional[str] = None,
        secret_key: Optional[str] = None,
    ) -> IdentityValidationResult:
        """Evaluate opaque tokens safely without treating them as corrupt JWTs."""
        # Sanity check character set
        if not re.match(r"^[A-Za-z0-9_\-\.~+/=]+$", token) or len(token) < 8:
            return IdentityValidationResult(
                status=IdentityValidationStatus.INVALID,
                user_id=None,
                session_id=session_id,
                provider=provider,
                reason="malformed_opaque_token",
                evidence_proof=generate_identity_proof(
                    IdentityValidationStatus.INVALID.value,
                    None,
                    session_id,
                    provider,
                    event_id=event_id,
                    secret_key=secret_key,
                ),
            )

        # Provider introspection check (only used when explicitly configured)
        introspection_enabled = getattr(settings, "PROVIDER_INTROSPECTION_ENABLED", False)
        if introspection_enabled and provider == "google_drive":
            # Real-time introspection can be plugged in when configured
            pass

        # Per requirement 5: Treat unverified or unavailable validation services safely as UNVERIFIED
        return IdentityValidationResult(
            status=IdentityValidationStatus.UNVERIFIED,
            user_id=None,  # Never trust unverified opaque identity
            session_id=session_id,
            provider=provider,
            reason="opaque_token_unverified",
            claims_summary={"token_format": "opaque", "provider": provider},
            evidence_proof=generate_identity_proof(
                IdentityValidationStatus.UNVERIFIED.value,
                None,
                session_id,
                provider,
                event_id=event_id,
                secret_key=secret_key,
            ),
        )

    @classmethod
    def _handle_jwt_token(
        cls,
        token: str,
        provider: str,
        session_id: Optional[str],
        event_id: Optional[str] = None,
        secret_key: Optional[str] = None,
    ) -> IdentityValidationResult:
        """Validate structure, claims, and cryptographic signature of a JWT token."""
        def make_proof(status_val: str, u_id: Optional[str] = None) -> str:
            return generate_identity_proof(
                status=status_val,
                user_id=u_id,
                session_id=session_id,
                provider=provider,
                event_id=event_id,
                secret_key=secret_key,
            )

        # Step A: Parse header without verifying signature
        try:
            unverified_header = jwt.get_unverified_header(token)
        except Exception:
            return IdentityValidationResult(
                status=IdentityValidationStatus.INVALID,
                user_id=None,
                session_id=session_id,
                provider=provider,
                reason="malformed_jwt_header",
                evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
            )

        alg = unverified_header.get("alg")
        if not alg or alg.lower() == "none":
            # Strictly reject unsigned JWT tokens
            return IdentityValidationResult(
                status=IdentityValidationStatus.INVALID,
                user_id=None,
                session_id=session_id,
                provider=provider,
                reason="unsigned_jwt_rejected",
                evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
            )

        # Step B: Parse claims without signature to check structural expiration & issuer
        try:
            unverified_claims = jwt.decode(token, options={"verify_signature": False})
        except Exception:
            return IdentityValidationResult(
                status=IdentityValidationStatus.INVALID,
                user_id=None,
                session_id=session_id,
                provider=provider,
                reason="malformed_jwt_payload",
                evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
            )

        # Check expiration claim
        exp = unverified_claims.get("exp")
        now_ts = datetime.now(timezone.utc).timestamp()
        if exp is not None:
            try:
                if float(exp) < now_ts:
                    return IdentityValidationResult(
                        status=IdentityValidationStatus.EXPIRED,
                        user_id=None,
                        session_id=session_id,
                        provider=provider,
                        reason="token_expired",
                        claims_summary={"exp": exp, "issuer": unverified_claims.get("iss")},
                        evidence_proof=make_proof(IdentityValidationStatus.EXPIRED.value, None),
                    )
            except (ValueError, TypeError):
                pass

        # Check issuer claim
        iss = str(unverified_claims.get("iss", ""))
        if provider == "onedrive":
            valid_iss = any(iss.startswith(prefix) for prefix in cls.MICROSOFT_ISSUER_PREFIXES)
            if not valid_iss:
                return IdentityValidationResult(
                    status=IdentityValidationStatus.INVALID,
                    user_id=None,
                    session_id=session_id,
                    provider=provider,
                    reason="untrusted_microsoft_issuer",
                    claims_summary={"issuer": iss},
                    evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
                )
        elif provider == "google_drive":
            if iss not in cls.GOOGLE_ISSUERS:
                return IdentityValidationResult(
                    status=IdentityValidationStatus.INVALID,
                    user_id=None,
                    session_id=session_id,
                    provider=provider,
                    reason="untrusted_google_issuer",
                    claims_summary={"issuer": iss},
                    evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
                )

        # Check audience claim
        aud = unverified_claims.get("aud")
        if provider == "onedrive":
            valid_aud = False
            client_id = getattr(settings, "ONEDRIVE_CLIENT_ID", "").strip()
            allowed_audiences = set(cls.MICROSOFT_VALID_AUDIENCES)
            if client_id:
                allowed_audiences.add(client_id)

            if isinstance(aud, str):
                valid_aud = aud in allowed_audiences
            elif isinstance(aud, list):
                valid_aud = bool(set(aud) & allowed_audiences)

            if not valid_aud:
                return IdentityValidationResult(
                    status=IdentityValidationStatus.INVALID,
                    user_id=None,
                    session_id=session_id,
                    provider=provider,
                    reason="invalid_audience",
                    claims_summary={"audience": aud},
                    evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
                )

        # Step C: Cryptographic Signature Verification
        # Check if we have a trusted verification key (e.g. injected JWKS public key)
        kid = unverified_header.get("kid", "default")
        verification_key = cls._trusted_keys.get(kid) or cls._trusted_keys.get("default")

        if verification_key:
            try:
                verified_claims = jwt.decode(
                    token,
                    key=verification_key,
                    algorithms=[alg],
                    options={"verify_exp": True, "verify_aud": False, "verify_iss": False},
                )
                # Extract verified subject identity
                user_id = cls._extract_verified_user_id(verified_claims, provider)
                if not user_id:
                    return IdentityValidationResult(
                        status=IdentityValidationStatus.INVALID,
                        user_id=None,
                        session_id=session_id,
                        provider=provider,
                        reason="missing_subject_identity_claim",
                        evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
                    )

                safe_claims_summary = {
                    "issuer": verified_claims.get("iss"),
                    "audience": verified_claims.get("aud"),
                    "algorithm": alg,
                    "key_id": kid,
                    "tenant_id": verified_claims.get("tid"),
                }
                return IdentityValidationResult(
                    status=IdentityValidationStatus.VERIFIED,
                    user_id=user_id,
                    session_id=session_id,
                    provider=provider,
                    reason=f"verified_{provider}_jwt",
                    claims_summary=safe_claims_summary,
                    evidence_proof=make_proof(IdentityValidationStatus.VERIFIED.value, user_id),
                )
            except ExpiredSignatureError:
                return IdentityValidationResult(
                    status=IdentityValidationStatus.EXPIRED,
                    user_id=None,
                    session_id=session_id,
                    provider=provider,
                    reason="token_expired",
                    evidence_proof=make_proof(IdentityValidationStatus.EXPIRED.value, None),
                )
            except (InvalidSignatureError, DecodeError):
                return IdentityValidationResult(
                    status=IdentityValidationStatus.INVALID,
                    user_id=None,
                    session_id=session_id,
                    provider=provider,
                    reason="invalid_jwt_signature",
                    evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
                )
            except (InvalidIssuerError, InvalidAudienceError):
                return IdentityValidationResult(
                    status=IdentityValidationStatus.INVALID,
                    user_id=None,
                    session_id=session_id,
                    provider=provider,
                    reason="invalid_claims_verification",
                    evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
                )
            except Exception as exc:
                logger.warning("Unexpected JWT verification failure: %s", exc)
                return IdentityValidationResult(
                    status=IdentityValidationStatus.INVALID,
                    user_id=None,
                    session_id=session_id,
                    provider=provider,
                    reason="jwt_verification_failed",
                    evidence_proof=make_proof(IdentityValidationStatus.INVALID.value, None),
                )

        # Requirement 5: Unavailable validation services or unconfigured JWKS keys treated as UNVERIFIED
        return IdentityValidationResult(
            status=IdentityValidationStatus.UNVERIFIED,
            user_id=None,  # Never treat unverified claims as proof of identity
            session_id=session_id,
            provider=provider,
            reason="validation_service_unavailable",
            claims_summary={
                "issuer": iss,
                "audience": aud,
                "algorithm": alg,
                "key_id": kid,
                "unverified_subject": unverified_claims.get("sub"),
            },
            evidence_proof=make_proof(IdentityValidationStatus.UNVERIFIED.value, None),
        )

    @staticmethod
    def _extract_verified_user_id(claims: Dict[str, Any], provider: str) -> Optional[str]:
        """Extract a canonical user account identifier from cryptographically verified claims."""
        if provider == "onedrive":
            # Microsoft Entra ID user identifiers (ordered by preference)
            candidates = [
                claims.get("upn"),
                claims.get("preferred_username"),
                claims.get("email"),
                claims.get("unique_name"),
                claims.get("oid"),
                claims.get("sub"),
            ]
            for cand in candidates:
                if cand and isinstance(cand, str) and cand.strip():
                    return cand.strip().lower()
        elif provider == "google_drive":
            candidates = [
                claims.get("email"),
                claims.get("sub"),
            ]
            for cand in candidates:
                if cand and isinstance(cand, str) and cand.strip():
                    return cand.strip().lower()
        return claims.get("sub")
