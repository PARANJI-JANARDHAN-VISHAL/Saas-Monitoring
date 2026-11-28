"""Inline request enforcement engine for transparent SaaS API proxy monitoring.

Inspects intercepted SaaS requests in real time before forwarding upstream.
Blocks high-risk, unauthorized, destructive, or policy-violating operations
by halting the request in the mitmproxy request lifecycle and responding with
a safe HTTP 403 Forbidden payload.

Adheres strictly to the IEEE Access 2026 base research paper:
- Enforces fail-open for general traffic during backend outages to maintain SaaS availability.
- Enforces local fail-closed security invariants for destructive actions with invalid/expired tokens.
- Uses only information genuinely available prior to upstream execution.
- Redacts credentials completely; never leaks authorization headers or secrets.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import logging
from typing import Any, Dict, Optional, Set

import httpx

from app.core.config import settings
from app.models.event import ActionEnum
from app.services.token_validator import (
    IdentityValidationResult,
    IdentityValidationStatus,
)

logger = logging.getLogger(__name__)


class EnforcementDecision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class EnforcementReason(str, Enum):
    ALLOWED_BENIGN = "allowed_benign_request"
    DESTRUCTIVE_INVALID_TOKEN = "destructive_action_invalid_or_expired_identity"
    DESTRUCTIVE_MISSING_TOKEN = "destructive_action_missing_identity"
    USER_RESTRICTED = "user_account_restricted"
    HIGH_RISK_SENSITIVE_RESOURCE = "high_risk_resource_unverified_access"
    BACKEND_BLOCKED = "policy_violation_blocked_by_backend"
    BACKEND_TIMEOUT_FAIL_OPEN = "backend_timeout_fail_open"
    BACKEND_UNAVAILABLE_FAIL_OPEN = "backend_unavailable_fail_open"
    BACKEND_MALFORMED_FAIL_OPEN = "backend_malformed_response_fail_open"


@dataclass
class EnforcementEvaluationResult:
    decision: EnforcementDecision
    status_code: int = 200
    reason: str = ""
    policy_id: Optional[str] = None
    risk_score: Optional[float] = None
    safe_response_body: Optional[Dict[str, Any]] = None
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_blocked(self) -> bool:
        return self.decision == EnforcementDecision.BLOCK


class InlineEnforcementEngine:
    """Evaluates transparent inline request enforcement decisions."""

    DESTRUCTIVE_ACTIONS: Set[str] = {
        ActionEnum.DELETE.value if hasattr(ActionEnum.DELETE, "value") else "DELETE",
        ActionEnum.PERMISSION_CHANGE.value if hasattr(ActionEnum.PERMISSION_CHANGE, "value") else "PERMISSION_CHANGE",
        "DELETE",
        "PERMISSION_CHANGE",
    }

    # In-memory fast policy caches for proxy runtime
    _restricted_users: Set[str] = set()
    _known_sensitive_resources: Set[str] = set()

    @classmethod
    def register_restricted_user(cls, user_id: str) -> None:
        """Register a user ID whose account is restricted from executing SaaS actions."""
        if user_id:
            cls._restricted_users.add(str(user_id))

    @classmethod
    def unregister_restricted_user(cls, user_id: str) -> None:
        cls._restricted_users.discard(str(user_id))

    @classmethod
    def clear_restricted_users(cls) -> None:
        cls._restricted_users.clear()

    @classmethod
    def register_sensitive_resource(cls, resource_id: str) -> None:
        """Register a known high-risk/sensitive resource ID."""
        if resource_id:
            cls._known_sensitive_resources.add(str(resource_id))

    @classmethod
    def clear_sensitive_resources(cls) -> None:
        cls._known_sensitive_resources.clear()

    @classmethod
    def make_safe_response_body(
        cls,
        reason: str,
        saas_app: str,
        action: str,
        policy_id: Optional[str] = None,
        risk_score: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Construct a standardized, safe HTTP 403 Forbidden body without leaking secrets."""
        body: Dict[str, Any] = {
            "error": "Forbidden",
            "status": "BLOCKED",
            "policy_action": "BLOCK",
            "policy_id": policy_id or "POL-INLINE-BLOCK",
            "reason": reason,
            "saas_app": saas_app,
            "action": action,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if risk_score is not None:
            body["risk_score"] = float(risk_score)
        return body

    @classmethod
    def evaluate_local_rules(
        cls,
        user_id: Optional[str],
        saas_app: str,
        action: str,
        resource_id: Optional[str],
        validation_status: IdentityValidationStatus,
    ) -> Optional[EnforcementEvaluationResult]:
        """Check local fail-closed security invariants before calling external backend."""
        # Rule 1: Restricted user account
        if user_id and str(user_id) in cls._restricted_users:
            reason = EnforcementReason.USER_RESTRICTED.value
            policy_id = "POL-INLINE-RESTRICTED-USER"
            return EnforcementEvaluationResult(
                decision=EnforcementDecision.BLOCK,
                status_code=403,
                reason=reason,
                policy_id=policy_id,
                safe_response_body=cls.make_safe_response_body(reason, saas_app, action, policy_id),
                details={"local_rule": "restricted_user", "user_id": user_id},
            )

        # Rule 2: Destructive actions with invalid, expired, or unverified tokens
        if action in cls.DESTRUCTIVE_ACTIONS:
            if validation_status in (IdentityValidationStatus.INVALID, IdentityValidationStatus.EXPIRED):
                reason = EnforcementReason.DESTRUCTIVE_INVALID_TOKEN.value
                policy_id = "POL-INLINE-DESTRUCTIVE-INVALID-TOKEN"
                return EnforcementEvaluationResult(
                    decision=EnforcementDecision.BLOCK,
                    status_code=403,
                    reason=reason,
                    policy_id=policy_id,
                    safe_response_body=cls.make_safe_response_body(reason, saas_app, action, policy_id),
                    details={"local_rule": "destructive_invalid_token", "status": validation_status.value},
                )
            if validation_status == IdentityValidationStatus.UNVERIFIED:
                reason = "destructive_action_unverified_identity"
                policy_id = "POL-INLINE-DESTRUCTIVE-UNVERIFIED"
                return EnforcementEvaluationResult(
                    decision=EnforcementDecision.BLOCK,
                    status_code=403,
                    reason=reason,
                    policy_id=policy_id,
                    safe_response_body=cls.make_safe_response_body(reason, saas_app, action, policy_id),
                    details={"local_rule": "destructive_unverified_identity"},
                )
            if validation_status == IdentityValidationStatus.MISSING:
                reason = EnforcementReason.DESTRUCTIVE_MISSING_TOKEN.value
                policy_id = "POL-INLINE-DESTRUCTIVE-MISSING-TOKEN"
                return EnforcementEvaluationResult(
                    decision=EnforcementDecision.BLOCK,
                    status_code=403,
                    reason=reason,
                    policy_id=policy_id,
                    safe_response_body=cls.make_safe_response_body(reason, saas_app, action, policy_id),
                    details={"local_rule": "destructive_missing_token"},
                )

        # Rule 3: Known high-risk sensitive resource access with unverified or missing identity
        if resource_id and str(resource_id) in cls._known_sensitive_resources:
            if validation_status != IdentityValidationStatus.VERIFIED and action in (
                "DOWNLOAD",
                "DELETE",
                "PERMISSION_CHANGE",
                ActionEnum.DOWNLOAD.value if hasattr(ActionEnum.DOWNLOAD, "value") else "DOWNLOAD",
            ):
                reason = EnforcementReason.HIGH_RISK_SENSITIVE_RESOURCE.value
                policy_id = "POL-INLINE-SENSITIVE-UNVERIFIED"
                return EnforcementEvaluationResult(
                    decision=EnforcementDecision.BLOCK,
                    status_code=403,
                    reason=reason,
                    policy_id=policy_id,
                    risk_score=85.0,
                    safe_response_body=cls.make_safe_response_body(
                        reason, saas_app, action, policy_id, risk_score=85.0
                    ),
                    details={"local_rule": "sensitive_resource_unverified", "resource_id": resource_id},
                )

        return None

    @classmethod
    async def evaluate_request(
        cls,
        method: str,
        host: str,
        path: str,
        query: str,
        headers: Dict[str, str],
        saas_app: str,
        action: str,
        resource_id: Optional[str],
        validation_result: IdentityValidationResult,
        client_ip: str = "unknown",
        backend_client: Optional[httpx.AsyncClient] = None,
        backend_url: Optional[str] = None,
        timeout: float = 1.5,
    ) -> EnforcementEvaluationResult:
        """Evaluate request enforcement combining local rules and backend policies."""
        user_id = validation_result.user_id

        # Step 1: Check strict local invariants first
        local_result = cls.evaluate_local_rules(
            user_id=user_id,
            saas_app=saas_app,
            action=action,
            resource_id=resource_id,
            validation_status=validation_result.status,
        )
        if local_result is not None:
            return local_result

        # Step 2: Query backend evaluation service if available
        if backend_client and backend_url:
            eval_url = f"{backend_url.rstrip('/')}{settings.API_V1_STR}/enforcement/evaluate-request"
            payload = {
                "user_id": user_id,
                "session_id": validation_result.session_id,
                "saas_app": saas_app,
                "action": action,
                "resource_id": resource_id,
                "identity_status": validation_result.status.value,
                "method": method,
                "path": path,
                "client_ip": client_ip,
            }
            try:
                resp = await backend_client.post(eval_url, json=payload, timeout=timeout)
                if resp.status_code == 200:
                    data = resp.json()
                    decision_str = str(data.get("decision", "ALLOW")).upper()
                    if decision_str == EnforcementDecision.BLOCK.value:
                        reason = data.get("reason", EnforcementReason.BACKEND_BLOCKED.value)
                        policy_id = data.get("policy_id", "POL-BACKEND-BLOCK")
                        risk_score = data.get("risk_score")
                        return EnforcementEvaluationResult(
                            decision=EnforcementDecision.BLOCK,
                            status_code=403,
                            reason=reason,
                            policy_id=policy_id,
                            risk_score=float(risk_score) if risk_score is not None else None,
                            safe_response_body=cls.make_safe_response_body(
                                reason=reason,
                                saas_app=saas_app,
                                action=action,
                                policy_id=policy_id,
                                risk_score=risk_score,
                            ),
                            details=data,
                        )
                elif resp.status_code >= 400:
                    # Backend returned an error response: fail-open for general availability
                    logger.warning(
                        "Backend returned HTTP %s during enforcement eval, failing open gracefully",
                        resp.status_code,
                    )
                    return EnforcementEvaluationResult(
                        decision=EnforcementDecision.ALLOW,
                        status_code=200,
                        reason=EnforcementReason.BACKEND_MALFORMED_FAIL_OPEN.value,
                        policy_id="POL-INLINE-FAIL-OPEN",
                        details={"fail_open": True, "http_status": resp.status_code},
                    )
            except httpx.TimeoutException:
                # Backend timed out: fail-open for general traffic per IEEE paper
                logger.warning(
                    "Backend enforcement evaluation timed out after %.2fs, failing open gracefully",
                    timeout,
                )
                return EnforcementEvaluationResult(
                    decision=EnforcementDecision.ALLOW,
                    status_code=200,
                    reason=EnforcementReason.BACKEND_TIMEOUT_FAIL_OPEN.value,
                    policy_id="POL-INLINE-FAIL-OPEN",
                    details={"fail_open": True, "error": "timeout"},
                )
            except (httpx.ConnectError, httpx.NetworkError) as exc:
                # Backend unavailable: fail-open for general traffic per IEEE paper
                logger.warning(
                    "Backend unavailable during enforcement eval (%s), failing open gracefully",
                    type(exc).__name__,
                )
                return EnforcementEvaluationResult(
                    decision=EnforcementDecision.ALLOW,
                    status_code=200,
                    reason=EnforcementReason.BACKEND_UNAVAILABLE_FAIL_OPEN.value,
                    policy_id="POL-INLINE-FAIL-OPEN",
                    details={"fail_open": True, "error": type(exc).__name__},
                )
            except Exception as exc:
                logger.warning(
                    "Unexpected error during backend enforcement evaluation: %s, failing open gracefully",
                    exc,
                )
                return EnforcementEvaluationResult(
                    decision=EnforcementDecision.ALLOW,
                    status_code=200,
                    reason=EnforcementReason.BACKEND_MALFORMED_FAIL_OPEN.value,
                    policy_id="POL-INLINE-FAIL-OPEN",
                    details={"fail_open": True, "error": str(exc)},
                )

        # Step 3: Default benign allow
        return EnforcementEvaluationResult(
            decision=EnforcementDecision.ALLOW,
            status_code=200,
            reason=EnforcementReason.ALLOWED_BENIGN.value,
            policy_id="POL-INLINE-DEFAULT-ALLOW",
        )
