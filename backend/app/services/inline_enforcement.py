"""Inline request enforcement engine for transparent SaaS API proxy monitoring.

Inspects intercepted SaaS requests in real time before forwarding upstream.
Blocks high-risk, unauthorized, destructive, or policy-violating operations
by halting the request in the mitmproxy request lifecycle and responding with
a safe HTTP 403 Forbidden payload.

Adheres strictly to the IEEE Access 2026 base research paper:
- Fails open for general traffic during backend outages and fails closed for sensitive/destructive actions.
- Enforces local fail-closed security invariants for destructive actions with invalid/expired tokens.
- Uses only information genuinely available prior to upstream execution.
- Redacts credentials completely; never leaks authorization headers or secrets.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import html
import logging
import uuid
from typing import Any, Dict, Optional, Set
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.models.event import ActionEnum
from app.services.token_validator import (
    IdentityValidationResult,
    IdentityValidationStatus,
    generate_identity_proof,
)
from app.services.providers import normalize_provider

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
    def wants_html_response(cls, headers: Optional[Dict[str, str]]) -> bool:
        """Return True when the client Accept header requests an HTML browser page."""
        if not headers or not isinstance(headers, dict):
            return False
        accept = ""
        for k, v in headers.items():
            if str(k).lower() == "accept" and isinstance(v, str):
                accept = v.lower()
                break
        if "text/html" not in accept:
            return False
        # Respect explicit JSON-first API clients that also list text/html later
        if "application/json" in accept and accept.find("application/json") < accept.find("text/html"):
            return False
        return True

    @classmethod
    def make_blocked_html_page(
        cls,
        reason: str,
        saas_app: str,
        action: str,
        policy_id: Optional[str] = None,
        risk_score: Optional[float] = None,
        request_url: Optional[str] = None,
        user_label: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> str:
        """Render an XSS-safe branded HTML Access Blocked interstitial (IEEE Figure 8)."""
        service_labels = {
            "google_drive": "Google Drive",
            "onedrive": "Microsoft OneDrive",
            "sharepoint": "Microsoft SharePoint",
            "slack": "Slack",
            "jira": "Jira",
        }
        service_name = service_labels.get(str(saas_app or "").lower(), str(saas_app or "Cloud SaaS"))
        ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        # Strip query parameters / tokens from displayed URL
        safe_url = ""
        if request_url:
            parts = urlsplit(str(request_url))
            safe_url = f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.scheme and parts.netloc else parts.path

        esc_service = html.escape(service_name, quote=True)
        esc_reason = html.escape(str(reason or "Security policy violation"), quote=True)
        esc_action = html.escape(str(action or "ACCESS"), quote=True)
        esc_policy = html.escape(str(policy_id or "POL-INLINE-BLOCK"), quote=True)
        esc_ts = html.escape(str(ts), quote=True)
        esc_url = html.escape(safe_url, quote=True)
        esc_user = html.escape(str(user_label), quote=True) if user_label else ""
        risk_html = (
            f'<div class="meta-row"><span>Risk Score</span><strong>{float(risk_score):.1f} / 100</strong></div>'
            if risk_score is not None
            else ""
        )
        user_html = (
            f'<div class="meta-row"><span>Identity</span><strong>{esc_user}</strong></div>'
            if esc_user
            else ""
        )
        url_html = (
            f'<div class="url-box">URL: {esc_url}</div>'
            if esc_url
            else ""
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{esc_service} Access Blocked — Sentinel SaaS Monitor</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 48px 16px; }}
    .card {{ max-width: 640px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-top: 4px solid #dc2626; border-radius: 12px; padding: 32px; box-shadow: 0 10px 25px rgba(15, 23, 42, 0.08); text-align: center; }}
    .icon {{ display: inline-flex; align-items: center; justify-content: center; width: 48px; height: 48px; border-radius: 999px; background: #fef2f2; color: #dc2626; font-size: 24px; font-weight: 700; margin-bottom: 12px; }}
    h1 {{ margin: 0 0 8px; font-size: 22px; color: #b91c1c; }}
    .subtitle {{ margin: 0 0 20px; font-size: 14px; color: #475569; }}
    .meta {{ text-align: left; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; margin-bottom: 16px; font-size: 13px; }}
    .meta-row {{ display: flex; justify-content: space-between; gap: 12px; padding: 4px 0; border-bottom: 1px solid #e2e8f0; }}
    .meta-row:last-child {{ border-bottom: none; }}
    .meta-row span {{ color: #64748b; }}
    .url-box {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #475569; background: #f1f5f9; border-radius: 6px; padding: 8px 10px; word-break: break-all; margin-bottom: 16px; }}
    .footer {{ font-size: 12px; color: #64748b; margin-top: 12px; }}
  </style>
</head>
<body>
  <main class="card" role="main">
    <div class="icon" aria-hidden="true">&#x26D4;</div>
    <h1>{esc_service} Access Blocked</h1>
    <p class="subtitle">Your access to {esc_service} has been restricted by Sentinel SaaS Security Monitor.</p>
    <div class="meta">
      <div class="meta-row"><span>Reason</span><strong>{esc_reason}</strong></div>
      <div class="meta-row"><span>Action</span><strong>{esc_action}</strong></div>
      <div class="meta-row"><span>Policy ID</span><strong>{esc_policy}</strong></div>
      {user_html}
      {risk_html}
      <div class="meta-row"><span>Blocked At</span><strong>{esc_ts}</strong></div>
    </div>
    {url_html}
    <p class="footer">Contact your system administrator if you believe this restriction was applied in error.</p>
  </main>
</body>
</html>"""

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
        evaluation_id: Optional[str] = None,
    ) -> EnforcementEvaluationResult:
        """Evaluate request enforcement combining local rules and backend policies."""
        user_id = (
            validation_result.user_id
            if validation_result.status == IdentityValidationStatus.VERIFIED
            else None
        )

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
            evaluation_id = evaluation_id or str(uuid.uuid4())
            issued_at = int(datetime.now(timezone.utc).timestamp())
            provider = normalize_provider(saas_app)
            tenant_id = (validation_result.claims_summary or {}).get("tenant_id")
            request_context = {
                "action": action,
                "resource_id": resource_id or "",
                "tenant_id": tenant_id or "",
                "issued_at": issued_at,
            }
            identity_proof = generate_identity_proof(
                status=validation_result.status.value,
                user_id=validation_result.user_id,
                session_id=validation_result.session_id,
                provider=provider,
                event_id=evaluation_id,
                request_context=request_context,
            )
            payload = {
                "evaluation_id": evaluation_id,
                "issued_at": issued_at,
                "identity_proof": identity_proof,
                "user_id": user_id,
                "session_id": validation_result.session_id,
                "saas_app": provider,
                "action": action,
                "resource_id": resource_id,
                "tenant_id": tenant_id,
                "identity_status": validation_result.status.value,
                "method": method,
                "path": path,
                "client_ip": client_ip,
            }
            try:
                resp = await backend_client.post(eval_url, json=payload, timeout=timeout)
                if resp.status_code == 200:
                    data = resp.json()
                    decision_str = str(data.get("decision", "")).upper()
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
                    if decision_str == EnforcementDecision.ALLOW.value:
                        return EnforcementEvaluationResult(
                            decision=EnforcementDecision.ALLOW,
                            status_code=200,
                            reason=str(data.get("reason") or EnforcementReason.ALLOWED_BENIGN.value),
                            policy_id=str(data.get("policy_id") or "POL-INLINE-DEFAULT-ALLOW"),
                            details=data,
                        )
                    return cls.backend_failure_result(action, "backend_malformed_response", {"http_status": 200})
                elif resp.status_code >= 400:
                    failure_reason = (
                        "backend_authentication_failed"
                        if resp.status_code in (401, 403)
                        else "backend_service_unconfigured_or_unavailable"
                        if resp.status_code == 503
                        else "backend_http_error"
                    )
                    logger.warning(
                        "Backend returned HTTP %s during enforcement eval",
                        resp.status_code,
                    )
                    return cls.backend_failure_result(action, failure_reason, {"http_status": resp.status_code})
                return cls.backend_failure_result(action, "backend_malformed_response", {"http_status": resp.status_code})
            except httpx.TimeoutException:
                logger.warning(
                    "Backend enforcement evaluation timed out after %.2fs",
                    timeout,
                )
                return cls.backend_failure_result(action, "backend_timeout", {"error": "timeout"})
            except (httpx.ConnectError, httpx.NetworkError) as exc:
                logger.warning(
                    "Backend unavailable during enforcement eval (%s)",
                    type(exc).__name__,
                )
                return cls.backend_failure_result(action, "backend_unavailable", {"error": type(exc).__name__})
            except Exception as exc:
                logger.warning("Unexpected backend enforcement response (%s)", type(exc).__name__)
                return cls.backend_failure_result(action, "backend_malformed_response", {"error": type(exc).__name__})

        return cls.backend_failure_result(action, "backend_not_configured", {})

    @classmethod
    def backend_failure_result(cls, action: str, reason: str, details: dict) -> EnforcementEvaluationResult:
        """Fail closed for sensitive/destructive actions and explicitly fail open otherwise."""
        protected = {"DOWNLOAD", "DELETE", "PERMISSION_CHANGE"}
        if str(action).upper() in protected:
            policy_id = "POL-INLINE-BACKEND-UNAVAILABLE-BLOCK"
            safe_body = cls.make_safe_response_body(
                reason=f"{reason}_fail_closed",
                saas_app="unknown_saas",
                action=str(action),
                policy_id=policy_id,
            )
            return EnforcementEvaluationResult(
                decision=EnforcementDecision.BLOCK,
                status_code=403,
                reason=f"{reason}_fail_closed",
                policy_id=policy_id,
                safe_response_body=safe_body,
                details={**details, "fail_closed": True},
            )
        return EnforcementEvaluationResult(
            decision=EnforcementDecision.ALLOW,
            status_code=200,
            reason=f"{reason}_fail_open",
            policy_id="POL-INLINE-FAIL-OPEN",
            details={**details, "fail_open": True},
        )
