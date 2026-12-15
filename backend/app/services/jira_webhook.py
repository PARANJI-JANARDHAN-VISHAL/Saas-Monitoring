"""Inbound Jira Cloud webhook verification and metadata-only event normalization.

Jira Cloud Admin UI and REST API webhooks natively support a configured secret
token that signs the raw UTF-8 request body with HMAC-SHA256 in the
``X-Hub-Signature: sha256=<hex>`` header.

Security invariants:
- Verify ``X-Hub-Signature`` (HMAC-SHA256 only) over the exact raw request bytes
  using constant-time comparison (``hmac.compare_digest``).
- Validate payload ``timestamp`` (epoch ms, cryptographically covered by the
  signed body) within a bounded replay window.
- Never accept secrets in query strings and never log secrets or raw signatures.
- Never infer internal user identities from Jira display names or email addresses.
  Unmapped or missing actors remain ``user_id=None`` with ``identity_verified=False``.
- Persist metadata only — never store issue descriptions, comment bodies,
  free-text summaries, or raw webhook payloads.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import logging
import os
import time
from typing import Any, Dict, Optional, Tuple

from app.core.config import settings
from app.models.cloud_activity import CollectionMethod, EventOrigin
from app.models.event import ActionEnum, EventModel
from app.services.event_metadata_sanitizer import sanitize_event_field
from app.services.provider_identity import account_namespace, jira_webhook_site, resolve_provider_identity, safe_jira_display_name

logger = logging.getLogger(__name__)

# Jira Cloud webhookEvent types supported for metadata-only security monitoring.
SUPPORTED_JIRA_EVENT_ACTIONS: Dict[str, Tuple[str, ActionEnum]] = {
    "jira:issue_created": ("jira.issue_created", ActionEnum.MODIFY),
    "jira:issue_updated": ("jira.issue_updated", ActionEnum.MODIFY),
    "jira:issue_deleted": ("jira.issue_deleted", ActionEnum.DELETE),
    "comment_created": ("jira.comment_created", ActionEnum.MODIFY),
    "comment_updated": ("jira.comment_updated", ActionEnum.MODIFY),
    "comment_deleted": ("jira.comment_deleted", ActionEnum.DELETE),
    "attachment_created": ("jira.attachment_created", ActionEnum.UPLOAD),
    "attachment_deleted": ("jira.attachment_deleted", ActionEnum.DELETE),
    "project_created": ("jira.project_created", ActionEnum.MODIFY),
    "project_updated": ("jira.project_updated", ActionEnum.MODIFY),
    "project_deleted": ("jira.project_deleted", ActionEnum.DELETE),
}


def get_jira_webhook_secret() -> str:
    """Resolve Jira Cloud webhook secret from environment or settings."""
    if "JIRA_WEBHOOK_SECRET" in os.environ:
        return os.environ["JIRA_WEBHOOK_SECRET"].strip()
    return (getattr(settings, "JIRA_WEBHOOK_SECRET", "") or "").strip()


def get_jira_tolerance_seconds() -> int:
    raw = os.environ.get("JIRA_WEBHOOK_TOLERANCE_SECONDS")
    if raw is not None:
        try:
            return max(30, int(raw))
        except ValueError:
            pass
    return max(30, int(getattr(settings, "JIRA_WEBHOOK_TOLERANCE_SECONDS", 300) or 300))


def compute_jira_signature(secret: str, raw_body: bytes) -> str:
    """Compute Jira Cloud's ``sha256=<hex>`` HMAC-SHA256 signature."""
    digest = hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def verify_jira_signature(
    *,
    raw_body: bytes,
    signature_header: Optional[str],
    webhook_secret: Optional[str] = None,
) -> Tuple[bool, str]:
    """Validate Jira Cloud ``X-Hub-Signature`` HMAC-SHA256 header over raw bytes.

    Returns ``(is_valid, reason)``. Never includes secret or signature values in ``reason``.
    """
    secret = webhook_secret if webhook_secret is not None else get_jira_webhook_secret()
    if not secret:
        return False, "webhook_secret_not_configured"

    if not signature_header or not signature_header.strip():
        return False, "missing_signature_header"

    sig = signature_header.strip()
    if not sig.lower().startswith("sha256="):
        return False, "unsupported_or_invalid_signature_format"

    # Normalize method prefix to lowercase while comparing hex digest in constant time
    provided_normalized = "sha256=" + sig.split("=", 1)[1].strip().lower()
    expected = compute_jira_signature(secret, raw_body)
    if not hmac.compare_digest(expected, provided_normalized):
        return False, "invalid_signature"

    return True, "ok"


def validate_jira_timestamp(
    payload: Dict[str, Any],
    *,
    now_epoch: Optional[float] = None,
    tolerance_seconds: Optional[int] = None,
) -> Tuple[bool, Optional[datetime], str]:
    """Validate Jira's signed ``timestamp`` (epoch ms) for replay protection.

    Returns ``(is_valid, parsed_utc_datetime, reason)``.
    """
    raw_ts = payload.get("timestamp")
    if raw_ts is None:
        return False, None, "missing_timestamp"

    try:
        numeric = float(raw_ts)
    except (TypeError, ValueError):
        return False, None, "invalid_timestamp"

    if numeric <= 0:
        return False, None, "invalid_timestamp"

    # Jira Cloud sends epoch milliseconds (e.g. 1765000000000); handle seconds defensively too
    epoch_seconds = numeric / 1000.0 if numeric > 10_000_000_000 else numeric
    now = time.time() if now_epoch is None else float(now_epoch)
    tolerance = get_jira_tolerance_seconds() if tolerance_seconds is None else int(tolerance_seconds)

    if abs(now - epoch_seconds) > tolerance:
        return False, None, "stale_timestamp"

    return True, datetime.fromtimestamp(epoch_seconds, tz=timezone.utc), "ok"


def _extract_jira_actor(payload: Dict[str, Any]) -> Optional[dict]:
    """Select the actor and its account ID together, in event-author precedence order."""
    candidates = [
        payload.get("user"),
        (payload.get("comment") or {}).get("author") if isinstance(payload.get("comment"), dict) else None,
        (payload.get("comment") or {}).get("updateAuthor") if isinstance(payload.get("comment"), dict) else None,
        (payload.get("attachment") or {}).get("author") if isinstance(payload.get("attachment"), dict) else None,
    ]
    for actor in candidates:
        if isinstance(actor, dict):
            account_id = actor.get("accountId")
            if isinstance(account_id, str) and account_id.strip():
                return actor
    return None


def _extract_jira_resource(
    webhook_event: str,
    payload: Dict[str, Any],
) -> Tuple[Optional[str], Optional[str], Dict[str, Any]]:
    """Extract safe issue, attachment, comment, and project identifiers (no descriptions/bodies)."""
    issue = payload.get("issue") if isinstance(payload.get("issue"), dict) else {}
    fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
    project = (
        payload.get("project")
        if isinstance(payload.get("project"), dict)
        else (fields.get("project") if isinstance(fields.get("project"), dict) else {})
    )
    attachment = payload.get("attachment") if isinstance(payload.get("attachment"), dict) else {}
    comment = payload.get("comment") if isinstance(payload.get("comment"), dict) else {}
    issue_type_obj = fields.get("issuetype") if isinstance(fields.get("issuetype"), dict) else {}

    issue_id = str(issue.get("id") or "")[:64] or None
    issue_key = str(issue.get("key") or "")[:64] or None
    project_id = str(project.get("id") or "")[:64] or None
    project_key = str(project.get("key") or "")[:64] or None
    attachment_id = str(attachment.get("id") or "")[:64] or None
    attachment_filename = str(attachment.get("filename") or "")[:256] or None
    comment_id = str(comment.get("id") or "")[:64] or None

    resource_id: Optional[str] = None
    resource_name: Optional[str] = None

    if webhook_event.startswith("attachment_"):
        resource_id = f"attachment_{attachment_id}" if attachment_id else issue_key
        resource_name = attachment_filename or resource_id
    elif webhook_event.startswith("project_"):
        resource_id = project_key or project_id
        project_name = str(project.get("name") or "")[:128] or None
        resource_name = project_name or project_key or project_id
    else:
        resource_id = issue_key or issue_id
        resource_name = issue_key or issue_id

    extra: Dict[str, Any] = {
        "issue_id": issue_id,
        "issue_key": issue_key,
        "issue_type": str(issue_type_obj.get("name") or "")[:64] or None,
        "project_id": project_id,
        "project_key": project_key,
        "attachment_id": attachment_id,
        "attachment_mime_type": str(attachment.get("mimeType") or "")[:128] or None,
        "attachment_size": int(attachment["size"]) if isinstance(attachment.get("size"), (int, float)) else None,
        "comment_id": comment_id,
    }
    return resource_id, resource_name, {k: v for k, v in extra.items() if v is not None}


def _derive_jira_event_id(
    webhook_event: str,
    raw_timestamp: Any,
    resource_id: Optional[str],
    actor_account_id: Optional[str],
    webhook_identifier: Optional[str],
) -> str:
    """Produce a deterministic event_id for idempotent Jira webhook delivery."""
    fingerprint = "|".join([
        str(webhook_identifier or ""),
        webhook_event,
        str(raw_timestamp or ""),
        str(resource_id or ""),
        str(actor_account_id or ""),
    ])
    digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:24]
    return f"jira_{digest}"


async def normalize_jira_webhook_payload(
    payload: Dict[str, Any],
    *,
    event_timestamp: datetime,
    webhook_identifier: Optional[str] = None,
    db=None,
) -> Optional[EventModel]:
    """Normalize a verified Jira Cloud webhook payload into a canonical EventModel.

    Returns ``None`` when ``webhookEvent`` is not in the supported allowlist.
    """
    webhook_event = str(payload.get("webhookEvent") or "").strip().lower()
    mapping = SUPPORTED_JIRA_EVENT_ACTIONS.get(webhook_event)
    if mapping is None:
        return None

    normalized_event_type, action = mapping
    resource_id, resource_name, resource_meta = _extract_jira_resource(webhook_event, payload)
    actor = _extract_jira_actor(payload)
    actor_account_id = actor["accountId"].strip()[:128] if actor else None
    actor_display_name = safe_jira_display_name(actor.get("displayName")) if actor else None

    resolved_user_id: Optional[str] = None
    identity_verified = False
    identity_status = "UNVERIFIED"
    identity_reason = "missing_jira_actor"
    site = jira_webhook_site(getattr(settings, "JIRA_BASE_URL", ""), payload)
    namespace = account_namespace("jira", site) if site else None

    # Strict identity rule: only bind internal user_id when an explicit verified
    # jira_account_id mapping exists in db.users. Never infer from displayName or emailAddress.
    if actor_account_id:
        identity_reason = "unmapped_jira_actor"
        if db is not None and namespace:
            resolved_user_id = await resolve_provider_identity(
                db, provider="jira", account_namespace_value=namespace, provider_actor_id=actor_account_id
            )
            if resolved_user_id:
                identity_verified = True
                identity_status = "VERIFIED"
                identity_reason = "explicit_provider_mapping"
        if db is not None and not resolved_user_id:
            user_doc = await db.users.find_one({"jira_account_id": actor_account_id})
            if user_doc and user_doc.get("user_id"):
                resolved_user_id = str(user_doc["user_id"])
                identity_verified = True
                identity_status = "VERIFIED"
                identity_reason = "verified_jira_webhook_actor"

    event_id = _derive_jira_event_id(
        webhook_event=webhook_event,
        raw_timestamp=payload.get("timestamp"),
        resource_id=resource_id,
        actor_account_id=actor_account_id,
        webhook_identifier=webhook_identifier,
    )

    metadata: Dict[str, Any] = {
        "actor_id": actor_account_id if namespace else None,
        "account_namespace": namespace,
        "jira_event_type": webhook_event,
        "issue_event_type_name": str(payload.get("issue_event_type_name") or "")[:64] or None,
        "jira_actor_account_id": actor_account_id,
        "jira_actor_display_name": actor_display_name,
        "webhook_identifier": str(webhook_identifier or "")[:64] or None,
        **resource_meta,
        "identity_verified": identity_verified,
        "identity_status": identity_status,
        "identity_reason": identity_reason,
        "collection_method": CollectionMethod.WEBHOOK_NOTIFICATION.value,
        "event_origin": EventOrigin.PROVIDER_WEBHOOK.value,
    }
    metadata = {k: v for k, v in metadata.items() if v is not None}

    return EventModel(
        event_id=event_id,
        event_type=normalized_event_type,
        user_id=resolved_user_id,
        device_id=None,
        session_id=None,
        source="provider_webhook",
        saas_app="jira",
        action=action,
        resource_id=sanitize_event_field(resource_id, "resource_id"),
        resource_name=sanitize_event_field(resource_name, "resource_name"),
        timestamp=event_timestamp,
        metadata=metadata,
    )
