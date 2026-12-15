"""Inbound Slack Events API signature verification and metadata-only event normalization.

Security invariants:
- Always verify ``X-Slack-Signature`` (HMAC-SHA256 ``v0``) over the raw request body
  and enforce a bounded replay window on ``X-Slack-Request-Timestamp``.
- Never log signing secrets, raw signatures, tokens, or authorization headers.
- Never infer internal user identities from display names or email addresses.
  Unmapped or missing actors remain ``user_id=None`` with ``identity_verified=False``.
- Persist metadata only — never store message text, blocks, or raw webhook payloads.
"""

from __future__ import annotations

from datetime import datetime, timezone
import asyncio
from collections import OrderedDict
import hashlib
import hmac
import logging
import os
import time
from typing import Any, Dict, Optional, Tuple

import httpx

from app.core.config import settings
from app.models.cloud_activity import CollectionMethod, EventOrigin
from app.models.event import ActionEnum, EventModel
from app.services.event_metadata_sanitizer import sanitize_event_field
from app.services.provider_identity import account_namespace, resolve_provider_identity, safe_jira_display_name

logger = logging.getLogger(__name__)

_actor_names: OrderedDict[tuple[str, str, str], tuple[float, str]] = OrderedDict()


async def _slack_actor_name(team_id: str, actor_id: str) -> Optional[str]:
    """Resolve a Slack member using a configured users:read token, with bounded caching."""
    token = (getattr(settings, "SLACK_BOT_TOKEN", "") or "").strip()
    if not token or not team_id or not actor_id:
        return None
    key = (hashlib.sha256(token.encode()).hexdigest(), team_id, actor_id)
    cached = _actor_names.get(key)
    if cached and cached[0] > time.monotonic():
        _actor_names.move_to_end(key)
        return cached[1]
    try:
        async def lookup():
            async with httpx.AsyncClient(timeout=1.2) as client:
                response = await client.get("https://slack.com/api/users.info", params={"user": actor_id},
                                            headers={"Authorization": f"Bearer {token}"})
                response.raise_for_status()
                return response.json()
        payload = await asyncio.wait_for(lookup(), timeout=1.5)
        user = payload.get("user") or {}
        if not payload.get("ok") or user.get("id") != actor_id or user.get("team_id") != team_id:
            return None
        name = safe_jira_display_name(user.get("real_name") or (user.get("profile") or {}).get("real_name"))
        if name:
            _actor_names[key] = (time.monotonic() + 300, name)
            _actor_names.move_to_end(key)
            while len(_actor_names) > 256:
                _actor_names.popitem(last=False)
        return name
    except (httpx.HTTPError, ValueError, asyncio.TimeoutError, AttributeError):
        return None

# Slack Events API event types supported for metadata-only security monitoring.
SUPPORTED_SLACK_EVENT_ACTIONS: Dict[str, ActionEnum] = {
    "file_shared": ActionEnum.SHARE,
    "file_public": ActionEnum.PERMISSION_CHANGE,
    "file_created": ActionEnum.UPLOAD,
    "file_change": ActionEnum.MODIFY,
    "file_deleted": ActionEnum.DELETE,
    "file_unshared": ActionEnum.PERMISSION_CHANGE,
    "member_joined_channel": ActionEnum.ACCESS,
    "member_left_channel": ActionEnum.ACCESS,
    "channel_created": ActionEnum.MODIFY,
    "channel_archive": ActionEnum.MODIFY,
    "channel_unarchive": ActionEnum.MODIFY,
    "channel_deleted": ActionEnum.DELETE,
    "channel_shared": ActionEnum.SHARE,
    "channel_unshared": ActionEnum.PERMISSION_CHANGE,
    "team_join": ActionEnum.SYSTEM,
}


def get_slack_signing_secret() -> str:
    """Resolve Slack Events API signing secret from environment or settings."""
    if "SLACK_SIGNING_SECRET" in os.environ:
        return os.environ["SLACK_SIGNING_SECRET"].strip()
    return (getattr(settings, "SLACK_SIGNING_SECRET", "") or "").strip()


def get_slack_tolerance_seconds() -> int:
    raw = os.environ.get("SLACK_WEBHOOK_TOLERANCE_SECONDS")
    if raw is not None:
        try:
            return max(30, int(raw))
        except ValueError:
            pass
    return max(30, int(getattr(settings, "SLACK_WEBHOOK_TOLERANCE_SECONDS", 300) or 300))


def compute_slack_signature(signing_secret: str, timestamp: str, raw_body: bytes) -> str:
    """Compute Slack's ``v0=<hex>`` HMAC-SHA256 signature."""
    base_string = b"v0:" + timestamp.encode("utf-8") + b":" + raw_body
    digest = hmac.new(
        signing_secret.encode("utf-8"),
        base_string,
        hashlib.sha256,
    ).hexdigest()
    return f"v0={digest}"


def verify_slack_signature(
    *,
    raw_body: bytes,
    timestamp_header: Optional[str],
    signature_header: Optional[str],
    signing_secret: Optional[str] = None,
    now_epoch: Optional[float] = None,
    tolerance_seconds: Optional[int] = None,
) -> Tuple[bool, str]:
    """Validate Slack Events API timestamp freshness and HMAC-SHA256 signature.

    Returns ``(is_valid, reason)``. Never includes secret or signature values in ``reason``.
    """
    secret = signing_secret if signing_secret is not None else get_slack_signing_secret()
    if not secret:
        return False, "signing_secret_not_configured"

    if not timestamp_header or not signature_header:
        return False, "missing_signature_headers"

    ts_str = timestamp_header.strip()
    sig_str = signature_header.strip()

    try:
        ts_int = int(ts_str)
    except (TypeError, ValueError):
        return False, "invalid_timestamp"

    now = time.time() if now_epoch is None else float(now_epoch)
    tolerance = get_slack_tolerance_seconds() if tolerance_seconds is None else int(tolerance_seconds)
    if abs(now - ts_int) > tolerance:
        return False, "stale_timestamp"

    if not sig_str.startswith("v0="):
        return False, "invalid_signature_format"

    expected = compute_slack_signature(secret, ts_str, raw_body)
    if not hmac.compare_digest(expected, sig_str):
        return False, "invalid_signature"

    return True, "ok"


def _parse_slack_timestamp(payload: Dict[str, Any], event_obj: Dict[str, Any]) -> datetime:
    """Resolve the original Slack event timestamp as UTC-aware datetime."""
    for candidate in (event_obj.get("event_ts"), payload.get("event_time"), event_obj.get("ts")):
        if candidate is None:
            continue
        try:
            epoch = float(candidate)
            if epoch > 0:
                return datetime.fromtimestamp(epoch, tz=timezone.utc)
        except (TypeError, ValueError):
            continue
    return datetime.now(timezone.utc)


def _extract_slack_actor_id(event_obj: Dict[str, Any]) -> Optional[str]:
    """Extract Slack's opaque member ID (e.g. ``U01234567``) without guessing from names/emails."""
    for key in ("user_id", "user"):
        val = event_obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:64]
        if isinstance(val, dict):
            nested_id = val.get("id")
            if isinstance(nested_id, str) and nested_id.strip():
                return nested_id.strip()[:64]
    channel = event_obj.get("channel")
    if isinstance(channel, dict):
        creator = channel.get("creator")
        if isinstance(creator, str) and creator.strip():
            return creator.strip()[:64]
    return None


def _extract_slack_resource(event_obj: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Extract safe resource_id and resource_name metadata (never message content)."""
    file_obj = event_obj.get("file") if isinstance(event_obj.get("file"), dict) else {}
    channel_obj = event_obj.get("channel") if isinstance(event_obj.get("channel"), dict) else {}

    resource_id = None
    for candidate in (
        event_obj.get("file_id"),
        file_obj.get("id"),
        event_obj.get("channel_id"),
        channel_obj.get("id"),
        event_obj.get("channel") if isinstance(event_obj.get("channel"), str) else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            resource_id = candidate.strip()[:256]
            break

    resource_name = None
    for candidate in (
        file_obj.get("name"),
        file_obj.get("title"),
        channel_obj.get("name"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            resource_name = candidate.strip()[:256]
            break

    return resource_id, resource_name


def _derive_event_id(payload: Dict[str, Any], event_type: str, event_ts: datetime, resource_id: Optional[str]) -> str:
    """Produce a deterministic event_id for idempotent Slack webhook delivery."""
    outer_id = payload.get("event_id")
    if isinstance(outer_id, str) and outer_id.strip():
        safe_id = "".join(ch for ch in outer_id.strip() if ch.isalnum() or ch in {"_", "-"})[:96]
        if safe_id:
            return f"slack_{safe_id}"
    fingerprint = f"{payload.get('team_id', '')}:{event_type}:{int(event_ts.timestamp())}:{resource_id or ''}"
    digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:24]
    return f"slack_{digest}"


async def normalize_slack_event_callback(
    payload: Dict[str, Any],
    db=None,
) -> Optional[EventModel]:
    """Normalize a verified Slack ``event_callback`` payload into a canonical EventModel.

    Returns ``None`` if the inner Slack event type is not in the supported allowlist.
    """
    event_obj = payload.get("event")
    if not isinstance(event_obj, dict):
        return None

    slack_type = str(event_obj.get("type") or "").strip().lower()
    action = SUPPORTED_SLACK_EVENT_ACTIONS.get(slack_type)
    if slack_type == "message":
        # Explicit opt-in only. Slack's message.channels events can include text.
        # Accept ordinary public-channel posts and replies, retaining metadata only.
        if (not getattr(settings, "SLACK_PUBLIC_MESSAGE_METADATA_ENABLED", False)
                or event_obj.get("channel_type") != "channel"
                or event_obj.get("subtype") or event_obj.get("bot_id")
                or not isinstance(event_obj.get("user"), str)
                or not isinstance(event_obj.get("channel"), str)):
            return None
        action = ActionEnum.MODIFY
    if action is None:
        return None

    event_ts = _parse_slack_timestamp(payload, event_obj)
    resource_id, resource_name = _extract_slack_resource(event_obj)
    event_id = _derive_event_id(payload, slack_type, event_ts, resource_id)

    slack_actor_id = _extract_slack_actor_id(event_obj)
    resolved_user_id: Optional[str] = None
    identity_verified = False
    identity_status = "UNVERIFIED"
    identity_reason = "missing_slack_actor"
    team_id = payload.get("team_id")
    namespace = account_namespace("slack", team_id) if isinstance(team_id, str) and team_id.strip() and len(team_id) <= 128 and not any(ord(c) < 32 for c in team_id) else None

    # Strict identity rule: only bind internal user_id when an explicit verified
    # slack_user_id mapping exists in db.users. Never infer from display name or email.
    if slack_actor_id:
        identity_reason = "unmapped_slack_actor"
        if db is not None and namespace:
            resolved_user_id = await resolve_provider_identity(
                db, provider="slack", account_namespace_value=namespace, provider_actor_id=slack_actor_id
            )
            if resolved_user_id:
                identity_verified = True
                identity_status = "VERIFIED"
                identity_reason = "explicit_provider_mapping"
        if db is not None and not resolved_user_id:
            user_doc = await db.users.find_one({"slack_user_id": slack_actor_id})
            if user_doc and user_doc.get("user_id"):
                resolved_user_id = str(user_doc["user_id"])
                identity_verified = True
                identity_status = "VERIFIED"
                identity_reason = "verified_slack_webhook_actor"

    file_obj = event_obj.get("file") if isinstance(event_obj.get("file"), dict) else {}
    channel_obj = event_obj.get("channel") if isinstance(event_obj.get("channel"), dict) else {}

    actor_name = await _slack_actor_name(team_id, slack_actor_id) if namespace and slack_actor_id else None

    # Metadata-only allowlist: never store message text, blocks, tokens, or raw payloads.
    metadata: Dict[str, Any] = {
        "actor_id": slack_actor_id if namespace else None,
        "account_namespace": namespace,
        "team_id": str(payload.get("team_id") or "")[:64] or None,
        "api_app_id": str(payload.get("api_app_id") or "")[:64] or None,
        "slack_event_id": str(payload.get("event_id") or "")[:64] or None,
        "slack_event_type": slack_type,
        "slack_actor_id": slack_actor_id,
        "slack_actor_display_name": actor_name,
        "channel_id": (
            str(event_obj.get("channel_id") or channel_obj.get("id") or (event_obj.get("channel") if isinstance(event_obj.get("channel"), str) else ""))[:64]
            or None
        ),
        "file_id": (str(event_obj.get("file_id") or file_obj.get("id") or "")[:64] or None),
        "file_type": (str(file_obj.get("filetype") or "")[:32] or None),
        "mime_type": (str(file_obj.get("mimetype") or "")[:128] or None),
        "is_public": bool(file_obj.get("is_public")) if "is_public" in file_obj else (slack_type == "file_public"),
        "is_external": bool(file_obj.get("is_external")) if "is_external" in file_obj else None,
        "identity_verified": identity_verified,
        "identity_status": identity_status,
        "identity_reason": identity_reason,
        "collection_method": CollectionMethod.WEBHOOK_NOTIFICATION.value,
        "event_origin": EventOrigin.PROVIDER_WEBHOOK.value,
    }
    # Drop None values to keep stored metadata compact and clean
    metadata = {k: v for k, v in metadata.items() if v is not None}

    return EventModel(
        event_id=event_id,
        event_type=f"slack.{slack_type}",
        user_id=resolved_user_id,
        device_id=None,
        session_id=None,
        source="provider_webhook",
        saas_app="slack",
        action=action,
        resource_id=sanitize_event_field(resource_id, "resource_id"),
        resource_name=sanitize_event_field(resource_name, "resource_name"),
        timestamp=event_ts,
        metadata=metadata,
    )
