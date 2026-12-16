"""User-authorized Google Drive Activity and Changes collector.

This collector is intentionally separate from ``google_drive.py``: that module
continues to own the service-account file synchronization feature. OAuth
credentials, channel verification values, and page tokens are encrypted in the
existing ``system_config`` store. Change notifications only wake this durable
poller; event data is always fetched from Google's APIs.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import traceback
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx

from app.core.config import settings
from app.core.secret_envelope import (
    SecretDecryptionError,
    decrypt_versioned_secret,
    encrypt_versioned_secret,
)
from app.database.mongodb import get_database
from app.models.cloud_activity import CloudActivityEvent, CollectionMethod
from app.models.event import ActionEnum
from app.services.cloud_activity import persist_cloud_activity, provider_event_identifier
from app.services.risk_pipeline import evaluate_persisted_endpoint_event
from app.services.collector_lease import (
    CollectorLeaseTarget,
    acquire_lease,
    commit_fenced_collector_state_for_namespace,
    commit_fenced_document,
    generate_worker_id,
    release_lease,
)
from app.services.cloud_collector_state import (
    CollectorStateDecryptionError,
    CollectorStateUpdate,
    get_cursor_checkpoint_by_key,
)
from app.services.provider_identity import account_namespace, safe_jira_display_name

logger = logging.getLogger(__name__)
_notification_wakeup = asyncio.Event()


class _HttpxQueryRedaction(logging.Filter):
    """Prevent HTTPX's request summary from logging OAuth codes or page tokens."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(record.msg, str) and record.msg.startswith("HTTP Request:") and isinstance(args, tuple) and len(args) >= 2:
            method, raw_url, *tail = args
            try:
                parsed = urlsplit(str(raw_url))
                safe_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
                record.args = (method, safe_url, *tail)
            except Exception:
                record.args = (method, "[URL REDACTED]", *tail)
        return True


logging.getLogger("httpx").addFilter(_HttpxQueryRedaction())

GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
DRIVE_API = "https://www.googleapis.com/drive/v3"
ACTIVITY_API = "https://driveactivity.googleapis.com/v2/activity:query"
PROVIDER = "google_drive"
MAX_CHANNEL_SECONDS = 6 * 24 * 60 * 60
CHANNEL_RENEW_BEFORE = timedelta(hours=24)
ACTIVITY_OVERLAP = timedelta(minutes=10)
HTTP_TIMEOUT = 20.0


class GoogleDriveCollectorError(RuntimeError):
    """Safe category for collector failures; never includes provider response bodies."""

    def __init__(
        self,
        message: str,
        *,
        operation: str = "unknown",
        http_status: Optional[int] = None,
        error_reason: Optional[str] = None,
    ):
        super().__init__(message)
        self.operation = str(operation or "unknown")[:64]
        self.http_status = http_status
        self.error_reason = str(error_reason)[:64] if error_reason else None


def _extract_google_error_reason(response: httpx.Response) -> Optional[str]:
    """Extract only the structured Google error reason/status code, never message bodies."""
    try:
        payload = response.json()
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    error = payload.get("error")
    if isinstance(error, str) and error.strip():
        return error.strip()[:64]
    if not isinstance(error, dict):
        return None
    # Prefer google.rpc.ErrorInfo reason (e.g. SERVICE_DISABLED, ACCESS_TOKEN_SCOPE_INSUFFICIENT)
    details = error.get("details")
    if isinstance(details, list):
        for item in details:
            if isinstance(item, dict) and isinstance(item.get("reason"), str) and item["reason"].strip():
                return item["reason"].strip()[:64]
    errors = error.get("errors")
    if isinstance(errors, list):
        for item in errors:
            if isinstance(item, dict) and isinstance(item.get("reason"), str) and item["reason"].strip():
                return item["reason"].strip()[:64]
    status = error.get("status")
    if isinstance(status, str) and status.strip():
        return status.strip()[:64]
    return None


def _safe_error_category(prefix: str, raw: Optional[str]) -> str:
    """Build a bounded [A-Za-z0-9_.-] error category identifier."""
    cleaned = "".join(ch if (ch.isalnum() or ch in "_.-") else "_" for ch in str(raw or "error"))
    return f"{prefix}_{cleaned}"[:64]


_SAFE_TYPE_NAMES = frozenset({
    "NoneType", "dict", "list", "tuple", "set", "str", "int", "float", "bool",
    "bytes", "datetime", "datetime.datetime", "date", "object",
})
_DIAG_URL_RE = re.compile(r"(?i)(?:https?|ftp)://\S+")
_DIAG_EMAIL_RE = re.compile(r"\b[^\s@'\"<>]+@[^\s@'\"<>]+\.[^\s@'\"<>]+\b")
_DIAG_BEARER_RE = re.compile(r"(?i)\b(?:bearer|basic)\s+\S+")
_DIAG_ACTOR_OR_ITEM_RE = re.compile(r"\b(?:people|items|drives)/[^\s'\"<>]+")
_DIAG_SECRET_KV_RE = re.compile(
    r"(?i)\b(?:authorization|access[_-]?token|refresh[_-]?token|client[_-]?secret|api[_-]?key|token|secret|password|cookie)\s*[:=]\s*\S+"
)
_DIAG_LONG_OPAQUE_RE = re.compile(r"\b[A-Za-z0-9._~+/=-]{24,}\b")
_DIAG_QUOTED_RE = re.compile(r"(['\"])([^'\"]{1,256})\1")


def _format_safe_traceback(exc: BaseException) -> str:
    """Format full traceback frames as filename:lineno in func without locals or source lines."""
    frames = traceback.extract_tb(exc.__traceback__)
    if not frames:
        return "none"
    parts = []
    for frame in frames[:20]:
        filename = os.path.basename(frame.filename or "unknown")
        parts.append(f"{filename}:{frame.lineno} in {frame.name}")
    return " -> ".join(parts)


def _sanitize_exception_message(exc: BaseException) -> str:
    """Sanitize an exception message so Python type/logic errors stay legible without secrets or PII."""
    raw = " ".join(str(exc or "").split())
    if not raw:
        return "none"
    sanitized = _DIAG_URL_RE.sub("[REDACTED_URL]", raw)
    sanitized = _DIAG_BEARER_RE.sub("[REDACTED_AUTH]", sanitized)
    sanitized = _DIAG_SECRET_KV_RE.sub("[REDACTED_SECRET]", sanitized)
    sanitized = _DIAG_EMAIL_RE.sub("[REDACTED_EMAIL]", sanitized)
    sanitized = _DIAG_ACTOR_OR_ITEM_RE.sub("[REDACTED_ID]", sanitized)

    def _scrub_quoted(match: re.Match) -> str:
        quote_char, inner = match.group(1), match.group(2)
        if inner in _SAFE_TYPE_NAMES:
            return match.group(0)
        if len(inner) <= 16 and inner.isidentifier():
            return match.group(0)
        return f"{quote_char}[REDACTED]{quote_char}"

    sanitized = _DIAG_QUOTED_RE.sub(_scrub_quoted, sanitized)
    sanitized = _DIAG_LONG_OPAQUE_RE.sub("[REDACTED_TOKEN]", sanitized)
    return sanitized[:200]
def _parse_granted_scopes(scope_str: Any) -> Optional[dict[str, bool]]:
    """Extract safe boolean flags for expected Drive scopes without logging raw tokens."""
    if not isinstance(scope_str, str) or not scope_str.strip():
        return None
    scopes = set(scope_str.split())
    return {
        "drive_metadata_readonly": "https://www.googleapis.com/auth/drive.metadata.readonly" in scopes,
        "drive_activity_readonly": "https://www.googleapis.com/auth/drive.activity.readonly" in scopes,
    }


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _oauth_key(namespace: str) -> str:
    return "google_drive_oauth_" + namespace.split(":", 1)[1]


def _channel_key(channel_id: str) -> str:
    return "google_drive_channel_" + channel_id


def _scope_string() -> str:
    return "openid email https://www.googleapis.com/auth/drive.activity.readonly https://www.googleapis.com/auth/drive.metadata.readonly"


def is_oauth_configured() -> bool:
    return bool(
        settings.GOOGLE_DRIVE_OAUTH_CLIENT_ID
        and settings.GOOGLE_DRIVE_OAUTH_CLIENT_SECRET
        and settings.GOOGLE_DRIVE_OAUTH_REDIRECT_URI
        and settings.GOOGLE_DRIVE_OAUTH_ACCOUNT_EMAIL
        and settings.GOOGLE_DRIVE_WEBHOOK_URL.startswith("https://")
    )


def build_authorization_request() -> dict[str, str]:
    if not is_oauth_configured():
        raise GoogleDriveCollectorError("Google Drive user OAuth or HTTPS webhook configuration is incomplete")
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    query = urlencode({
        "client_id": settings.GOOGLE_DRIVE_OAUTH_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_DRIVE_OAUTH_REDIRECT_URI,
        "response_type": "code",
        "scope": _scope_string(),
        "access_type": "offline",
        "prompt": "consent",
        "include_granted_scopes": "true",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return {"authorization_url": f"{GOOGLE_AUTH_URL}?{query}", "state": state, "nonce": nonce, "code_verifier": verifier}


async def exchange_authorization_code(code: str, code_verifier: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        response = await client.post(GOOGLE_TOKEN_URL, data={
            "code": code,
            "client_id": settings.GOOGLE_DRIVE_OAUTH_CLIENT_ID,
            "client_secret": settings.GOOGLE_DRIVE_OAUTH_CLIENT_SECRET,
            "redirect_uri": settings.GOOGLE_DRIVE_OAUTH_REDIRECT_URI,
            "grant_type": "authorization_code",
            "code_verifier": code_verifier,
        })
    if response.status_code != 200:
        raise GoogleDriveCollectorError("Google OAuth code exchange failed")
    try:
        return response.json()
    except (ValueError, TypeError) as exc:
        raise GoogleDriveCollectorError("Google OAuth returned an invalid response") from exc


def verify_identity_token(id_token: str, nonce: str) -> dict[str, str]:
    """Verify signature, issuer, audience and nonce using Google's certs."""
    try:
        from google.auth.transport.requests import Request as GoogleRequest
        from google.oauth2 import id_token as google_id_token

        claims = google_id_token.verify_oauth2_token(
            id_token,
            GoogleRequest(),
            audience=settings.GOOGLE_DRIVE_OAUTH_CLIENT_ID,
        )
    except Exception as exc:
        raise GoogleDriveCollectorError("Google identity token verification failed") from exc
    if claims.get("nonce") != nonce:
        raise GoogleDriveCollectorError("Google identity token nonce did not match")
    if not claims.get("sub") or not claims.get("email_verified"):
        raise GoogleDriveCollectorError("Google identity token lacks a verified account identity")
    expected_email = settings.GOOGLE_DRIVE_OAUTH_ACCOUNT_EMAIL.strip().casefold()
    if str(claims.get("email") or "").casefold() != expected_email:
        raise GoogleDriveCollectorError("Authorized Google account did not match configured account")
    return {"sub": str(claims["sub"]), "email": str(claims.get("email") or "")}


async def save_oauth_account(db, *, subject: str, refresh_token: str, connected_by: str) -> str:
    """Persist only the opaque subject namespace and encrypted refresh token."""
    if not subject or not refresh_token or not connected_by:
        raise ValueError("Google OAuth account fields are required")
    namespace = account_namespace(PROVIDER, subject)
    key = _oauth_key(namespace)
    existing = await db.system_config.find_one({"key": key})
    revision = int((existing or {}).get("revision") or 0)
    fields = {
        "key": key,
        "record_type": "google_drive_oauth_account",
        "provider": PROVIDER,
        "account_namespace": namespace,
        "refresh_token_enc": encrypt_versioned_secret(refresh_token),
        "connected_by": connected_by,
        "connected_at": datetime.now(timezone.utc),
        "revision": revision + 1,
        "status": "configured",
        "sync_request_seq": int((existing or {}).get("sync_request_seq") or 0),
    }
    if existing is None:
        from pymongo.errors import DuplicateKeyError
        try:
            await db.system_config.insert_one(fields)
        except DuplicateKeyError:
            raise GoogleDriveCollectorError("Google OAuth account changed concurrently")
    else:
        result = await db.system_config.update_one({"key": key, "revision": revision}, {"$set": fields})
        if result.modified_count != 1:
            raise GoogleDriveCollectorError("Google OAuth account changed concurrently")
    return namespace


async def get_access_token(db, account_doc: dict) -> str:
    try:
        refresh_token = decrypt_versioned_secret(account_doc.get("refresh_token_enc"))
    except SecretDecryptionError as exc:
        await db.system_config.update_one({"key": account_doc.get("key")}, {"$set": {"status": "credential_error"}})
        raise GoogleDriveCollectorError("Stored Google refresh token could not be authenticated") from exc
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        response = await client.post(GOOGLE_TOKEN_URL, data={
            "client_id": settings.GOOGLE_DRIVE_OAUTH_CLIENT_ID,
            "client_secret": settings.GOOGLE_DRIVE_OAUTH_CLIENT_SECRET,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        })
    if response.status_code != 200:
        await db.system_config.update_one({"key": account_doc.get("key")}, {"$set": {"status": "token_refresh_error"}})
        raise GoogleDriveCollectorError(
            "Google access token refresh failed",
            operation="oauth.token_refresh",
            http_status=response.status_code,
            error_reason=_extract_google_error_reason(response),
        )
    payload = response.json()
    access_token = payload.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise GoogleDriveCollectorError("Google token response did not include an access token")
    granted_scopes = _parse_granted_scopes(payload.get("scope"))
    if granted_scopes is not None:
        await db.system_config.update_one(
            {"key": account_doc["key"]},
            {"$set": {"granted_scopes": granted_scopes}},
        )
        logger.info(
            "Google Drive token refreshed (drive_metadata_readonly=%s drive_activity_readonly=%s)",
            granted_scopes["drive_metadata_readonly"],
            granted_scopes["drive_activity_readonly"],
        )
    # Google normally retains the original refresh token. If it rotates, CAS the
    # encrypted replacement; a concurrent token writer cannot be overwritten.
    rotated = payload.get("refresh_token")
    if isinstance(rotated, str) and rotated and rotated != refresh_token:
        result = await db.system_config.update_one(
            {"key": account_doc["key"], "revision": account_doc.get("revision", 0)},
            {"$set": {"refresh_token_enc": encrypt_versioned_secret(rotated), "revision": int(account_doc.get("revision", 0)) + 1}},
        )
        if result.modified_count != 1:
            raise GoogleDriveCollectorError("Rotated Google refresh token could not be saved safely")
    return access_token


def _operation_for_url(method: str, url: str) -> str:
    path = urlsplit(url).path
    if path.endswith("/changes/startPageToken"):
        return "changes.getStartPageToken"
    if path.endswith("/changes/watch"):
        return "changes.watch"
    if path.endswith("/changes"):
        return "changes.list"
    if path.endswith("/activity:query"):
        return "activity.query"
    return f"{method.upper()}:{path[-48:]}"


async def _google_request(
    method: str,
    url: str,
    access_token: str,
    *,
    params=None,
    json_body=None,
) -> dict[str, Any]:
    operation = _operation_for_url(method, url)
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        response = await client.request(
            method,
            url,
            params=params,
            json=json_body,
            headers={"Authorization": f"Bearer {access_token}"},
        )
    if response.status_code >= 400:
        reason = _extract_google_error_reason(response)
        if response.status_code == 410:
            raise GoogleDriveCollectorError(
                "Google Drive change cursor expired; operator rebaseline is required",
                operation=operation,
                http_status=410,
                error_reason=reason or "cursor_expired",
            )
        raise GoogleDriveCollectorError(
            f"Google API request failed with HTTP {response.status_code}",
            operation=operation,
            http_status=response.status_code,
            error_reason=reason,
        )
    try:
        payload = response.json()
    except (ValueError, TypeError) as exc:
        raise GoogleDriveCollectorError(
            "Google API returned an invalid response",
            operation=operation,
            http_status=response.status_code,
            error_reason="invalid_json",
        ) from exc
    if not isinstance(payload, dict):
        raise GoogleDriveCollectorError(
            "Google API returned an invalid response",
            operation=operation,
            http_status=response.status_code,
            error_reason="non_object_json",
        )
    return payload


async def _ensure_start_token(access_token: str) -> str:
    result = await _google_request(
        "GET",
        f"{DRIVE_API}/changes/startPageToken",
        access_token,
        params={"fields": "startPageToken", "supportsAllDrives": "true"},
    )
    token = result.get("startPageToken")
    if not isinstance(token, str) or not token:
        raise GoogleDriveCollectorError(
            "Google Drive did not return a start page token",
            operation="changes.getStartPageToken",
            error_reason="missing_start_page_token",
        )
    return token


def _change_event(change: dict[str, Any], namespace: str) -> Optional[CloudActivityEvent]:
    file = change.get("file") if isinstance(change.get("file"), dict) else {}
    file_id = change.get("fileId") or file.get("id")
    if not isinstance(file_id, str) or not file_id:
        return None
    occurred = change.get("time")
    if not isinstance(occurred, str):
        return None
    try:
        occurred_at = datetime.fromisoformat(occurred.replace("Z", "+00:00"))
    except ValueError:
        return None
    event_type = "google_drive.file_modified"
    action = ActionEnum.MODIFY
    if file.get("trashed") is True:
        event_type, action = "google_drive.file_deleted", ActionEnum.DELETE
    elif change.get("removed") is True:
        # "removed" can mean access loss, not deletion. Do not claim a delete.
        event_type, action = "google_drive.file_removed", ActionEnum.SYSTEM
    elif file.get("createdTime"):
        try:
            created_at = datetime.fromisoformat(str(file["createdTime"]).replace("Z", "+00:00"))
            if abs((_utc(created_at) - _utc(occurred_at)).total_seconds()) <= 1:
                event_type = "google_drive.file_created"
        except ValueError:
            pass
    elif change.get("removedParents") and file.get("parents"):
        event_type = "google_drive.file_moved"
    if event_type == "google_drive.file_modified" and file.get("viewedByMeTime"):
        try:
            viewed_at = datetime.fromisoformat(str(file["viewedByMeTime"]).replace("Z", "+00:00"))
            modified_raw = file.get("modifiedTime")
            modified_at = (
                datetime.fromisoformat(str(modified_raw).replace("Z", "+00:00"))
                if modified_raw
                else None
            )
            # Classify as VIEW only when viewedByMeTime matches the change timestamp
            # and modifiedTime did not advance (proving a view without modification).
            if abs((_utc(viewed_at) - _utc(occurred_at)).total_seconds()) <= 2 and (
                modified_at is None or (_utc(viewed_at) - _utc(modified_at)).total_seconds() > 2
            ):
                event_type, action = "google_drive.file_viewed", ActionEnum.VIEW
        except ValueError:
            pass
    metadata: dict[str, Any] = {"change_id": str(change.get("id") or "")}
    actor_id = None
    modifier = file.get("lastModifyingUser")
    modified_at_raw = file.get("modifiedTime")
    if event_type == "google_drive.file_modified" and isinstance(modifier, dict) and modified_at_raw:
        permission_id = str(modifier.get("permissionId") or "").strip()
        display_name = safe_jira_display_name(modifier.get("displayName"))
        try:
            modified_at = datetime.fromisoformat(str(modified_at_raw).replace("Z", "+00:00"))
            # Google Drive change time and the file's modifiedTime can differ
            # by a few minutes for Docs edits. Keep the window bounded so a
            # much older last modifier is never attributed to a newer change.
            same_modification = abs((_utc(modified_at) - _utc(occurred_at)).total_seconds()) <= 300
        except (TypeError, ValueError):
            same_modification = False
        # Changes.list returns a current File snapshot, not an immutable event
        # snapshot. Attribute only when lastModifyingUser is present and its
        # modifiedTime agrees with this change's own timestamp.
        if same_modification and permission_id and display_name:
            if re.fullmatch(r"[A-Za-z0-9_-]{1,128}", permission_id):
                actor_id = f"people/{permission_id}"
                metadata["google_actor_display_name"] = display_name
    if file.get("name"):
        metadata["resource_name"] = str(file["name"])
    if file.get("mimeType"):
        metadata["mime_type"] = str(file["mimeType"])
    if file.get("modifiedTime"):
        metadata["modified_time"] = str(file["modifiedTime"])
    return CloudActivityEvent(
        provider=PROVIDER,
        account_namespace=namespace,
        provider_event_id=str(change.get("id") or "") or None,
        event_type=event_type,
        action=action,
        source="provider_api",
        resource_id=file_id,
        resource_type="drive_file",
        actor_id=actor_id,
        occurred_at=occurred_at,
        metadata=metadata,
        collection_method=CollectionMethod.DELTA_STATE_CHANGE,
    )


def _activity_event(activity: dict[str, Any], namespace: str) -> Optional[CloudActivityEvent]:
    actions = activity.get("actions") if isinstance(activity.get("actions"), list) else []
    detail = None
    detail_key = None
    for action_record in actions:
        if not isinstance(action_record, dict):
            continue
        candidate = action_record.get("detail")
        if isinstance(candidate, dict):
            supported = next((key for key in ("upload", "create", "edit", "rename", "move", "delete", "restore", "permissionChange", "comment") if key in candidate), None)
            if supported:
                detail, detail_key = candidate[supported], supported
                break
    if detail_key is None:
        primary = activity.get("primaryActionDetail")
        if isinstance(primary, dict):
            detail_key = next((key for key in ("upload", "create", "edit", "rename", "move", "delete", "restore", "permissionChange", "comment") if key in primary), None)
            detail = primary.get(detail_key) if detail_key else None
    mapping = {
        "upload": ("google_drive.file_uploaded", ActionEnum.UPLOAD),
        "create": ("google_drive.file_created", ActionEnum.MODIFY),
        "edit": ("google_drive.file_modified", ActionEnum.MODIFY),
        "rename": ("google_drive.file_renamed", ActionEnum.MODIFY),
        "move": ("google_drive.file_moved", ActionEnum.MODIFY),
        "delete": ("google_drive.file_deleted", ActionEnum.DELETE),
        "restore": ("google_drive.file_restored", ActionEnum.MODIFY),
        "permissionChange": ("google_drive.permission_changed", ActionEnum.PERMISSION_CHANGE),
        # Drive Activity exposes comment actions but the app intentionally
        # stores only the action and actor metadata, never comment text.
        "comment": ("google_drive.comment_activity", ActionEnum.MODIFY),
    }
    if detail_key not in mapping:
        return None
    occurred = activity.get("timestamp")
    range_timestamp = False
    if not occurred and isinstance(activity.get("timeRange"), dict):
        occurred = activity["timeRange"].get("endTime")
        range_timestamp = True
    if isinstance(occurred, dict):
        # Accept protobuf-style timestamps as well as the REST API's RFC 3339 form.
        nested = occurred.get("timestamp")
        if nested is None and isinstance(occurred.get("range"), dict):
            nested = occurred["range"].get("endTime")
        if nested is not None:
            occurred = nested
        elif occurred.get("seconds") is not None:
            try:
                occurred = datetime.fromtimestamp(
                    float(occurred["seconds"]) + float(occurred.get("nanos") or 0) / 1_000_000_000,
                    tz=timezone.utc,
                )
            except (OverflowError, TypeError, ValueError):
                return None
    if isinstance(occurred, datetime):
        occurred_at = occurred.replace(tzinfo=timezone.utc) if occurred.tzinfo is None else occurred.astimezone(timezone.utc)
    elif isinstance(occurred, str):
        try:
            occurred_at = datetime.fromisoformat(occurred.replace("Z", "+00:00"))
            occurred_at = occurred_at.replace(tzinfo=timezone.utc) if occurred_at.tzinfo is None else occurred_at.astimezone(timezone.utc)
        except ValueError:
            return None
    else:
        return None
    target = next((item for item in activity.get("targets", []) if isinstance(item, dict) and isinstance(item.get("driveItem"), dict)), {})
    drive_item = target.get("driveItem", {})
    resource_name = drive_item.get("title") or drive_item.get("name")
    resource_id = str(drive_item.get("name") or "").rsplit("/", 1)[-1] or None
    actor_id = None
    for actor in activity.get("actors", []):
        if not isinstance(actor, dict):
            continue
        user = actor.get("user") or {}
        known = user.get("knownUser") if isinstance(user, dict) else None
        if isinstance(known, dict) and known.get("personName"):
            actor_id = str(known["personName"])
            break
    identity = {
        "timestamp": occurred_at.isoformat(),
        "action": detail_key,
        "detail": detail,
        "targets": activity.get("targets", []),
        "actors": activity.get("actors", []),
    }
    event_hash = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
    event_type, action = mapping[detail_key]
    metadata: dict[str, Any] = {"activity_action": detail_key}
    if range_timestamp:
        metadata["timestamp_precision"] = "provider_time_range_end"
    if detail_key == "create" and isinstance(detail, dict) and isinstance(detail.get("upload"), dict):
        event_type, action = "google_drive.file_uploaded", ActionEnum.UPLOAD
    if resource_name:
        metadata["resource_name"] = str(resource_name).rsplit("/", 1)[-1]
    if detail_key == "permissionChange" and isinstance(detail, dict) and detail.get("addedPermissions"):
        event_type = "google_drive.file_shared"
        action = ActionEnum.SHARE
    return CloudActivityEvent(
        provider=PROVIDER,
        account_namespace=namespace,
        provider_event_id="activity:" + event_hash,
        event_type=event_type,
        action=action,
        source="provider_api",
        resource_id=resource_id,
        resource_type="drive_file" if resource_id else None,
        actor_id=actor_id,
        occurred_at=occurred_at,
        metadata=metadata,
        collection_method=CollectionMethod.PROVIDER_ACTIVITY,
    )


async def _persist_page(events: list[CloudActivityEvent]) -> int:
    persisted = 0
    db = get_database()
    for event in events:
        inserted = await persist_cloud_activity(event)
        persisted += 1
        if inserted and settings.AUTO_RISK_ENABLED and db is not None:
            event_id = provider_event_identifier(event)
            try:
                ev_doc = await db.events.find_one({"event_id": event_id})
                if ev_doc:
                    await evaluate_persisted_endpoint_event(db, ev_doc)
            except Exception as exc:
                digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()[:12]
                logger.warning(
                    "Auto risk evaluation failed for Google Drive event digest %s (%s)",
                    digest,
                    type(exc).__name__[:64],
                )
    return persisted


async def _create_or_renew_channel(db, account: dict, access_token: str, *, lease) -> None:
    namespace = account["account_namespace"]
    now = datetime.now(timezone.utc)
    channels = await db.system_config.find({"record_type": "google_drive_channel", "account_namespace": namespace}).to_list(length=20)
    active = [item for item in channels if isinstance(item.get("expiration_at"), datetime) and _utc(item["expiration_at"]) > now]
    if any(_utc(item["expiration_at"]) - now > CHANNEL_RENEW_BEFORE for item in active):
        return
    page_token = await get_cursor_checkpoint_by_key(db, _state_key(namespace, "changes"))
    if not page_token:
        current = await db.system_config.find_one({"key": lease.key}) or {}
        revision = int(current.get("revision") or 0)
        page_token = await _ensure_start_token(access_token)
        initialized = await commit_fenced_collector_state_for_namespace(
            db,
            lease,
            CollectorStateUpdate(status="running", last_attempted_collection=now),
            expected_revision=revision,
            cursor_checkpoint=page_token,
        )
        if not initialized.committed:
            raise GoogleDriveCollectorError("Initial Google Drive checkpoint lost its lease or revision")
    channel_id = str(uuid.uuid4())
    channel_token = secrets.token_urlsafe(32)
    doc = {
        "key": _channel_key(channel_id),
        "record_type": "google_drive_channel",
        "provider": PROVIDER,
        "account_namespace": namespace,
        "channel_id": channel_id,
        "channel_token_enc": encrypt_versioned_secret(channel_token),
        "state": "pending",
        "created_at": now,
    }
    await db.system_config.insert_one(doc)
    expiration_ms = int((now + timedelta(seconds=MAX_CHANNEL_SECONDS)).timestamp() * 1000)
    try:
        payload = await _google_request(
            "POST",
            f"{DRIVE_API}/changes/watch",
            access_token,
            params={
                "pageToken": page_token,
                "includeRemoved": "true",
                "includeItemsFromAllDrives": "true",
                "supportsAllDrives": "true",
                "fields": "id,resourceId,expiration",
            },
            json_body={"id": channel_id, "type": "web_hook", "address": settings.GOOGLE_DRIVE_WEBHOOK_URL, "token": channel_token, "expiration": expiration_ms},
        )
    except Exception:
        await db.system_config.update_one({"key": doc["key"], "state": "pending"}, {"$set": {"state": "failed"}})
        raise
    if payload.get("id") != channel_id or not payload.get("resourceId"):
        await db.system_config.update_one({"key": doc["key"]}, {"$set": {"state": "invalid"}})
        raise GoogleDriveCollectorError("Google Drive returned an invalid watch response")
    expiry = payload.get("expiration")
    try:
        expiration_at = datetime.fromtimestamp(int(expiry) / 1000, tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        expiration_at = now + timedelta(seconds=MAX_CHANNEL_SECONDS)
    await db.system_config.update_one(
        {"key": doc["key"], "state": "pending"},
        {"$set": {"state": "active", "resource_id": payload["resourceId"], "expiration_at": expiration_at}},
    )


def _state_key(namespace: str, scope: str) -> str:
    return CollectorLeaseTarget(PROVIDER, namespace, scope).lease_key


async def _run_changes(db, account: dict, access_token: str, *, lease, scope: str) -> tuple[int, int]:
    namespace = account["account_namespace"]
    key = lease.key
    current_doc = await db.system_config.find_one({"key": key}) or {}
    revision = int(current_doc.get("revision") or 0)
    try:
        page_token = await get_cursor_checkpoint_by_key(db, key)
    except CollectorStateDecryptionError as exc:
        raise GoogleDriveCollectorError("Stored Google Drive change cursor is unreadable; operator recovery is required") from exc
    if not page_token:
        page_token = await _ensure_start_token(access_token)
        result = await commit_fenced_collector_state_for_namespace(
            db, lease, CollectorStateUpdate(status="running"), expected_revision=revision, cursor_checkpoint=page_token
        )
        if not result.committed:
            raise GoogleDriveCollectorError("Initial Google Drive checkpoint lost its lease or revision")
        revision = result.revision or revision + 1
    total = 0
    pages = 0
    while True:
        payload = await _google_request(
            "GET", f"{DRIVE_API}/changes", access_token,
            params={
                "pageToken": page_token,
                "includeRemoved": "true",
                "supportsAllDrives": "true",
                "includeItemsFromAllDrives": "true",
                # Use only valid Drive API v3 Change fields (v3 Change has no 'id' or 'removedParents').
                "fields": "nextPageToken,newStartPageToken,changes(changeType,time,removed,fileId,driveId,file(id,name,mimeType,createdTime,modifiedTime,viewedByMeTime,lastModifyingUser(displayName,permissionId),trashed,parents,webViewLink))",
                "pageSize": 100,
            },
        )
        changes = payload.get("changes") if isinstance(payload.get("changes"), list) else []
        events = [event for raw in changes if isinstance(raw, dict) and (event := _change_event(raw, namespace)) is not None]
        # Inserts are idempotent. A crash before checkpoint commit replays safely.
        await _persist_page(events)
        next_token = payload.get("nextPageToken") or payload.get("newStartPageToken")
        if not isinstance(next_token, str) or not next_token:
            raise GoogleDriveCollectorError("Google Drive changes page omitted its continuation token")
        latest_event = max((event.occurred_at for event in events), default=current_doc.get("last_event_occurred"))
        received_at = datetime.now(timezone.utc) if events else None
        result = await commit_fenced_collector_state_for_namespace(
            db,
            lease,
            CollectorStateUpdate(
                status="running",
                last_attempted_collection=datetime.now(timezone.utc),
                **({"last_event_occurred": latest_event, "last_event_received": received_at} if received_at else {}),
            ),
            expected_revision=revision,
            cursor_checkpoint=next_token,
        )
        if not result.committed:
            raise GoogleDriveCollectorError("Google Drive checkpoint lost its lease or revision")
        revision = result.revision or revision + 1
        total += len(events)
        pages += 1
        page_token = next_token
        if not payload.get("nextPageToken"):
            break
    return total, pages


async def _google_actor_names(access_token: str, names: set[str]) -> dict[str, str]:
    """Resolve public Google profile names in one bounded People API request."""
    valid = sorted(n for n in names if re.fullmatch(r"people/[A-Za-z0-9_-]{1,128}", n))[:200]
    if not valid:
        return {}
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            response = await client.get("https://people.googleapis.com/v1/people:batchGet",
                params=[("personFields", "names")] + [("resourceNames", n) for n in valid],
                headers={"Authorization": f"Bearer {access_token}"})
            response.raise_for_status()
            data = response.json()
        result = {}
        for entry in data.get("responses", []):
            if not isinstance(entry, dict) or entry.get("requestedResourceName") not in valid:
                continue
            person = entry.get("person") or {}
            if person.get("resourceName") != entry["requestedResourceName"]:
                continue
            candidates = [n for n in person.get("names", []) if isinstance(n, dict)]
            primary = next((n for n in candidates if (n.get("metadata") or {}).get("primary")),
                           candidates[0] if candidates else {})
            name = safe_jira_display_name(primary.get("displayName"))
            if name:
                result[entry["requestedResourceName"]] = name
        return result
    except (httpx.HTTPError, ValueError, AttributeError, TypeError):
        return {}


async def _google_current_actor_name(access_token: str) -> Optional[str]:
    """Read the authenticated Drive user's name using the existing metadata scope."""
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            response = await client.get(
                f"{DRIVE_API}/about", params={"fields": "user(displayName,me)"},
                headers={"Authorization": f"Bearer {access_token}"},
            )
            response.raise_for_status()
            user = response.json().get("user") or {}
        if user.get("me") is True:
            return safe_jira_display_name(user.get("displayName"))
    except (httpx.HTTPError, ValueError, AttributeError, TypeError):
        pass
    return None


def _is_current_google_actor(activity: dict[str, Any]) -> bool:
    actors = activity.get("actors") or []
    if len(actors) != 1 or not isinstance(actors[0], dict):
        return False
    user = actors[0].get("user") or {}
    known = user.get("knownUser") or {} if isinstance(user, dict) else {}
    return isinstance(known, dict) and known.get("isCurrentUser") is True


async def _run_activity(db, account: dict, access_token: str, *, lease, scope: str) -> int:
    key = lease.key
    state_doc = await db.system_config.find_one({"key": key}) or {}
    revision = int(state_doc.get("revision") or 0)
    now = datetime.now(timezone.utc)
    watermark = state_doc.get("activity_watermark")
    since = _utc(watermark) - ACTIVITY_OVERLAP if isinstance(watermark, datetime) else now - timedelta(days=1)
    page_token = None
    total = 0
    latest_event: Optional[datetime] = None
    since_ms = int(_utc(since).timestamp() * 1000)
    now_ms = int(_utc(now).timestamp() * 1000)
    while True:
        query = {
            "filter": f"time >= {since_ms} AND time <= {now_ms}",
            "pageSize": 100,
            "consolidationStrategy": {"none": {}},
        }
        if page_token:
            query["pageToken"] = page_token
        payload = await _google_request("POST", ACTIVITY_API, access_token, json_body=query)
        activities = payload.get("activities") if isinstance(payload.get("activities"), list) else []
        events = []
        attributable = []
        current_actor_events = []
        for item in activities:
            if not isinstance(item, dict):
                continue
            event = _activity_event(item, account["account_namespace"])
            if event is not None:
                events.append(event)
                if len(item.get("actors") or []) == 1 and event.actor_id:
                    attributable.append(event)
                    if _is_current_google_actor(item):
                        current_actor_events.append(event)
        names = await _google_actor_names(access_token, {e.actor_id for e in attributable})
        if current_actor_events:
            current_name = await _google_current_actor_name(access_token)
            if current_name:
                for event in current_actor_events:
                    names[event.actor_id] = current_name
        for event in attributable:
            if event.actor_id in names:
                event.metadata["google_actor_display_name"] = names[event.actor_id]
        await _persist_page(events)
        total += len(events)
        page_latest = max((event.occurred_at for event in events), default=None)
        if page_latest is not None and (latest_event is None or page_latest > latest_event):
            latest_event = page_latest
        page_token = payload.get("nextPageToken")
        if not page_token:
            break
    state_fields: dict[str, Any] = {"activity_watermark": now}
    if latest_event is not None:
        current_latest = state_doc.get("last_event_occurred")
        if isinstance(current_latest, datetime) and _utc(current_latest) > _utc(latest_event):
            latest_event = _utc(current_latest)
        received_at = datetime.now(timezone.utc)
        state_fields.update({
            "last_event_occurred": latest_event,
            "last_event_received": received_at,
            "collection_lag_seconds": max(0.0, (received_at - _utc(latest_event)).total_seconds()),
        })
    result = await commit_fenced_document(db, lease, key, state_fields, expected_revision=revision)
    if not result.committed:
        raise GoogleDriveCollectorError("Google Drive Activity checkpoint lost its lease or revision")
    return total


async def _process_account(db, account: dict) -> dict[str, Any]:
    namespace = account["account_namespace"]
    target = CollectorLeaseTarget(PROVIDER, namespace, "changes")
    acquired = await acquire_lease(db, target, generate_worker_id("gdrive_collector"), ttl_seconds=120)
    if not acquired.acquired or acquired.lease is None:
        return {"status": "locked"}
    lease = acquired.lease
    correlation_id = f"gdrive_{uuid.uuid4().hex[:12]}"
    try:
        access_token = await get_access_token(db, account)
        change_count = 0
        pages = 0
        changes_status = "healthy"
        changes_error_category: Optional[str] = None
        changes_http_status: Optional[int] = None
        changes_error_reason: Optional[str] = None
        changes_operation: Optional[str] = None
        try:
            await _create_or_renew_channel(db, account, access_token, lease=lease)
            change_count, pages = await _run_changes(db, account, access_token, lease=lease, scope="changes")
        except asyncio.CancelledError:
            raise
        except Exception as changes_exc:
            changes_status = "degraded"
            changes_error_category = type(changes_exc).__name__[:64]
            changes_http_status = getattr(changes_exc, "http_status", None) if isinstance(changes_exc, GoogleDriveCollectorError) else None
            changes_error_reason = getattr(changes_exc, "error_reason", None) if isinstance(changes_exc, GoogleDriveCollectorError) else None
            changes_operation = getattr(changes_exc, "operation", "changes.collect") if isinstance(changes_exc, GoogleDriveCollectorError) else "changes.collect"
            logger.warning(
                "Google Drive Changes API failed safely while Activity collection continues "
                "(correlation_id=%s operation=%s exception=%s http_status=%s error_reason=%s message=%s traceback=%s)",
                correlation_id,
                changes_operation,
                changes_error_category,
                changes_http_status if changes_http_status is not None else "none",
                changes_error_reason or "none",
                _sanitize_exception_message(changes_exc),
                _format_safe_traceback(changes_exc),
            )

        activity_count = 0
        activity_status = "healthy"
        activity_error_category: Optional[str] = None
        activity_http_status: Optional[int] = None
        activity_error_reason: Optional[str] = None
        try:
            activity_count = await _run_activity(db, account, access_token, lease=lease, scope="changes")
        except asyncio.CancelledError:
            raise
        except Exception as act_exc:
            activity_status = "degraded"
            activity_error_category = type(act_exc).__name__[:64]
            activity_http_status = getattr(act_exc, "http_status", None) if isinstance(act_exc, GoogleDriveCollectorError) else None
            activity_error_reason = getattr(act_exc, "error_reason", None) if isinstance(act_exc, GoogleDriveCollectorError) else None
            act_operation = getattr(act_exc, "operation", "activity.query") if isinstance(act_exc, GoogleDriveCollectorError) else "activity.query"
            tb_frames = _format_safe_traceback(act_exc)
            safe_message = _sanitize_exception_message(act_exc)
            logger.warning(
                "Google Drive Activity API failed safely while Changes API succeeded "
                "(correlation_id=%s operation=%s exception=%s http_status=%s error_reason=%s "
                "change_events=%d message=%s traceback=%s)",
                correlation_id,
                act_operation,
                activity_error_category,
                activity_http_status if activity_http_status is not None else "none",
                activity_error_reason or "none",
                change_count,
                safe_message,
                tb_frames,
            )

        now = datetime.now(timezone.utc)
        overall_status = "healthy" if changes_status == "healthy" and activity_status == "healthy" else "partial"
        collector_state_status = "healthy" if overall_status == "healthy" else "degraded"
        state_error_cat = None
        if changes_status != "healthy":
            state_error_cat = _safe_error_category("changes", changes_error_reason or changes_error_category)
        elif activity_status != "healthy":
            state_error_cat = _safe_error_category("activity", activity_error_reason or activity_error_category)
        latest = await db.system_config.find_one({"key": lease.key}) or {}
        rev = int(latest.get("revision") or 0)
        commit = await commit_fenced_collector_state_for_namespace(
            db, lease,
            CollectorStateUpdate(
                status=collector_state_status,
                last_successful_collection=now,
                last_error_category=state_error_cat,
            ),
            expected_revision=rev,
            reset_retry_count=overall_status == "healthy",
            retry_increment=1 if overall_status != "healthy" else 0,
        )
        if not commit.committed:
            return {"status": "lease_lost"}
        await db.system_config.update_one(
            {"key": account["key"]},
            {
                "$set": {
                    "status": overall_status,
                    "changes_status": changes_status,
                    "changes_http_status": changes_http_status,
                    "changes_error_reason": changes_error_reason,
                    "changes_error_operation": changes_operation,
                    "changes_error_category": changes_error_category,
                    "activity_status": activity_status,
                    "activity_http_status": activity_http_status,
                    "activity_error_reason": activity_error_reason,
                    "activity_error_category": activity_error_category,
                    "last_successful_collection": now,
                    "last_error_category": state_error_cat,
                }
            },
        )
        await db.system_config.update_one(
            {"key": account["key"], "sync_request_seq": int(account.get("sync_request_seq") or 0)},
            {"$set": {"sync_requested": False}},
        )
        logger.info(
            "Google Drive collector cycle completed (correlation_id=%s status=%s changes_status=%s activity_status=%s change_events=%d activity_events=%d change_pages=%d)",
            correlation_id,
            overall_status,
            changes_status,
            activity_status,
            change_count,
            activity_count,
            pages,
        )
        result_payload: dict[str, Any] = {
            "status": overall_status,
            "changes_status": changes_status,
            "changes_http_status": changes_http_status,
            "changes_error_reason": changes_error_reason,
            "changes_error_operation": changes_operation,
            "activity_status": activity_status,
            "change_events": change_count,
            "activity_events": activity_count,
            "change_pages": pages,
        }
        if changes_status != "healthy" or activity_status != "healthy":
            result_payload["changes_error_category"] = changes_error_category
            result_payload["activity_http_status"] = activity_http_status
            result_payload["activity_error_reason"] = activity_error_reason
            result_payload["activity_error_category"] = activity_error_category
        return result_payload
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        category = type(exc).__name__[:64]
        operation = getattr(exc, "operation", "unknown") if isinstance(exc, GoogleDriveCollectorError) else "unknown"
        http_status = getattr(exc, "http_status", None) if isinstance(exc, GoogleDriveCollectorError) else None
        error_reason = getattr(exc, "error_reason", None) if isinstance(exc, GoogleDriveCollectorError) else None
        logger.warning(
            "Google Drive collector cycle failed safely "
            "(correlation_id=%s operation=%s exception=%s http_status=%s error_reason=%s)",
            correlation_id,
            operation,
            category,
            http_status if http_status is not None else "none",
            error_reason or "none",
        )
        latest = await db.system_config.find_one({"key": lease.key}) or {}
        rev = int(latest.get("revision") or 0)
        await commit_fenced_collector_state_for_namespace(
            db, lease,
            CollectorStateUpdate(status="degraded", last_attempted_collection=datetime.now(timezone.utc), last_error_category=category),
            expected_revision=rev,
            retry_increment=1,
        )
        await db.system_config.update_one(
            {"key": account["key"]},
            {"$set": {"status": "degraded", "changes_status": "degraded", "last_error_category": category}},
        )
        return {"status": "degraded", "changes_status": "degraded", "error_category": category}
    finally:
        await release_lease(db, lease)


async def run_collector_cycle(db=None) -> dict[str, Any]:
    if db is None:
        db = get_database()
    if db is None:
        return {"status": "database_unavailable", "accounts": 0}
    accounts = await db.system_config.find({"record_type": "google_drive_oauth_account"}).to_list(length=20)
    results = []
    for account in accounts:
        try:
            results.append(await _process_account(db, account))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Google Drive account collection failed safely (category=%s)", type(exc).__name__[:64])
            results.append({"status": "degraded", "error_category": type(exc).__name__[:64]})
    if all(item.get("status") in {"healthy", "locked"} for item in results):
        cycle_status = "ok"
    elif all(item.get("status") in {"healthy", "partial", "locked"} for item in results):
        cycle_status = "partial"
    else:
        cycle_status = "degraded"
    return {"status": cycle_status, "accounts": len(results), "results": results}


async def periodic_google_drive_scheduler(interval_seconds: int = 300, stop_event: Optional[asyncio.Event] = None) -> None:
    interval = max(60, min(int(interval_seconds), 3600))
    logger.info("Google Drive Activity collector scheduler started (interval=%ds)", interval)
    failures = 0
    try:
        while stop_event is None or not stop_event.is_set():
            try:
                result = await run_collector_cycle()
                failures = failures + 1 if result.get("status") == "degraded" else 0
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                failures += 1
                logger.warning("Google Drive collector cycle failed safely (category=%s)", type(exc).__name__[:64])
            delay = min(interval * (2 ** min(failures, 5)), 3600) if failures else interval
            if stop_event is None:
                try:
                    await asyncio.wait_for(_notification_wakeup.wait(), timeout=delay)
                    _notification_wakeup.clear()
                except asyncio.TimeoutError:
                    continue
            else:
                wake_task = asyncio.create_task(_notification_wakeup.wait())
                stop_task = asyncio.create_task(stop_event.wait())
                done, pending = await asyncio.wait({wake_task, stop_task}, timeout=delay, return_when=asyncio.FIRST_COMPLETED)
                for task in pending:
                    task.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                if stop_task in done and stop_task.result():
                    break
                if wake_task in done:
                    _notification_wakeup.clear()
    except asyncio.CancelledError:
        logger.info("Google Drive collector scheduler stopped")
        raise


async def accept_notification(channel_id: str, resource_id: str, token: str, resource_state: str, message_number: str) -> bool:
    """Authenticate the opaque channel and durably request polling."""
    db = get_database()
    if db is None:
        return False
    channel = await db.system_config.find_one({"key": _channel_key(channel_id), "record_type": "google_drive_channel"})
    if not isinstance(channel, dict):
        return False
    try:
        expected = decrypt_versioned_secret(channel.get("channel_token_enc"))
    except SecretDecryptionError:
        logger.error("Google Drive webhook channel secret is unreadable")
        return False
    if not secrets.compare_digest(expected, token or ""):
        return False
    pending_sync = channel.get("state") == "pending" and resource_state == "sync" and message_number == "1"
    if not pending_sync and resource_id != channel.get("resource_id"):
        return False
    if channel.get("state") not in {"pending", "active"}:
        return False
    if not isinstance(message_number, str) or not message_number.isdigit() or len(message_number) > 20:
        return False
    namespace = channel.get("account_namespace")
    if not namespace:
        return False
    result = await db.system_config.update_one(
        {"key": _oauth_key(namespace), "record_type": "google_drive_oauth_account"},
        {"$set": {"sync_requested": True, "last_notification_at": datetime.now(timezone.utc)}, "$inc": {"sync_request_seq": 1}},
    )
    accepted = result.matched_count == 1
    if accepted:
        _notification_wakeup.set()
    return accepted


async def get_collector_health(db=None) -> dict[str, Any]:
    """Safe operational summary; no account email, subject, cursor, or token."""
    if db is None:
        db = get_database()
    if db is None:
        return {"status": "database_unavailable", "configured_accounts": 0, "limitations": _LIMITATIONS}
    try:
        accounts = await db.system_config.find({"record_type": "google_drive_oauth_account"}).to_list(length=20)
    except Exception as exc:
        logger.warning("Google Drive collector health query failed safely (category=%s)", type(exc).__name__[:64])
        return {"status": "unavailable", "configured_accounts": None, "limitations": _LIMITATIONS}
    now = datetime.now(timezone.utc)
    output = []
    for account in accounts:
        namespace = account.get("account_namespace")
        try:
            state = await db.system_config.find_one({"key": _state_key(namespace, "changes")}) if namespace else None
            channels = await db.system_config.find({"record_type": "google_drive_channel", "account_namespace": namespace, "state": "active"}).to_list(length=20)
        except Exception as exc:
            logger.warning("Google Drive collector target health query failed safely (category=%s)", type(exc).__name__[:64])
            output.append({"status": "unavailable", "channel_status": "unknown", "last_error_category": type(exc).__name__[:64]})
            continue
        expiries = [_utc(item["expiration_at"]) for item in channels if isinstance(item.get("expiration_at"), datetime)]
        output.append({
            "status": account.get("status", "configured"),
            "changes_status": account.get("changes_status"),
            "changes_http_status": account.get("changes_http_status"),
            "changes_error_reason": account.get("changes_error_reason"),
            "changes_error_operation": account.get("changes_error_operation"),
            "changes_error_category": account.get("changes_error_category"),
            "activity_status": account.get("activity_status"),
            "activity_http_status": account.get("activity_http_status"),
            "activity_error_reason": account.get("activity_error_reason"),
            "granted_scopes": account.get("granted_scopes"),
            "last_successful_collection": (state or {}).get("last_successful_collection"),
            "last_attempted_collection": (state or {}).get("last_attempted_collection"),
            "last_error_category": (state or {}).get("last_error_category") or account.get("last_error_category"),
            "retry_count": int((state or {}).get("retry_count") or 0),
            "channel_status": "active" if any(expiry > now for expiry in expiries) else "missing_or_expiring",
            "next_channel_expiration": min((expiry for expiry in expiries if expiry > now), default=None),
            "collection_lag_seconds": (state or {}).get("collection_lag_seconds"),
        })
    if not accounts:
        top_status = "not_configured"
    elif all(row["status"] == "healthy" for row in output):
        top_status = "healthy"
    elif all(row["status"] in {"healthy", "partial"} for row in output):
        top_status = "partial"
    else:
        top_status = "degraded"
    return {"status": top_status, "oauth_configured": is_oauth_configured(),
            "configured_accounts": len(accounts), "accounts": output, "limitations": _LIMITATIONS}


_LIMITATIONS = [
    "Drive Changes API reports file metadata state changes, not reads, previews, or downloads.",
    "Drive Activity API emits only actions returned for the authorized user and requested scope.",
    "Personal Gmail does not provide Google Workspace Admin Reports audit coverage.",
]
