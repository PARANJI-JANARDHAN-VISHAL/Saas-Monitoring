"""Revisioned, secret-safe collector status in MongoDB's system_config store."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pymongo.errors import DuplicateKeyError

from app.core.secret_envelope import SecretDecryptionError, decrypt_versioned_secret, encrypt_versioned_secret
from app.services.provider_identity import account_namespace

STATE_STATUSES = {"not_configured", "idle", "running", "healthy", "degraded", "error"}
RESYNC_STATUSES = {"none", "resync_required", "resync_completed"}
MAX_RETRY_INCREMENT = 100


class CollectorStateUpdate(BaseModel):
    """Status patch. Revision, cursor reference, lag and retry count are internal."""

    model_config = ConfigDict(extra="forbid")

    status: Optional[str] = Field(default=None, max_length=16)
    last_successful_collection: Optional[datetime] = None
    last_attempted_collection: Optional[datetime] = None
    last_event_occurred: Optional[datetime] = None
    last_event_received: Optional[datetime] = None
    last_error_category: Optional[str] = Field(default=None, max_length=64)
    subscription_expires_at: Optional[datetime] = None
    resync_status: Optional[str] = Field(default=None, max_length=32)
    last_resync_at: Optional[datetime] = None

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and value not in STATE_STATUSES:
            raise ValueError("unsupported collector status")
        return value

    @field_validator("resync_status")
    @classmethod
    def validate_resync_status(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and value not in RESYNC_STATUSES:
            raise ValueError("unsupported resync status")
        return value

    @field_validator("last_error_category")
    @classmethod
    def validate_error_category(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
            raise ValueError("error category must be a bounded identifier")
        return value


def collector_state_key_for_namespace(
    provider: str,
    namespace: str,
    resource_scope: str = "default",
) -> str:
    """Return the state key for one provider/account/resource target.

    The default-scope key deliberately retains the Phase 2 key for backward
    compatibility. Other resources get independent state documents.
    """
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("provider is required")
    if not isinstance(namespace, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", namespace):
        raise ValueError("account namespace is invalid")
    if not isinstance(resource_scope, str):
        raise ValueError("resource_scope must be a string")
    scope = resource_scope.strip()
    if not scope or len(scope) > 256 or any(ord(ch) < 32 for ch in scope):
        raise ValueError("resource_scope must be a bounded printable string")
    base = f"cloud_collector_{namespace.split(':', 1)[1]}"
    if scope == "default":
        return base
    suffix = hashlib.sha256(scope.encode("utf-8")).hexdigest()
    return f"{base}_scope_{suffix}"


def collector_state_key(provider: str, account_id: str, resource_scope: str = "default") -> str:
    namespace = account_namespace(provider, account_id)
    return collector_state_key_for_namespace(provider, namespace, resource_scope)


def prepare_collector_state_payload(
    update: CollectorStateUpdate,
    *,
    cursor_checkpoint: Optional[str] = None,
    subscription_secret: Optional[str] = None,
    retry_increment: int = 0,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Validate and encode the mutable state fields for an atomic state write."""
    if not isinstance(update, CollectorStateUpdate):
        raise ValueError("update must be a CollectorStateUpdate")
    if isinstance(retry_increment, bool) or not isinstance(retry_increment, int):
        raise ValueError("retry_increment must be an integer")
    if not 0 <= retry_increment <= MAX_RETRY_INCREMENT:
        raise ValueError("retry_increment is out of bounds")
    payload = update.model_dump(exclude_unset=True)
    for name, value in list(payload.items()):
        if isinstance(value, datetime):
            payload[name] = _utc(value)
    if update.last_event_occurred is not None and update.last_event_received is not None:
        lag = (_utc(update.last_event_received) - _utc(update.last_event_occurred)).total_seconds()
        payload["collection_lag_seconds"] = max(0.0, lag)
    if cursor_checkpoint is not None:
        payload["cursor_checkpoint_enc"] = encrypt_versioned_secret(cursor_checkpoint)
        payload["cursor_checkpoint_reference"] = _checkpoint_reference(cursor_checkpoint)
    if subscription_secret is not None:
        payload["subscription_secret_enc"] = encrypt_versioned_secret(subscription_secret)
    if now is not None:
        payload["updated_at"] = _utc(now)
    return payload


async def save_collector_state(
    db,
    provider: str,
    account_id: str,
    update: CollectorStateUpdate,
    *,
    expected_revision: int,
    cursor_checkpoint: Optional[str] = None,
    subscription_secret: Optional[str] = None,
    retry_increment: int = 0,
    fencing_token: Optional[int] = None,
    resource_scope: str = "default",
    now: Optional[datetime] = None,
) -> Optional[int]:
    """Atomically apply only the expected revision; return next revision or None if stale.

    New and legacy (revision-less) state starts at revision 1. Callers read the
    safe state first; legacy docs appear as revision 0. Every successful update
    increments revision, and retry_count can only increase through retry_increment.
    Unfenced writes are accepted only while the state document has never been
    leased. Fenced writes must go through ``commit_fenced_collector_state`` so
    lease ownership and state mutation are checked atomically in one document.
    """
    if db is None:
        raise RuntimeError("Database not connected")
    if expected_revision < 0 or not 0 <= retry_increment <= MAX_RETRY_INCREMENT:
        raise ValueError("invalid expected revision or retry increment")
    if fencing_token is not None:
        # Retain the old argument for callers, but it cannot prove ownership.
        # A generation by itself must never authorize a protected write.
        return None

    namespace = account_namespace(provider, account_id)
    key = collector_state_key(provider, account_id, resource_scope)
    timestamp = now or datetime.now(timezone.utc)
    timestamp = _utc(timestamp)
    payload = prepare_collector_state_payload(
        update,
        cursor_checkpoint=cursor_checkpoint,
        subscription_secret=subscription_secret,
        retry_increment=retry_increment,
        now=timestamp,
    )
    if fencing_token is not None:
        payload["fencing_token"] = fencing_token

    base = {
        "key": key,
        "provider": provider,
        "account_namespace": namespace,
        "resource_scope_hash": hashlib.sha256(resource_scope.encode("utf-8")).hexdigest(),
    }
    next_revision = expected_revision + 1
    if expected_revision == 0:
        existing = await db.system_config.find_one({"key": key})
        if not isinstance(existing, dict):
            document = {**base, **payload, "revision": 1, "retry_count": retry_increment}
            try:
                await db.system_config.insert_one(document)
                return 1
            except DuplicateKeyError:
                return None
        # A pre-revision state record is treated as revision 0 and upgraded atomically.
        revision_filter: Dict[str, Any] = {
            "key": key,
            "revision": {"$exists": False},
            "fencing_token": {"$exists": False},
            "owner_id": {"$exists": False},
            "lease_state": {"$exists": False},
            "state": {"$exists": False},
            "expires_at": {"$exists": False},
            "acquired_at": {"$exists": False},
            "renewed_at": {"$exists": False},
            "ttl_seconds": {"$exists": False},
            "released_at": {"$exists": False},
            "record_type": {"$ne": "cloud_collector_lease_state"},
        }
        payload["revision"] = 1
        payload["account_namespace"] = namespace
        payload["resource_scope_hash"] = base["resource_scope_hash"]
        if not retry_increment:
            payload["retry_count"] = int(existing.get("retry_count") or 0)
        update_doc = {"$set": payload, "$unset": {"account_id": ""}}
        if retry_increment:
            update_doc["$inc"] = {"retry_count": retry_increment}
        result = await db.system_config.update_one(revision_filter, update_doc)
        return 1 if result.modified_count == 1 else None

    revision_filter = {
        "key": key,
        "revision": expected_revision,
        "fencing_token": {"$exists": False},
        "owner_id": {"$exists": False},
        "lease_state": {"$exists": False},
        "state": {"$exists": False},
        "expires_at": {"$exists": False},
        "acquired_at": {"$exists": False},
        "renewed_at": {"$exists": False},
        "ttl_seconds": {"$exists": False},
        "released_at": {"$exists": False},
        "record_type": {"$ne": "cloud_collector_lease_state"},
    }
    payload["revision"] = next_revision
    payload["account_namespace"] = namespace
    payload["resource_scope_hash"] = base["resource_scope_hash"]
    update_doc = {"$set": payload, "$unset": {"account_id": ""}}
    if retry_increment:
        update_doc["$inc"] = {"retry_count": retry_increment}
    result = await db.system_config.update_one(revision_filter, update_doc)
    return next_revision if result.modified_count == 1 else None


async def load_collector_state(
    db,
    provider: str,
    account_id: str,
    resource_scope: str = "default",
) -> Optional[Dict[str, Any]]:
    """Return status only. Cursor and subscription plaintext never leave secret accessors."""
    if db is None:
        return None
    document = await db.system_config.find_one({"key": collector_state_key(provider, account_id, resource_scope)})
    if not isinstance(document, dict):
        return None
    return {
        key: value
        for key, value in document.items()
        if key not in {"_id", "cursor_checkpoint_enc", "subscription_secret_enc", "account_id"}
    } | {"revision": int(document.get("revision") or 0)}


async def get_cursor_checkpoint(db, provider: str, account_id: str, resource_scope: str = "default") -> Optional[str]:
    return await _get_secret(db, provider, account_id, "cursor_checkpoint_enc", resource_scope)


async def get_cursor_checkpoint_by_key(db, config_key: str) -> Optional[str]:
    """Decrypt and return the cursor checkpoint from an exact co-located state key."""
    if db is None or not config_key:
        return None
    document = await db.system_config.find_one({"key": config_key})
    if not isinstance(document, dict) or not document.get("cursor_checkpoint_enc"):
        return None
    try:
        return decrypt_versioned_secret(document["cursor_checkpoint_enc"])
    except SecretDecryptionError as exc:
        raise CollectorStateDecryptionError("cursor_checkpoint_enc") from exc


async def get_subscription_secret(db, provider: str, account_id: str, resource_scope: str = "default") -> Optional[str]:
    return await _get_secret(db, provider, account_id, "subscription_secret_enc", resource_scope)


async def _get_secret(db, provider: str, account_id: str, field: str, resource_scope: str) -> Optional[str]:
    if db is None:
        return None
    document = await db.system_config.find_one({"key": collector_state_key(provider, account_id, resource_scope)})
    if not isinstance(document, dict) or not document.get(field):
        return None
    try:
        return decrypt_versioned_secret(document[field])
    except SecretDecryptionError as exc:
        raise CollectorStateDecryptionError(field) from exc


class CollectorStateDecryptionError(RuntimeError):
    """Safe failure category; never includes ciphertext or plaintext."""

    def __init__(self, field: str):
        self.field = field
        super().__init__(f"collector state {field} could not be authenticated")


def _checkpoint_reference(cursor: str) -> str:
    import hashlib
    return "sha256:" + hashlib.sha256(cursor.encode("utf-8")).hexdigest()


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
