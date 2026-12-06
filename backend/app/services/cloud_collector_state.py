"""Revisioned, secret-safe collector status in MongoDB's system_config store."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pymongo.errors import DuplicateKeyError

from app.core.secret_envelope import SecretDecryptionError, decrypt_versioned_secret, encrypt_versioned_secret
from app.services.provider_identity import account_namespace

STATE_STATUSES = {"not_configured", "idle", "running", "healthy", "degraded", "error"}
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

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and value not in STATE_STATUSES:
            raise ValueError("unsupported collector status")
        return value

    @field_validator("last_error_category")
    @classmethod
    def validate_error_category(cls, value: Optional[str]) -> Optional[str]:
        import re
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
            raise ValueError("error category must be a bounded identifier")
        return value


def collector_state_key(provider: str, account_id: str) -> str:
    return f"cloud_collector_{account_namespace(provider, account_id).split(':', 1)[1]}"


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
    now: Optional[datetime] = None,
) -> Optional[int]:
    """Atomically apply only the expected revision; return next revision or None if stale.

    New and legacy (revision-less) state starts at revision 1. Callers read the
    safe state first; legacy docs appear as revision 0. Every successful update
    increments revision, and retry_count can only increase through retry_increment.
    """
    if db is None:
        raise RuntimeError("Database not connected")
    if expected_revision < 0 or not 0 <= retry_increment <= MAX_RETRY_INCREMENT:
        raise ValueError("invalid expected revision or retry increment")

    namespace = account_namespace(provider, account_id)
    key = collector_state_key(provider, account_id)
    payload = update.model_dump(exclude_unset=True)
    timestamp = now or datetime.now(timezone.utc)
    timestamp = _utc(timestamp)
    for name, value in list(payload.items()):
        if isinstance(value, datetime):
            payload[name] = _utc(value)
    payload["updated_at"] = timestamp
    if update.last_event_occurred is not None and update.last_event_received is not None:
        lag = (_utc(update.last_event_received) - _utc(update.last_event_occurred)).total_seconds()
        payload["collection_lag_seconds"] = max(0.0, lag)
    if cursor_checkpoint is not None:
        payload["cursor_checkpoint_enc"] = encrypt_versioned_secret(cursor_checkpoint)
        payload["cursor_checkpoint_reference"] = _checkpoint_reference(cursor_checkpoint)
    if subscription_secret is not None:
        payload["subscription_secret_enc"] = encrypt_versioned_secret(subscription_secret)

    base = {"key": key, "provider": provider, "account_namespace": namespace}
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
        revision_filter = {"key": key, "revision": {"$exists": False}}
        payload["revision"] = 1
        payload["account_namespace"] = namespace
        if not retry_increment:
            payload["retry_count"] = int(existing.get("retry_count") or 0)
        update_doc = {"$set": payload, "$unset": {"account_id": ""}}
        if retry_increment:
            update_doc["$inc"] = {"retry_count": retry_increment}
        result = await db.system_config.update_one(revision_filter, update_doc)
        return 1 if result.modified_count == 1 else None

    revision_filter = {"key": key, "revision": expected_revision}
    payload["revision"] = next_revision
    payload["account_namespace"] = namespace
    update_doc = {"$set": payload, "$unset": {"account_id": ""}}
    if retry_increment:
        update_doc["$inc"] = {"retry_count": retry_increment}
    result = await db.system_config.update_one(revision_filter, update_doc)
    return next_revision if result.modified_count == 1 else None


async def load_collector_state(db, provider: str, account_id: str) -> Optional[Dict[str, Any]]:
    """Return status only. Cursor and subscription plaintext never leave secret accessors."""
    if db is None:
        return None
    document = await db.system_config.find_one({"key": collector_state_key(provider, account_id)})
    if not isinstance(document, dict):
        return None
    return {
        key: value
        for key, value in document.items()
        if key not in {"_id", "cursor_checkpoint_enc", "subscription_secret_enc", "account_id"}
    } | {"revision": int(document.get("revision") or 0)}


async def get_cursor_checkpoint(db, provider: str, account_id: str) -> Optional[str]:
    return await _get_secret(db, provider, account_id, "cursor_checkpoint_enc")


async def get_subscription_secret(db, provider: str, account_id: str) -> Optional[str]:
    return await _get_secret(db, provider, account_id, "subscription_secret_enc")


async def _get_secret(db, provider: str, account_id: str, field: str) -> Optional[str]:
    if db is None:
        return None
    document = await db.system_config.find_one({"key": collector_state_key(provider, account_id)})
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
