"""Atomic MongoDB leases and fenced cloud-collector state commits.

The lease and its protected collector state share one ``system_config`` document.
Every protected write checks the current owner, generation, active state, expiry,
and state revision in the filter of the same atomic MongoDB update. No transaction,
replica-set-only feature, second collection, or additional index is required.

MongoDB ``$$NOW`` is used for lease-time comparisons and timestamp creation in
production operations. The optional ``now`` argument exists for deterministic
unit tests only. The account-wide Phase 2 default state key remains unchanged;
non-default resource scopes receive independent keys. Old separate Phase 3B.1
lease documents are left untouched and are not consulted by this co-located design.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import math
import os
import re
import socket
import uuid
from typing import Any, Dict, Optional

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.services.cloud_collector_state import (
    CollectorStateUpdate,
    collector_state_key_for_namespace,
    prepare_collector_state_payload,
)
from app.services.provider_identity import account_namespace as make_account_namespace
from app.services.providers import normalize_provider

logger = logging.getLogger(__name__)

LEASE_RECORD_TYPE = "cloud_collector_lease_state"
LEASE_KEY_PREFIX = "cloud_collector_"
LEASE_STATE_ACTIVE = "active"
LEASE_STATE_RELEASED = "released"

DEFAULT_LEASE_TTL_SECONDS = 60.0
MIN_LEASE_TTL_SECONDS = 1.0
MAX_LEASE_TTL_SECONDS = 3600.0
DEFAULT_OPERATION_TIMEOUT_SECONDS = 5.0

_OWNER_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_NAMESPACE_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PROVIDER_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_LEASE_MARKERS = {"fencing_token", "owner_id", "state", "expires_at", "acquired_at", "renewed_at", "ttl_seconds", "released_at"}


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalize_provider_name(provider: str) -> str:
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("provider is required")
    provider_key = provider.strip().lower().replace(" ", "_")
    canonical = normalize_provider(provider_key)
    if canonical != "unknown_saas":
        return canonical
    if not _PROVIDER_RE.fullmatch(provider_key):
        raise ValueError("provider must be a bounded identifier")
    return provider_key


def validate_owner_id(owner_id: str) -> str:
    if not isinstance(owner_id, str):
        raise ValueError("owner_id must be a string")
    cleaned = owner_id.strip()
    if not _OWNER_ID_RE.fullmatch(cleaned):
        raise ValueError("owner_id must match [A-Za-z0-9_.:-]{1,128}")
    return cleaned


def generate_worker_id(prefix: str = "collector") -> str:
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", (prefix or "collector").strip())[:24] or "collector"
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "", socket.gethostname() or "host")[:32] or "host"
    return validate_owner_id(f"{safe_prefix}:{safe_host}:{os.getpid()}:{uuid.uuid4().hex[:12]}"[:128])


def _validate_ttl_seconds(ttl_seconds: float) -> float:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise ValueError("ttl_seconds must be a number")
    value = float(ttl_seconds)
    if not math.isfinite(value) or not MIN_LEASE_TTL_SECONDS <= value <= MAX_LEASE_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be between {MIN_LEASE_TTL_SECONDS} and {MAX_LEASE_TTL_SECONDS}")
    return value


def _positive_integer(value: Any) -> bool:
    return type(value) is int and value > 0


def _nonnegative_integer(value: Any) -> bool:
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class CollectorLeaseTarget:
    provider: str
    account_namespace: str
    resource_scope: str = "default"

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider", _normalize_provider_name(self.provider))
        if not isinstance(self.account_namespace, str) or not _NAMESPACE_RE.fullmatch(self.account_namespace):
            raise ValueError("account_namespace must be an opaque sha256:<64-hex> identifier")
        if not isinstance(self.resource_scope, str):
            raise ValueError("resource_scope must be a string")
        scope = self.resource_scope.strip()
        if not scope or len(scope) > 256 or any(ord(ch) < 32 for ch in scope):
            raise ValueError("resource_scope must be a bounded printable string")
        object.__setattr__(self, "resource_scope", scope)

    @classmethod
    def from_account(cls, provider: str, stable_account_id: str, *, resource_scope: str = "default"):
        norm_provider = _normalize_provider_name(provider)
        return cls(norm_provider, make_account_namespace(norm_provider, stable_account_id), resource_scope)

    @property
    def resource_scope_hash(self) -> str:
        return _sha256_hex(self.resource_scope)

    @property
    def lease_key(self) -> str:
        # Same physical document as the protected state; the helper preserves
        # the historical Phase 2 key for the default resource scope.
        return collector_state_key_for_namespace(self.provider, self.account_namespace, self.resource_scope)


@dataclass(frozen=True)
class CollectorLease:
    key: str
    target: CollectorLeaseTarget
    owner_id: str
    fencing_token: int
    acquired_at: datetime
    renewed_at: datetime
    expires_at: datetime
    ttl_seconds: float

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        return _utc(now or datetime.now(timezone.utc)) >= _utc(self.expires_at)


@dataclass(frozen=True)
class LeaseAcquisitionResult:
    acquired: bool
    lease: Optional[CollectorLease] = None
    reason: str = ""
    error_category: Optional[str] = None


@dataclass(frozen=True)
class LeaseRenewalResult:
    renewed: bool
    lease: Optional[CollectorLease] = None
    reason: str = ""
    error_category: Optional[str] = None


@dataclass(frozen=True)
class LeaseReleaseResult:
    released: bool
    reason: str = ""
    error_category: Optional[str] = None


@dataclass(frozen=True)
class FencedCommitResult:
    committed: bool
    fencing_token: int
    revision: Optional[int] = None
    reason: str = ""
    error_category: Optional[str] = None


class _InvalidLeaseState(ValueError):
    pass


async def _await_with_timeout(coro, timeout_seconds: Optional[float]):
    if timeout_seconds is None:
        return await coro
    return await asyncio.wait_for(coro, timeout=float(timeout_seconds))


def _is_datetime(value: Any) -> bool:
    return isinstance(value, datetime)


def _validate_lease_document(target: CollectorLeaseTarget, doc: Any) -> CollectorLease:
    """Validate every required persisted lease field before exposing a handle."""
    if not isinstance(doc, dict):
        raise _InvalidLeaseState("lease document is not an object")
    if (
        doc.get("key") != target.lease_key
        or doc.get("record_type") != LEASE_RECORD_TYPE
        or doc.get("provider") != target.provider
        or doc.get("account_namespace") != target.account_namespace
        or doc.get("resource_scope_hash") != target.resource_scope_hash
    ):
        raise _InvalidLeaseState("lease identity fields are invalid")
    generation = doc.get("fencing_token")
    if not _positive_integer(generation):
        raise _InvalidLeaseState("fencing generation is invalid")
    state = doc.get("state")
    owner = doc.get("owner_id")
    if state == LEASE_STATE_ACTIVE:
        try:
            validate_owner_id(owner)
        except (TypeError, ValueError) as exc:
            raise _InvalidLeaseState("active lease owner is invalid") from exc
        if doc.get("released_at") is not None:
            raise _InvalidLeaseState("active lease has a release timestamp")
    elif state == LEASE_STATE_RELEASED:
        if owner is not None or not _is_datetime(doc.get("released_at")):
            raise _InvalidLeaseState("released lease fields are invalid")
    else:
        raise _InvalidLeaseState("lease state is invalid")

    for field in ("acquired_at", "renewed_at", "expires_at"):
        if not _is_datetime(doc.get(field)):
            raise _InvalidLeaseState(f"lease {field} is invalid")
    try:
        ttl = _validate_ttl_seconds(doc.get("ttl_seconds"))
    except (TypeError, ValueError) as exc:
        raise _InvalidLeaseState("lease ttl is invalid") from exc
    revision = doc.get("revision", 0)
    if not _nonnegative_integer(revision):
        raise _InvalidLeaseState("state revision is invalid")
    return CollectorLease(
        key=target.lease_key,
        target=target,
        owner_id=owner if isinstance(owner, str) else "",
        fencing_token=generation,
        acquired_at=_utc(doc["acquired_at"]),
        renewed_at=_utc(doc["renewed_at"]),
        expires_at=_utc(doc["expires_at"]),
        ttl_seconds=ttl,
    )


def _is_legacy_unfenced_state(target: CollectorLeaseTarget, doc: Any) -> bool:
    if not isinstance(doc, dict) or doc.get("key") != target.lease_key:
        return False
    if doc.get("provider") != target.provider or doc.get("account_namespace") != target.account_namespace:
        return False
    scope_hash = doc.get("resource_scope_hash")
    if scope_hash not in (None, target.resource_scope_hash):
        return False
    if doc.get("record_type") == LEASE_RECORD_TYPE:
        return False
    if any(field in doc for field in _LEASE_MARKERS):
        return False
    revision = doc.get("revision", 0)
    return _nonnegative_integer(revision)


def _literal_set_pipeline(fields: Dict[str, Any], *, use_server_now: bool) -> list[dict]:
    values = {key: {"$literal": value} for key, value in fields.items()}
    if use_server_now:
        values["updated_at"] = "$$NOW"
    return [{"$set": values}]


def _active_expiry_filter(now: Optional[datetime], comparison: str) -> dict:
    if now is not None:
        return {"expires_at": {comparison: _utc(now)}}
    return {
        "$expr": {
            "$and": [
                {"$eq": [{"$type": "$expires_at"}, "date"]},
                {comparison: ["$expires_at", "$$NOW"]},
            ]
        }
    }


def _lease_filter(target: CollectorLeaseTarget, lease: CollectorLease, now: Optional[datetime]) -> dict:
    filt: Dict[str, Any] = {
        "key": lease.key,
        "record_type": LEASE_RECORD_TYPE,
        "provider": target.provider,
        "account_namespace": target.account_namespace,
        "resource_scope_hash": target.resource_scope_hash,
        "owner_id": lease.owner_id,
        "fencing_token": {"$eq": lease.fencing_token, "$type": ["int", "long"]},
        "state": LEASE_STATE_ACTIVE,
        "acquired_at": {"$type": "date"},
        "renewed_at": {"$type": "date"},
        "expires_at": {"$type": "date"},
        "ttl_seconds": {"$type": ["int", "long", "double"]},
    }
    filt.update(_active_expiry_filter(now, "$gt"))
    return filt


def _server_acquire_pipeline(target: CollectorLeaseTarget, owner: str, ttl: float, *, initial: bool) -> list[dict]:
    fields: Dict[str, Any] = {
        "record_type": {"$literal": LEASE_RECORD_TYPE},
        "provider": {"$literal": target.provider},
        "account_namespace": {"$literal": target.account_namespace},
        "resource_scope_hash": {"$literal": target.resource_scope_hash},
        "owner_id": {"$literal": owner},
        "state": {"$literal": LEASE_STATE_ACTIVE},
        "ttl_seconds": {"$literal": ttl},
        "acquired_at": "$$NOW",
        "renewed_at": "$$NOW",
        "expires_at": {"$add": ["$$NOW", int(ttl * 1000)]},
        "released_at": None,
        "updated_at": "$$NOW",
        "fencing_token": 1 if initial else {"$add": ["$fencing_token", 1]},
    }
    if initial:
        fields["revision"] = {"$ifNull": ["$revision", 0]}
    return [{"$set": fields}]


def _client_acquire_update(
    target: CollectorLeaseTarget,
    owner: str,
    ttl: float,
    now: datetime,
    *,
    initial: bool,
    preserve_revision: bool = False,
) -> dict:
    ts = _utc(now)
    fields = {
        "record_type": LEASE_RECORD_TYPE,
        "provider": target.provider,
        "account_namespace": target.account_namespace,
        "resource_scope_hash": target.resource_scope_hash,
        "owner_id": owner,
        "state": LEASE_STATE_ACTIVE,
        "ttl_seconds": ttl,
        "acquired_at": ts,
        "renewed_at": ts,
        "expires_at": ts + timedelta(seconds=ttl),
        "released_at": None,
        "updated_at": ts,
    }
    if initial and not preserve_revision:
        fields["fencing_token"] = 1
        fields["revision"] = 0
    elif initial:
        fields["fencing_token"] = 1
    return {"$set": fields, **({} if initial else {"$inc": {"fencing_token": 1}})}


def _classify_existing(target: CollectorLeaseTarget, doc: Any, now: Optional[datetime]) -> str:
    if not isinstance(doc, dict):
        return "invalid_state"
    try:
        lease = _validate_lease_document(target, doc)
    except _InvalidLeaseState:
        if _is_legacy_unfenced_state(target, doc):
            return "stale_lease"
        return "invalid_state"
    if doc.get("state") == LEASE_STATE_ACTIVE:
        clock = _utc(now or datetime.now(timezone.utc))
        return "held_by_other" if lease.expires_at > clock else "stale_lease"
    return "stale_lease"


async def acquire_lease(
    db,
    target: CollectorLeaseTarget,
    owner_id: str,
    *,
    ttl_seconds: float = DEFAULT_LEASE_TTL_SECONDS,
    now: Optional[datetime] = None,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> LeaseAcquisitionResult:
    owner = validate_owner_id(owner_id)
    ttl = _validate_ttl_seconds(ttl_seconds)
    if db is None:
        return LeaseAcquisitionResult(False, reason="backend_error", error_category="DatabaseNotConnected")

    key = target.lease_key
    try:
        existing = await _await_with_timeout(db.system_config.find_one({"key": key}), operation_timeout_seconds)
        if existing is None:
            base_filter = {
                "key": key,
                "provider": target.provider,
                "account_namespace": target.account_namespace,
                "resource_scope_hash": target.resource_scope_hash,
                "fencing_token": {"$exists": False},
                "owner_id": {"$exists": False},
                "state": {"$exists": False},
                "expires_at": {"$exists": False},
                "record_type": {"$ne": LEASE_RECORD_TYPE},
            }
            update = (
                _client_acquire_update(target, owner, ttl, now, initial=True)
                if now is not None
                else _server_acquire_pipeline(target, owner, ttl, initial=True)
            )
            acquired = await _await_with_timeout(
                db.system_config.find_one_and_update(
                    base_filter, update, return_document=ReturnDocument.AFTER, upsert=True,
                ),
                operation_timeout_seconds,
            )
            if isinstance(acquired, dict):
                try:
                    lease = _validate_lease_document(target, acquired)
                    return LeaseAcquisitionResult(True, lease=lease, reason="acquired")
                except _InvalidLeaseState:
                    return LeaseAcquisitionResult(False, reason="invalid_state")
            current = await _await_with_timeout(db.system_config.find_one({"key": key}), operation_timeout_seconds)
            return LeaseAcquisitionResult(False, reason=_classify_existing(target, current, now))

        if _is_legacy_unfenced_state(target, existing):
            revision = existing.get("revision", 0)
            filt: Dict[str, Any] = {
                "key": key,
                "provider": target.provider,
                "account_namespace": target.account_namespace,
                "record_type": {"$ne": LEASE_RECORD_TYPE},
                "fencing_token": {"$exists": False},
                "owner_id": {"$exists": False},
                "state": {"$exists": False},
                "expires_at": {"$exists": False},
                "acquired_at": {"$exists": False},
                "renewed_at": {"$exists": False},
                "ttl_seconds": {"$exists": False},
                "$or": [
                    {"resource_scope_hash": target.resource_scope_hash},
                    {"resource_scope_hash": {"$exists": False}},
                ],
            }
            filt["revision"] = {"$exists": False} if "revision" not in existing else revision
            update = (
                _client_acquire_update(target, owner, ttl, now, initial=True, preserve_revision=True)
                if now is not None
                else _server_acquire_pipeline(target, owner, ttl, initial=True)
            )
        else:
            try:
                current_lease = _validate_lease_document(target, existing)
            except _InvalidLeaseState:
                return LeaseAcquisitionResult(False, reason="invalid_state")
            state = existing["state"]
            filt = {
                "key": key,
                "record_type": LEASE_RECORD_TYPE,
                "provider": target.provider,
                "account_namespace": target.account_namespace,
                "resource_scope_hash": target.resource_scope_hash,
                "owner_id": existing["owner_id"],
                "state": state,
                "fencing_token": {"$eq": current_lease.fencing_token, "$type": ["int", "long"]},
                "revision": existing.get("revision", 0),
                "acquired_at": {"$type": "date"},
                "renewed_at": {"$type": "date"},
                "expires_at": {"$type": "date"},
                "ttl_seconds": {"$type": ["int", "long", "double"]},
            }
            if state == LEASE_STATE_ACTIVE:
                filt.update(_active_expiry_filter(now, "$lte"))
            update = (
                _client_acquire_update(target, owner, ttl, now, initial=False)
                if now is not None
                else _server_acquire_pipeline(target, owner, ttl, initial=False)
            )

        acquired = await _await_with_timeout(
            db.system_config.find_one_and_update(
                filt, update, return_document=ReturnDocument.AFTER,
            ),
            operation_timeout_seconds,
        )
        if isinstance(acquired, dict):
            try:
                lease = _validate_lease_document(target, acquired)
                return LeaseAcquisitionResult(True, lease=lease, reason="acquired")
            except _InvalidLeaseState:
                return LeaseAcquisitionResult(False, reason="invalid_state")
        current = await _await_with_timeout(db.system_config.find_one({"key": key}), operation_timeout_seconds)
        return LeaseAcquisitionResult(False, reason=_classify_existing(target, current, now))
    except DuplicateKeyError:
        try:
            current = await _await_with_timeout(db.system_config.find_one({"key": key}), operation_timeout_seconds)
            return LeaseAcquisitionResult(False, reason=_classify_existing(target, current, now))
        except (PyMongoError, asyncio.TimeoutError, TimeoutError) as exc:
            return LeaseAcquisitionResult(False, reason="backend_error", error_category=type(exc).__name__)
    except (PyMongoError, asyncio.TimeoutError, TimeoutError) as exc:
        logger.warning("Collector lease acquisition failed safely: %s", type(exc).__name__)
        return LeaseAcquisitionResult(False, reason="backend_error", error_category=type(exc).__name__)


async def renew_lease(
    db,
    lease: CollectorLease,
    *,
    ttl_seconds: Optional[float] = None,
    now: Optional[datetime] = None,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> LeaseRenewalResult:
    ttl = _validate_ttl_seconds(lease.ttl_seconds if ttl_seconds is None else ttl_seconds)
    if db is None:
        return LeaseRenewalResult(False, reason="backend_error", error_category="DatabaseNotConnected")
    filt = _lease_filter(lease.target, lease, now)
    update = (
        {"$set": {"renewed_at": _utc(now), "expires_at": _utc(now) + timedelta(seconds=ttl), "ttl_seconds": ttl, "updated_at": _utc(now)}}
        if now is not None
        else [{"$set": {"renewed_at": "$$NOW", "expires_at": {"$add": ["$$NOW", int(ttl * 1000)]}, "ttl_seconds": {"$literal": ttl}, "updated_at": "$$NOW"}}]
    )
    try:
        updated = await _await_with_timeout(
            db.system_config.find_one_and_update(filt, update, return_document=ReturnDocument.AFTER),
            operation_timeout_seconds,
        )
        if isinstance(updated, dict):
            try:
                renewed = _validate_lease_document(lease.target, updated)
                return LeaseRenewalResult(True, lease=renewed, reason="renewed")
            except _InvalidLeaseState:
                return LeaseRenewalResult(False, reason="invalid_state")
        return LeaseRenewalResult(False, reason=await _classify_commit_failure(db, lease, None, now, operation_timeout_seconds))
    except (PyMongoError, asyncio.TimeoutError, TimeoutError) as exc:
        logger.warning("Collector lease renewal failed safely: %s", type(exc).__name__)
        return LeaseRenewalResult(False, reason="backend_error", error_category=type(exc).__name__)


async def release_lease(
    db,
    lease: CollectorLease,
    *,
    now: Optional[datetime] = None,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> LeaseReleaseResult:
    if db is None:
        return LeaseReleaseResult(False, reason="backend_error", error_category="DatabaseNotConnected")
    filt = _lease_filter(lease.target, lease, now)
    update = (
        {"$set": {"owner_id": None, "state": LEASE_STATE_RELEASED, "released_at": _utc(now), "expires_at": _utc(now), "updated_at": _utc(now)}}
        if now is not None
        else [{"$set": {"owner_id": None, "state": LEASE_STATE_RELEASED, "released_at": "$$NOW", "expires_at": "$$NOW", "updated_at": "$$NOW"}}]
    )
    try:
        updated = await _await_with_timeout(
            db.system_config.find_one_and_update(filt, update, return_document=ReturnDocument.AFTER),
            operation_timeout_seconds,
        )
        if isinstance(updated, dict):
            try:
                _validate_lease_document(lease.target, updated)
            except _InvalidLeaseState:
                return LeaseReleaseResult(False, reason="invalid_state")
            return LeaseReleaseResult(True, reason="released")
        return LeaseReleaseResult(False, reason=await _classify_commit_failure(db, lease, None, now, operation_timeout_seconds))
    except (PyMongoError, asyncio.TimeoutError, TimeoutError) as exc:
        logger.warning("Collector lease release failed safely: %s", type(exc).__name__)
        return LeaseReleaseResult(False, reason="backend_error", error_category=type(exc).__name__)


async def verify_lease(
    db,
    lease: CollectorLease,
    *,
    now: Optional[datetime] = None,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> bool:
    if db is None:
        return False
    try:
        doc = await _await_with_timeout(db.system_config.find_one(_lease_filter(lease.target, lease, now)), operation_timeout_seconds)
        if not isinstance(doc, dict):
            return False
        _validate_lease_document(lease.target, doc)
        return True
    except (PyMongoError, asyncio.TimeoutError, TimeoutError, _InvalidLeaseState) as exc:
        logger.warning("Collector lease verification failed safely: %s", type(exc).__name__)
        return False


async def inspect_lease(
    db,
    target: CollectorLeaseTarget,
    *,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> Optional[Dict[str, Any]]:
    """Return an allowlisted lease view, never the full protected state document."""
    if db is None:
        return None
    fields = ("key", "record_type", "provider", "account_namespace", "resource_scope_hash", "owner_id", "state", "fencing_token", "acquired_at", "renewed_at", "expires_at", "released_at", "ttl_seconds", "revision")
    try:
        doc = await _await_with_timeout(db.system_config.find_one({"key": target.lease_key}), operation_timeout_seconds)
        if not isinstance(doc, dict):
            return None
        try:
            _validate_lease_document(target, doc)
        except _InvalidLeaseState:
            return {"key": target.lease_key, "state": "invalid_state"}
        return {field: doc[field] for field in fields if field in doc}
    except (PyMongoError, asyncio.TimeoutError, TimeoutError) as exc:
        logger.warning("Collector lease inspection failed safely: %s", type(exc).__name__)
        return None


async def _read_current(db, lease: CollectorLease, timeout: Optional[float]):
    return await _await_with_timeout(db.system_config.find_one({"key": lease.key}), timeout)


async def _classify_commit_failure(
    db,
    lease: CollectorLease,
    expected_revision: Optional[int],
    now: Optional[datetime],
    timeout: Optional[float],
) -> str:
    try:
        doc = await _read_current(db, lease, timeout)
    except (PyMongoError, asyncio.TimeoutError, TimeoutError):
        return "backend_error"
    if not isinstance(doc, dict):
        return "invalid_state"
    try:
        current = _validate_lease_document(lease.target, doc)
    except _InvalidLeaseState:
        return "invalid_state"
    if (
        doc.get("owner_id") != lease.owner_id
        or current.fencing_token != lease.fencing_token
        or doc.get("state") != LEASE_STATE_ACTIVE
        or current.is_expired(now)
    ):
        return "stale_lease"
    if expected_revision is not None and doc.get("revision", 0) != expected_revision:
        return "revision_conflict"
    return "stale_lease"


def _commit_update(
    payload: Dict[str, Any],
    retry_increment: int,
    now: Optional[datetime],
    *,
    reset_retry_count: bool = False,
) -> Any:
    if reset_retry_count and retry_increment:
        raise ValueError("cannot both increment and reset retry_count")
    if now is not None:
        set_fields: Dict[str, Any] = {**payload, "updated_at": _utc(now)}
        if reset_retry_count:
            set_fields["retry_count"] = 0
        update: Dict[str, Any] = {"$set": set_fields}
        if retry_increment:
            update["$inc"] = {"retry_count": retry_increment}
        return update
    fields = {key: {"$literal": value} for key, value in payload.items()}
    fields["updated_at"] = "$$NOW"
    if reset_retry_count:
        fields["retry_count"] = {"$literal": 0}
    elif retry_increment:
        fields["retry_count"] = {"$add": [{"$ifNull": ["$retry_count", 0]}, retry_increment]}
    return [{"$set": fields}]


def _commit_filter(lease: CollectorLease, expected_revision: int, now: Optional[datetime]) -> dict:
    filt = _lease_filter(lease.target, lease, now)
    filt["revision"] = expected_revision
    return filt


async def commit_fenced_collector_state_for_namespace(
    db,
    lease: CollectorLease,
    update: CollectorStateUpdate,
    *,
    expected_revision: int,
    cursor_checkpoint: Optional[str] = None,
    subscription_secret: Optional[str] = None,
    retry_increment: int = 0,
    reset_retry_count: bool = False,
    now: Optional[datetime] = None,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> FencedCommitResult:
    """Atomically commit collector state using the lease's verified opaque namespace."""
    if isinstance(expected_revision, bool) or not _nonnegative_integer(expected_revision):
        raise ValueError("expected_revision must be a non-negative integer")
    if reset_retry_count and retry_increment:
        raise ValueError("cannot both increment and reset retry_count")
    if db is None:
        return FencedCommitResult(False, lease.fencing_token, reason="backend_error", error_category="DatabaseNotConnected")

    try:
        payload = prepare_collector_state_payload(
            update,
            cursor_checkpoint=cursor_checkpoint,
            subscription_secret=subscription_secret,
            retry_increment=retry_increment,
            now=now,
        )
        payload.update({
            "provider": lease.target.provider,
            "account_namespace": lease.target.account_namespace,
            "resource_scope_hash": lease.target.resource_scope_hash,
            "revision": expected_revision + 1,
        })
        result = await _await_with_timeout(
            db.system_config.update_one(
                _commit_filter(lease, expected_revision, now),
                _commit_update(payload, retry_increment, now, reset_retry_count=reset_retry_count),
            ),
            operation_timeout_seconds,
        )
        if result.matched_count == 1:
            return FencedCommitResult(True, lease.fencing_token, revision=expected_revision + 1, reason="committed")
        reason = await _classify_commit_failure(db, lease, expected_revision, now, operation_timeout_seconds)
        return FencedCommitResult(False, lease.fencing_token, reason=reason)
    except (PyMongoError, asyncio.TimeoutError, TimeoutError) as exc:
        logger.warning("Fenced collector state commit failed safely: %s", type(exc).__name__)
        return FencedCommitResult(False, lease.fencing_token, reason="backend_error", error_category=type(exc).__name__)
    except (TypeError, ValueError, KeyError) as exc:
        logger.warning("Fenced collector state rejected invalid state: %s", type(exc).__name__)
        return FencedCommitResult(False, lease.fencing_token, reason="invalid_state", error_category=type(exc).__name__)


async def commit_fenced_collector_state(
    db,
    lease: CollectorLease,
    account_id: str,
    update: CollectorStateUpdate,
    *,
    expected_revision: int,
    cursor_checkpoint: Optional[str] = None,
    subscription_secret: Optional[str] = None,
    retry_increment: int = 0,
    reset_retry_count: bool = False,
    now: Optional[datetime] = None,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> FencedCommitResult:
    if isinstance(expected_revision, bool) or not _nonnegative_integer(expected_revision):
        raise ValueError("expected_revision must be a non-negative integer")
    expected_ns = make_account_namespace(lease.target.provider, account_id)
    if expected_ns != lease.target.account_namespace:
        raise ValueError("lease target account_namespace does not match state account_id")
    return await commit_fenced_collector_state_for_namespace(
        db,
        lease,
        update,
        expected_revision=expected_revision,
        cursor_checkpoint=cursor_checkpoint,
        subscription_secret=subscription_secret,
        retry_increment=retry_increment,
        reset_retry_count=reset_retry_count,
        now=now,
        operation_timeout_seconds=operation_timeout_seconds,
    )


async def commit_fenced_document(
    db,
    lease: CollectorLease,
    state_key: str,
    fields: Dict[str, Any],
    *,
    expected_revision: Optional[int] = None,
    now: Optional[datetime] = None,
    operation_timeout_seconds: Optional[float] = DEFAULT_OPERATION_TIMEOUT_SECONDS,
) -> FencedCommitResult:
    """Atomically write extra protected fields to the lease/state document itself."""
    if not isinstance(state_key, str) or state_key != lease.key:
        raise ValueError("state_key must equal the co-located lease/state key")
    if not isinstance(fields, dict):
        raise ValueError("fields must be a dictionary")
    reserved = {"_id", "key", "record_type", "provider", "account_namespace", "resource_scope_hash", "owner_id", "state", "fencing_token", "acquired_at", "renewed_at", "expires_at", "released_at", "ttl_seconds", "revision", "updated_at"}
    if any(not isinstance(key, str) or key in reserved or key.startswith("$") or "." in key for key in fields):
        raise ValueError("fields contain reserved or invalid keys")
    if db is None:
        return FencedCommitResult(False, lease.fencing_token, reason="backend_error", error_category="DatabaseNotConnected")
    try:
        current = await _await_with_timeout(db.system_config.find_one({"key": lease.key}), operation_timeout_seconds)
        try:
            _validate_lease_document(lease.target, current)
        except _InvalidLeaseState:
            return FencedCommitResult(False, lease.fencing_token, reason="invalid_state")
        observed_revision = current.get("revision", 0)
        revision = observed_revision if expected_revision is None else expected_revision
        if isinstance(revision, bool) or not _nonnegative_integer(revision):
            return FencedCommitResult(False, lease.fencing_token, reason="invalid_state")
        payload = dict(fields)
        payload["revision"] = revision + 1
        result = await _await_with_timeout(
            db.system_config.update_one(
                _commit_filter(lease, revision, now),
                _commit_update(payload, 0, now),
            ),
            operation_timeout_seconds,
        )
        if result.matched_count == 1:
            return FencedCommitResult(True, lease.fencing_token, revision=revision + 1, reason="committed")
        reason = await _classify_commit_failure(db, lease, revision, now, operation_timeout_seconds)
        return FencedCommitResult(False, lease.fencing_token, reason=reason)
    except (PyMongoError, asyncio.TimeoutError, TimeoutError) as exc:
        logger.warning("Fenced document commit failed safely: %s", type(exc).__name__)
        return FencedCommitResult(False, lease.fencing_token, reason="backend_error", error_category=type(exc).__name__)
