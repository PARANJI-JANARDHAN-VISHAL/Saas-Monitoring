"""Automated Microsoft Graph Delta Synchronization & Background Scheduler.

Periodically polls configured OneDrive and SharePoint drives using Microsoft
Graph ``/root/delta`` links, encrypts persisted delta cursors at rest, prevents
overlapping runs, and normalizes detected file changes into canonical
``EventModel`` records with ``source="provider_api"``.

Phase 2C security & privacy invariants:
- Account namespaces are derived strictly from immutable Microsoft identities
  (tenant_id for organizational accounts, Graph user id for personal accounts).
  Never derived from email, UPN, site_id, or hostname. Fails closed when missing.
- Unscoped legacy cursors are NEVER auto-claimed by the first connecting account.
  Migration requires verified ownership provenance or an explicit operator mapping;
  ambiguous legacy cursors are quarantined non-destructively and sync starts fresh.
- Cursor migration uses compare-and-set against the exact pre-migration observed
  destination revision and never overwrites a newer scoped checkpoint.
- Plaintext legacy cursor cleanup is conditional on exact migrated value match
  and safely resumes after process restart without touching changed/quarantined docs.
- Graph event IDs are deterministically scoped to the opaque account namespace
  (and drive) to prevent cross-account collisions while preserving historical docs.
- Delta links and OAuth credentials are NEVER logged or returned in API responses.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import logging
import random
import re
from typing import Any, Dict, List, Optional, Tuple

from pymongo.errors import DuplicateKeyError

from app.core.secret_envelope import SecretDecryptionError, decrypt_versioned_secret, encrypt_versioned_secret
from app.database.mongodb import get_database
from app.metadata.vector import vector_service
from app.models.event import ActionEnum, EventModel
from app.services.audit import record_audit
from app.services.cloud_collector_state import (
    CollectorStateDecryptionError,
    CollectorStateUpdate,
    get_cursor_checkpoint_by_key,
)
from app.services.collector_lease import (
    DEFAULT_LEASE_TTL_SECONDS,
    LEASE_RECORD_TYPE,
    LEASE_STATE_ACTIVE,
    CollectorLease,
    CollectorLeaseTarget,
    acquire_lease,
    commit_fenced_collector_state_for_namespace,
    generate_worker_id,
    inspect_lease,
    release_lease,
    renew_lease,
)
from app.services.event_metadata_sanitizer import sanitize_event_field
from app.services.monitoring import log_event, persist_files
from app.services.onedrive import onedrive_service
from app.services.providers import resolve_microsoft_provider
from app.services.provider_identity import account_namespace as make_account_namespace, resolve_provider_identity, safe_jira_display_name

logger = logging.getLogger(__name__)

# Allowed actions for Graph delta state changes (never DOWNLOAD or ACCESS)
ALLOWED_DELTA_ACTIONS = {
    ActionEnum.UPLOAD,
    ActionEnum.MODIFY,
    ActionEnum.DELETE,
    ActionEnum.PERMISSION_CHANGE,
}


def resolve_graph_item_provider(record: Dict[str, Any], *, site_id: Optional[str], drive_type: Optional[str]) -> str:
    """Classify personal drives using the drive type and URL, retaining explicit site targets."""
    # Graph can return parentReference.siteId for personal OneDrive items.
    item_site_id = None if drive_type == "personal" else record.get("site_id")
    return resolve_microsoft_provider(site_id=site_id or item_site_id, web_url=record.get("webUrl"))

_GENERIC_TENANTS = {"", "common", "consumers", "organizations"}
DEFAULT_GRAPH_LEASE_TTL_SECONDS = DEFAULT_LEASE_TTL_SECONDS

_sync_lock = asyncio.Lock()
_process_worker_id = generate_worker_id("graph_collector")
_scheduler_state: Dict[str, Any] = {
    "running": False,
    "last_cycle_at": None,
    "last_cycle_status": None,
    "last_error": None,
    "cycles_completed": 0,
    "consecutive_failures": 0,
    "drives_skipped_locked": 0,
}


def get_graph_delta_scheduler_status() -> Dict[str, Any]:
    """Return non-secret runtime status of the Graph delta sync scheduler."""
    return dict(_scheduler_state)


class CursorDecryptionError(RuntimeError):
    """Stored Graph cursor failed authentication; never silently start a fresh scan."""


class CursorRevisionConflictError(RuntimeError):
    """A newer worker checkpoint won the compare-and-set or fencing race."""


class MissingImmutableAccountIdentityError(RuntimeError):
    """Immutable Microsoft account identity (tenant_id or Graph user id) is unavailable."""


class CollectorLeaseConflictError(RuntimeError):
    """Distributed collector lease could not be acquired for this target."""

    def __init__(self, reason: str, error_category: Optional[str] = None):
        self.reason = reason
        self.error_category = error_category
        detail = (
            "Microsoft Graph synchronization is already in progress for this target"
            if reason == "held_by_other"
            else f"Collector lease unavailable ({reason})"
        )
        super().__init__(detail)


def _safe_error_category(exc: BaseException) -> str:
    raw = type(exc).__name__
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)[:64]
    return cleaned or "CollectorError"


async def _lease_renewal_loop(
    db,
    lease_holder: List[CollectorLease],
    ttl_seconds: float,
    stop_event: asyncio.Event,
    lease_lost_event: asyncio.Event,
) -> None:
    interval = max(0.5, float(ttl_seconds) / 3.0)
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
            return
        except asyncio.TimeoutError:
            pass
        res = await renew_lease(db, lease_holder[0], ttl_seconds=ttl_seconds)
        if res.renewed and res.lease is not None:
            lease_holder[0] = res.lease
        else:
            logger.warning(
                "Graph collector lease renewal failed (reason=%s, error=%s); marking lease lost.",
                res.reason,
                res.error_category,
            )
            lease_lost_event.set()
            return


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _cursor_account_scope(account_id: Optional[str] = None, service=None) -> str:
    resolved = account_id if account_id is not None else getattr(service or onedrive_service, "account_namespace", None)
    if not isinstance(resolved, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", resolved):
        raise MissingImmutableAccountIdentityError("immutable Graph account namespace is required")
    return resolved


def _cursor_config_key(drive_id: Optional[str] = None, account_id: Optional[str] = None, service=None) -> str:
    """v2 cursor key; no shared/default account key is permitted."""
    scope = _cursor_account_scope(account_id, service)
    resolved_drive = (drive_id or getattr(service or onedrive_service, "drive_id", "")).strip()
    if not resolved_drive:
        raise ValueError("stable Graph drive identifier is required")
    digest = hashlib.sha256(f"microsoft_graph\0{scope}\0{resolved_drive}".encode()).hexdigest()
    return f"onedrive_delta_v2_{digest}"


def _legacy_cursor_config_key(drive_id: Optional[str] = None, service=None) -> str:
    if isinstance(drive_id, str) and drive_id.strip():
        candidate = drive_id
    elif service is not None:
        candidate = getattr(service, "drive_id", "")
    else:
        candidate = onedrive_service.drive_id
    resolved = str(candidate or "default").strip() or "default"
    return f"onedrive_delta_{resolved}"


def _legacy_owner_mapping_key(legacy_key: str) -> str:
    return f"legacy_cursor_owner_{legacy_key}"


def build_graph_event_id(
    *,
    account_scope: str,
    provider_file_id: str,
    action: ActionEnum | str,
    timestamp: datetime,
    drive_id: Optional[str] = None,
) -> str:
    """Build a deterministic, opaque account-scoped Graph event ID.

    Prevents cross-account and cross-drive collisions on the global unique
    ``events.event_id`` index while remaining deterministic for same-account
    replay deduplication. Never embeds raw account IDs, emails, or tokens.
    """
    if not isinstance(account_scope, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", account_scope):
        raise MissingImmutableAccountIdentityError("opaque account_namespace is required for Graph event IDs")
    action_str = action.value.lower() if isinstance(action, ActionEnum) else str(action).strip().lower()
    acct_tag = account_scope.split(":", 1)[1][:16]
    fingerprint = "|".join([
        account_scope,
        str(drive_id or "").strip(),
        str(provider_file_id or "").strip(),
        action_str,
        str(int(timestamp.timestamp())),
    ])
    digest = _sha256_hex(fingerprint)[:24]
    return f"msgraph_{acct_tag}_{digest}"


def _legacy_graph_event_id(provider_file_id: str, action: ActionEnum | str, timestamp: datetime) -> str:
    action_str = action.value.lower() if isinstance(action, ActionEnum) else str(action).strip().lower()
    return f"msgraph_{provider_file_id}_{action_str}_{int(timestamp.timestamp())}"


def _resolve_immutable_account_scope(service) -> Optional[str]:
    """Return immutable account namespace from service ONLY (tenant_id or Graph user id).

    Never derives a namespace from email, UPN, site_id, SharePoint hostname, or webUrl.
    """
    scope = getattr(service, "account_namespace", None)
    if isinstance(scope, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", scope):
        return scope
    if not getattr(service, "is_delegated_mode", lambda: False)():
        tenant_id = str(getattr(service, "tenant_id", "") or "").strip()
        if tenant_id and tenant_id.lower() not in _GENERIC_TENANTS:
            return make_account_namespace("microsoft_graph", f"tenant:{tenant_id.lower()}")
    return None


async def _legacy_ownership_is_verified(
    db,
    legacy_key: str,
    legacy_doc: Dict[str, Any],
    scope: str,
    *,
    verified_legacy_owner_scope: Optional[str] = None,
) -> bool:
    """Return True ONLY when trustworthy provenance or explicit operator mapping proves ownership."""
    if not isinstance(scope, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", scope):
        return False
    if legacy_doc.get("quarantined") is True:
        return False

    # 1. Explicit trustworthy provenance stored on the legacy document itself
    doc_scope = legacy_doc.get("account_namespace")
    if doc_scope is not None:
        return isinstance(doc_scope, str) and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", doc_scope)) and doc_scope == scope

    raw_doc_tenant = legacy_doc.get("tenant_id")
    if raw_doc_tenant is not None and not isinstance(raw_doc_tenant, str):
        return False
    doc_tenant = (raw_doc_tenant or "").strip()
    if doc_tenant and doc_tenant.lower() not in _GENERIC_TENANTS:
        expected_v2 = make_account_namespace("microsoft_graph", f"tenant:{doc_tenant.lower()}")
        expected_v1 = make_account_namespace("microsoft_graph", doc_tenant)
        if scope in {expected_v2, expected_v1}:
            return True
        return False

    # The optional scope argument is only an expected-scope assertion; it is
    # never sufficient proof on its own. Operator authorization must be backed
    # by the validated provenance document below.
    if verified_legacy_owner_scope is not None and (
        not isinstance(verified_legacy_owner_scope, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", verified_legacy_owner_scope)
        or verified_legacy_owner_scope != scope
    ):
        return False

    # Explicit operator-recorded mapping document in system_config
    mapping_key = _legacy_owner_mapping_key(legacy_key)
    owner_doc = await db.system_config.find_one({"key": mapping_key})
    verified_by = owner_doc.get("verified_by") if isinstance(owner_doc, dict) else None
    provenance = owner_doc.get("ownership_provenance") if isinstance(owner_doc, dict) else None
    if (
        isinstance(owner_doc, dict)
        and owner_doc.get("key") == mapping_key
        and isinstance(verified_by, str)
        and bool(verified_by.strip())
        and owner_doc.get("revoked") is not True
        and owner_doc.get("active") is not False
        and isinstance(owner_doc.get("account_namespace"), str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", owner_doc["account_namespace"])
        and owner_doc["account_namespace"] == scope
        and provenance in {"operator_review", "migration_manifest"}
    ):
        return True

    return False


async def _quarantine_ambiguous_legacy_cursor(db, legacy_key: str) -> None:
    """Non-destructively quarantine an ambiguous legacy cursor without modifying its cursor fields."""
    now = datetime.now(timezone.utc)
    result = await db.system_config.update_one(
        {"key": legacy_key, "quarantined": {"$ne": True}},
        {
            "$set": {
                "quarantined": True,
                "quarantine_reason": "ambiguous_legacy_ownership",
                "quarantined_at": now,
            }
        },
    )
    if result.modified_count == 1:
        logger.warning(
            "Quarantined ambiguous legacy Graph delta cursor (key=%s, reason=ambiguous_legacy_ownership); "
            "starting fresh synchronization without claiming legacy state.",
            legacy_key,
        )


async def _complete_pending_legacy_cleanup(
    db,
    *,
    config_key: str,
    dest_doc: Dict[str, Any],
    scope: str,
) -> None:
    """Safely finish or resume conditional plaintext cleanup on a verified migrated legacy cursor."""
    if not dest_doc.get("legacy_cleanup_pending"):
        return
    legacy_key = dest_doc.get("migrated_legacy_key")
    expected_sha = dest_doc.get("migrated_legacy_sha256")
    if not legacy_key or not expected_sha:
        await db.system_config.update_one(
            {"key": config_key, "legacy_cleanup_pending": True},
            {"$set": {"legacy_cleanup_pending": False}},
        )
        return

    legacy_doc = await db.system_config.find_one({"key": legacy_key})
    if not isinstance(legacy_doc, dict):
        await db.system_config.update_one(
            {"key": config_key, "legacy_cleanup_pending": True},
            {"$set": {"legacy_cleanup_pending": False}},
        )
        return

    # Never clean up quarantined records or records owned by another account
    if legacy_doc.get("quarantined") is True:
        logger.info("Skipping legacy cursor cleanup for quarantined record (key=%s)", legacy_key)
        await db.system_config.update_one(
            {"key": config_key, "legacy_cleanup_pending": True},
            {"$set": {"legacy_cleanup_pending": False}},
        )
        return

    raw_plain = legacy_doc.get("delta_link")
    if not isinstance(raw_plain, str) or not raw_plain.strip():
        await db.system_config.update_one(
            {"key": config_key, "legacy_cleanup_pending": True},
            {"$set": {"legacy_cleanup_pending": False}},
        )
        return

    # Only remove plaintext if the source still matches the exact migrated value
    if _sha256_hex(raw_plain.strip()) != expected_sha:
        logger.warning(
            "Preserving legacy cursor source (key=%s): plaintext value changed before cleanup.",
            legacy_key,
        )
        await db.system_config.update_one(
            {"key": config_key, "legacy_cleanup_pending": True},
            {"$set": {"legacy_cleanup_pending": False}},
        )
        return

    # Conditional removal: matches exact delta_link value, non-quarantined state,
    # and the authoritative provenance recorded at migration time.
    recorded_namespace = dest_doc.get("migrated_legacy_account_namespace")
    tenant_provenance = dest_doc.get("migrated_legacy_tenant_id")
    owner_mapping_key = dest_doc.get("migrated_legacy_owner_mapping_key")

    cleanup_filter: Dict[str, Any] = {
        "key": legacy_key,
        "quarantined": {"$ne": True},
        "delta_link": raw_plain,
    }
    has_recorded_provenance = False
    if recorded_namespace is not None:
        if (
            not isinstance(recorded_namespace, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", recorded_namespace)
            or recorded_namespace != scope
        ):
            logger.warning(
                "Preserving legacy cursor source (key=%s): recorded namespace provenance mismatch.",
                legacy_key,
            )
            await db.system_config.update_one(
                {"key": config_key, "legacy_cleanup_pending": True},
                {"$set": {"legacy_cleanup_pending": False}},
            )
            return
        cleanup_filter["account_namespace"] = recorded_namespace
        has_recorded_provenance = True

    if tenant_provenance is not None:
        if not isinstance(tenant_provenance, str) or not tenant_provenance.strip():
            await db.system_config.update_one(
                {"key": config_key, "legacy_cleanup_pending": True},
                {"$set": {"legacy_cleanup_pending": False}},
            )
            return
        cleanup_filter["tenant_id"] = tenant_provenance
        has_recorded_provenance = True

    if not has_recorded_provenance and owner_mapping_key is not None:
        if (
            owner_mapping_key == _legacy_owner_mapping_key(legacy_key)
            and await _legacy_ownership_is_verified(db, legacy_key, legacy_doc, scope)
        ):
            has_recorded_provenance = True

    if not has_recorded_provenance:
        logger.warning(
            "Preserving legacy cursor source (key=%s): recorded migration provenance is missing or invalid.",
            legacy_key,
        )
        await db.system_config.update_one(
            {"key": config_key, "legacy_cleanup_pending": True},
            {"$set": {"legacy_cleanup_pending": False}},
        )
        return

    res = await db.system_config.update_one(cleanup_filter, {"$unset": {"delta_link": ""}})
    if res.modified_count == 1:
        logger.info("Completed conditional plaintext cleanup for migrated legacy cursor (key=%s)", legacy_key)
    await db.system_config.update_one(
        {"key": config_key, "legacy_cleanup_pending": True},
        {"$set": {"legacy_cleanup_pending": False}},
    )


async def _load_delta_cursor_state(
    db,
    drive_id: Optional[str] = None,
    *,
    account_id: Optional[str] = None,
    service=None,
    verified_legacy_owner_scope: Optional[str] = None,
    simulate_crash_before_cleanup: bool = False,
) -> Tuple[Optional[str], int]:
    """Load cursor and its exact revision from one snapshot for compare-and-set.

    - If a scoped v2 checkpoint exists, decrypt and return it (and resume any
      pending restart-safe legacy plaintext cleanup).
    - Otherwise, inspect the legacy key ONLY when ownership is verified;
      ambiguous legacy cursors are quarantined and sync starts fresh at (None, 0).
    - Migration performs strict compare-and-set against observed_revision=0 so a
      concurrently created newer checkpoint is NEVER overwritten.
    """
    if db is None:
        return None, 0
    scope = _cursor_account_scope(account_id, service)
    config_key = _cursor_config_key(drive_id, scope, service)
    observed_dest = await db.system_config.find_one({"key": config_key})

    if isinstance(observed_dest, dict):
        encrypted = observed_dest.get("delta_link_enc")
        if isinstance(encrypted, str) and encrypted:
            try:
                cursor_val = decrypt_versioned_secret(encrypted)
            except SecretDecryptionError as exc:
                raise CursorDecryptionError("stored Graph cursor could not be authenticated") from exc
            # Resume any incomplete plaintext cleanup after a previous restart
            await _complete_pending_legacy_cleanup(db, config_key=config_key, dest_doc=observed_dest, scope=scope)
            return cursor_val, int(observed_dest.get("revision") or 0)

    observed_revision = int((observed_dest or {}).get("revision") or 0)

    legacy_key = _legacy_cursor_config_key(drive_id, service)
    legacy_doc = await db.system_config.find_one({"key": legacy_key})
    if not isinstance(legacy_doc, dict):
        return None, observed_revision

    # Strict ownership check — NEVER auto-claim an unscoped legacy cursor
    verified = await _legacy_ownership_is_verified(
        db,
        legacy_key,
        legacy_doc,
        scope,
        verified_legacy_owner_scope=verified_legacy_owner_scope,
    )
    if not verified:
        if not legacy_doc.get("account_namespace") and not legacy_doc.get("tenant_id"):
            await _quarantine_ambiguous_legacy_cursor(db, legacy_key)
        return None, observed_revision

    # Extract legacy cursor (encrypted or plaintext)
    encrypted_legacy = legacy_doc.get("delta_link_enc")
    legacy_plain = legacy_doc.get("delta_link")
    is_plaintext = False
    if isinstance(encrypted_legacy, str) and encrypted_legacy:
        try:
            migrated_cursor = decrypt_versioned_secret(encrypted_legacy)
        except SecretDecryptionError as exc:
            raise CursorDecryptionError("stored Graph cursor could not be authenticated") from exc
    elif isinstance(legacy_plain, str) and legacy_plain.strip():
        migrated_cursor = legacy_plain.strip()
        is_plaintext = True
    else:
        return None, observed_revision

    # Strict CAS migration against the exact pre-migration observed_revision (0).
    # Never reread a newer revision and overwrite a checkpoint created concurrently.
    extra_fields: Dict[str, Any] = {}
    if is_plaintext:
        extra_fields = {
            "migrated_legacy_key": legacy_key,
            "migrated_legacy_sha256": _sha256_hex(migrated_cursor),
            "legacy_cleanup_pending": True,
        }
    source_tenant = legacy_doc.get("tenant_id")
    if isinstance(source_tenant, str) and source_tenant.strip():
        extra_fields["migrated_legacy_tenant_id"] = source_tenant
    source_scope = legacy_doc.get("account_namespace")
    if isinstance(source_scope, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", source_scope):
        extra_fields["migrated_legacy_account_namespace"] = source_scope
    if legacy_doc.get("tenant_id") is None and source_scope is None:
        extra_fields["migrated_legacy_owner_mapping_key"] = _legacy_owner_mapping_key(legacy_key)

    saved = await save_delta_cursor(
        db,
        migrated_cursor,
        drive_id=drive_id,
        account_id=scope,
        service=service,
        changes_count=int(legacy_doc.get("last_changes_count") or 0),
        events_ingested=int(legacy_doc.get("last_events_ingested") or 0),
        expected_revision=observed_revision,
        extra_fields=extra_fields,
    )
    if not saved:
        # Another writer created or updated the scoped checkpoint concurrently.
        # Preserve the newer checkpoint and raise a clean conflict without touching legacy.
        raise CursorRevisionConflictError("Graph cursor migration lost a concurrent update")

    scoped = await db.system_config.find_one({"key": config_key})
    if is_plaintext and not simulate_crash_before_cleanup and isinstance(scoped, dict):
        await _complete_pending_legacy_cleanup(db, config_key=config_key, dest_doc=scoped, scope=scope)
    return migrated_cursor, int((scoped or {}).get("revision") or 1)


async def load_delta_cursor(
    db,
    drive_id: Optional[str] = None,
    *,
    account_id: Optional[str] = None,
    service=None,
    verified_legacy_owner_scope: Optional[str] = None,
) -> Optional[str]:
    """Load and decrypt cursor; immutable account scope is mandatory and never defaulted."""
    cursor, _ = await _load_delta_cursor_state(
        db,
        drive_id,
        account_id=account_id,
        service=service,
        verified_legacy_owner_scope=verified_legacy_owner_scope,
    )
    return cursor


async def save_delta_cursor(
    db,
    delta_link: str,
    *,
    drive_id: Optional[str] = None,
    changes_count: int = 0,
    events_ingested: int = 0,
    account_id: Optional[str] = None,
    service=None,
    expected_revision: Optional[int] = None,
    extra_fields: Optional[Dict[str, Any]] = None,
) -> bool:
    """Encrypt and persist a Microsoft Graph deltaLink with strict compare-and-set."""
    if db is None or not delta_link:
        return False
    scope = _cursor_account_scope(account_id, service)
    config_key = _cursor_config_key(drive_id, scope, service)
    now = datetime.now(timezone.utc)
    existing = await db.system_config.find_one({"key": config_key})
    current_revision = int((existing or {}).get("revision") or 0)
    expected = current_revision if expected_revision is None else expected_revision
    next_revision = expected + 1

    fields: Dict[str, Any] = {
        "account_namespace": scope,
        "delta_link_enc": encrypt_versioned_secret(delta_link),
        "updated_at": now,
        "last_changes_count": changes_count,
        "last_events_ingested": events_ingested,
        "revision": next_revision,
    }
    if extra_fields:
        fields.update(extra_fields)

    if existing is None:
        if expected != 0:
            return False
        try:
            await db.system_config.insert_one({"key": config_key, **fields})
            return True
        except DuplicateKeyError:
            return False

    # Reject stale expected_revision=0 when destination already has a revision >= 1
    if expected == 0 and "revision" in existing:
        return False

    filt = (
        {"key": config_key, "revision": expected}
        if "revision" in existing
        else {"key": config_key, "revision": {"$exists": False}}
    )
    result = await db.system_config.update_one(filt, {"$set": fields})
    return result.modified_count == 1


async def _is_historical_same_account_duplicate(
    db,
    *,
    legacy_event_id: str,
    account_scope: str,
    resolved_drive: Optional[str],
    tenant_id: Optional[str],
) -> bool:
    """Check whether a pre-Phase-2C unscoped event already represents this exact account's event.

    Historical events WITHOUT trustworthy account provenance are NEVER assumed to
    belong to the current account and are never modified.
    """
    historical = await db.events.find_one({"event_id": legacy_event_id})
    if not isinstance(historical, dict):
        return False
    meta = historical.get("metadata") or {}
    hist_drive = str(meta.get("drive_id") or "").strip()
    if resolved_drive and meta.get("account_namespace") == account_scope and hist_drive == resolved_drive:
        return True
    hist_tenant = str(meta.get("tenant_id") or "").strip()
    if (hist_tenant and tenant_id and hist_tenant.lower() == tenant_id.lower()
            and resolved_drive and hist_drive == resolved_drive):
        return True
    return False


async def sync_drive_delta(
    db,
    *,
    drive_id: Optional[str] = None,
    site_id: Optional[str] = None,
    service=None,
    triggered_by: str = "graph_delta_scheduler",
    actor_role: str = "SERVICE",
    client_ip: Optional[str] = None,
    verified_legacy_owner_scope: Optional[str] = None,
    worker_id: Optional[str] = None,
    lease_ttl_seconds: float = DEFAULT_GRAPH_LEASE_TTL_SECONDS,
    lease_now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Run one lease-coordinated, fenced Microsoft Graph delta sync for a single drive.

    - Fails closed when immutable Microsoft account identity is unavailable.
    - Acquires a distributed atomic lease per ``(microsoft_graph, account_scope, drive)``
      target before calling Graph or mutating checkpoints.
    - Renews the lease while work is in progress and releases only its own lease.
    - Commits durable collector status and encrypted cursor checkpoints atomically
      with the active lease generation only after event persistence succeeds.
    - Preserves Phase 2C cursor migration, historical deduplication, and EventModel
      compatibility (marking events as ``delta_metadata_state_change``, never
      download or view audit proofs).
    """
    svc = service or onedrive_service
    if db is None:
        raise RuntimeError("Database not connected")

    # 1. Resolve immutable account identity and delegated drive BEFORE lease acquisition
    account_scope = _resolve_immutable_account_scope(svc)
    is_delegated = getattr(svc, "is_delegated_mode", lambda: False)()
    namespace_version = int(getattr(svc, "_account_namespace_version", 2) or 0)
    resolved_drive = (drive_id or getattr(svc, "drive_id", "") or "").strip() or None

    if is_delegated and (not account_scope or namespace_version < 2 or not resolved_drive):
        if not account_scope or namespace_version < 2:
            # Never reuse Phase 2B namespaces derived from mutable email/UPN values.
            account_scope = None
        if getattr(svc, "is_oauth_connected", lambda: False)():
            access_token = await asyncio.to_thread(svc.get_access_token)
            await asyncio.to_thread(svc._discover_personal_drive, access_token)
            discovered_scope = _resolve_immutable_account_scope(svc)
            if account_scope and discovered_scope and discovered_scope != account_scope:
                logger.warning(
                    "Microsoft Graph delegated account identity changed during drive discovery; aborting."
                )
                raise CursorRevisionConflictError(
                    "Microsoft Graph account identity changed during drive discovery"
                )
            account_scope = discovered_scope
            if account_scope:
                await svc.sync_token_state_to_db(db)
            resolved_drive = (drive_id or getattr(svc, "drive_id", "") or "").strip() or None

    if not account_scope:
        logger.warning(
            "Graph delta sync failed closed: immutable Microsoft account identity is unavailable "
            "(delegated=%s)",
            is_delegated,
        )
        raise MissingImmutableAccountIdentityError(
            "Cannot run Microsoft Graph delta sync without an immutable tenant_id or Graph user id"
        )

    if is_delegated and getattr(svc, "is_oauth_connected", lambda: False)() and not resolved_drive:
        logger.warning(
            "Graph delta sync failed closed: delegated drive identifier could not be resolved "
            "before lease acquisition"
        )
        raise RuntimeError(
            "Cannot run delegated Microsoft Graph delta sync without a resolved drive identifier"
        )

    resource_scope = resolved_drive or "default"
    lease_target = CollectorLeaseTarget(
        provider="microsoft_graph",
        account_namespace=account_scope,
        resource_scope=resource_scope,
    )
    owner_id = worker_id or _process_worker_id

    # 2. Acquire distributed atomic lease for this exact target
    acq = await acquire_lease(
        db,
        lease_target,
        owner_id,
        ttl_seconds=lease_ttl_seconds,
        now=lease_now,
    )
    if not acq.acquired or acq.lease is None:
        raise CollectorLeaseConflictError(acq.reason, acq.error_category)

    lease_holder: List[CollectorLease] = [acq.lease]
    renewal_stop = asyncio.Event()
    lease_lost = asyncio.Event()
    renewal_task: Optional[asyncio.Task] = None
    if lease_now is None:
        renewal_task = asyncio.create_task(
            _lease_renewal_loop(db, lease_holder, lease_ttl_seconds, renewal_stop, lease_lost)
        )

    attempt_ts = lease_now or datetime.now(timezone.utc)
    if attempt_ts.tzinfo is None:
        attempt_ts = attempt_ts.replace(tzinfo=timezone.utc)

    state_meta = await inspect_lease(db, lease_target)
    state_revision = int((state_meta or {}).get("revision") or 0)

    try:
        # Record collection attempt atomically under the active lease
        attempt_res = await commit_fenced_collector_state_for_namespace(
            db,
            lease_holder[0],
            CollectorStateUpdate(
                status="running",
                last_attempted_collection=attempt_ts,
            ),
            expected_revision=state_revision,
            now=lease_now,
        )
        if not attempt_res.committed or attempt_res.revision is None:
            raise CursorRevisionConflictError(
                f"collector lease lost before sync attempt ({attempt_res.reason})"
            )
        state_revision = attempt_res.revision

        # 3. Load cursor: prefer co-located fenced checkpoint; fall back to Phase 2C cursor/migration
        try:
            fenced_cursor = await get_cursor_checkpoint_by_key(db, lease_holder[0].key)
        except CollectorStateDecryptionError as exc:
            raise CursorDecryptionError("stored Graph cursor could not be authenticated") from exc

        cursor_revision = 0
        if fenced_cursor is not None:
            delta_link: Optional[str] = fenced_cursor
            if resolved_drive:
                v2_doc = await db.system_config.find_one(
                    {"key": _cursor_config_key(resolved_drive, account_scope, svc)}
                )
                cursor_revision = int((v2_doc or {}).get("revision") or 0)
        elif resolved_drive:
            delta_link, cursor_revision = await _load_delta_cursor_state(
                db,
                drive_id=resolved_drive,
                account_id=account_scope,
                service=svc,
                verified_legacy_owner_scope=verified_legacy_owner_scope,
            )
        else:
            delta_link, cursor_revision = None, 0

        # Preserve single-arg signature compatibility for primary drive calls. If
        # token refresh failed and revoked the in-memory session, persist revocation
        # before propagating the error so stale credentials cannot rehydrate later.
        if hasattr(svc, "_set_delta_resynced"):
            svc._set_delta_resynced(resolved_drive, False)
        try:
            if drive_id:
                changes, next_delta_link = await asyncio.to_thread(
                    svc.get_delta_events, delta_link, 500, drive_id
                )
            else:
                changes, next_delta_link = await asyncio.to_thread(
                    svc.get_delta_events, delta_link
                )
        except Exception:
            await svc.sync_token_state_to_db(db)
            raise

        await svc.sync_token_state_to_db(db)
        resynced = (
            bool(svc.consume_delta_resynced(resolved_drive))
            if hasattr(svc, "consume_delta_resynced")
            else False
        )

        # Re-verify immutable account scope after any token refresh during get_delta_events
        refreshed_scope = _resolve_immutable_account_scope(svc)
        if not refreshed_scope:
            raise MissingImmutableAccountIdentityError(
                "Immutable Microsoft account identity became unavailable after token refresh"
            )
        if refreshed_scope != account_scope:
            logger.warning("Microsoft Graph account identity changed during sync; aborting cursor/event write.")
            raise CursorRevisionConflictError("Microsoft Graph account identity changed during synchronization")

        resolved_drive = (
            drive_id
            or getattr(svc, "drive_id", "")
            or next((c.get("file_record", {}).get("drive_id") for c in changes if c.get("file_record", {}).get("drive_id")), "")
            or ""
        ).strip() or None

        active_records = [c["file_record"] for c in changes if not c.get("deleted")]
        deleted_ids = [c["file_id"] for c in changes if c.get("deleted")]

        if active_records:
            await persist_files(active_records)
            vector_items = [
                (rec["id"], {**rec, "mime_type": rec.get("mimeType") or ""})
                for rec in active_records
                if rec.get("id")
            ]
            if vector_items:
                await asyncio.to_thread(vector_service.index_files_batch, vector_items)

        for del_id in deleted_ids:
            await db.files.update_one(
                {"file_id": del_id, "source": "onedrive"},
                {"$set": {"available": False}},
            )
            await asyncio.to_thread(vector_service.delete_file, del_id)

        from app.services.risk_pipeline import evaluate_persisted_endpoint_event

        ingested_events = 0
        duplicates = 0
        risk_evaluated = 0
        latest_event_occurred: Optional[datetime] = None
        org_tenant_id = (
            None
            if getattr(svc, "is_delegated_mode", lambda: False)()
            else (str(getattr(svc, "tenant_id", "") or "").strip() or None)
        )

        for change in changes:
            rec = change["file_record"]
            raw_action = str(change.get("action") or "MODIFY").upper()
            try:
                action_enum = ActionEnum(raw_action)
            except ValueError:
                action_enum = ActionEnum.MODIFY
            if action_enum not in ALLOWED_DELTA_ACTIONS:
                action_enum = ActionEnum.MODIFY

            actor_email = (change.get("actor_email") or "").strip().lower()
            resolved_user_id: Optional[str] = None
            identity_verified = False
            identity_status = "UNVERIFIED"
            identity_reason = "missing_graph_actor"

            resolved_provider = resolve_graph_item_provider(
                rec, site_id=site_id, drive_type=getattr(svc, "_drive_type", None)
            )
            actor_id = change.get("actor_id")
            if isinstance(actor_id, str) and 0 < len(actor_id) <= 128:
                resolved_user_id = await resolve_provider_identity(
                    db, provider=resolved_provider, account_namespace_value=account_scope,
                    provider_actor_id=actor_id,
                )
                identity_reason = "unmapped_graph_actor"
                if resolved_user_id:
                    identity_verified = True
                    identity_status = "VERIFIED"
                    identity_reason = "explicit_provider_mapping"
            elif actor_email:
                identity_reason = "graph_actor_id_unavailable"

            ts = change.get("timestamp") or datetime.now(timezone.utc)
            if isinstance(ts, datetime) and ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if isinstance(ts, datetime) and (latest_event_occurred is None or ts > latest_event_occurred):
                latest_event_occurred = ts

            item_drive_id = (rec.get("drive_id") or resolved_drive or "").strip() or None
            legacy_ev_id = _legacy_graph_event_id(change["provider_file_id"], action_enum, ts)
            if await _is_historical_same_account_duplicate(
                db,
                legacy_event_id=legacy_ev_id,
                account_scope=account_scope,
                resolved_drive=item_drive_id,
                tenant_id=rec.get("tenant_id") or org_tenant_id,
            ):
                duplicates += 1
                continue

            event_id = build_graph_event_id(
                account_scope=account_scope,
                provider_file_id=change["provider_file_id"],
                action=action_enum,
                timestamp=ts,
                drive_id=item_drive_id,
            )
            metadata: Dict[str, Any] = {
                "account_namespace": account_scope,
                "tenant_id": rec.get("tenant_id"),
                "site_id": rec.get("site_id") or site_id,
                "drive_id": item_drive_id,
                "container_id": rec.get("container_id"),
                "parent_id": rec.get("parent_id"),
                "parent_path": rec.get("parent_path"),
                "shared": bool(change.get("shared")),
                "deleted": bool(change.get("deleted")),
                "identity_verified": identity_verified,
                "identity_status": identity_status,
                "identity_reason": identity_reason,
                "actor_id": actor_id if isinstance(actor_id, str) and 0 < len(actor_id) <= 128 else None,
                "microsoft_actor_display_name": safe_jira_display_name(change.get("actor_display_name")) if actor_id else None,
                "event_origin": "delta_metadata_state_change",
                "collection_method": "delta_polling",
            }
            metadata = {k: v for k, v in metadata.items() if v is not None}

            event = EventModel(
                event_id=event_id,
                event_type=f"{resolved_provider}.delta_{action_enum.value.lower()}",
                user_id=resolved_user_id,
                source="provider_api",
                saas_app=resolved_provider,
                action=action_enum,
                resource_id=sanitize_event_field(change["file_id"], "resource_id"),
                resource_name=sanitize_event_field(
                    str(rec.get("name") or "")[:256] or None, "resource_name"
                ),
                timestamp=ts,
                metadata=metadata,
            )
            inserted = await log_event(event)
            if inserted:
                ingested_events += 1
                if resolved_user_id:
                    ev_doc = await db.events.find_one({"event_id": event_id})
                    if ev_doc:
                        await evaluate_persisted_endpoint_event(db, ev_doc)
                        risk_evaluated += 1
            else:
                duplicates += 1

        if lease_lost.is_set():
            raise CursorRevisionConflictError("collector lease expired during synchronization")

        finish_ts = lease_now or datetime.now(timezone.utc)
        if finish_ts.tzinfo is None:
            finish_ts = finish_ts.replace(tzinfo=timezone.utc)

        if next_delta_link and not resolved_drive:
            raise ValueError("stable Graph drive identifier is required to persist cursor")

        # 4. Atomically commit encrypted checkpoint + durable state under the active lease
        commit_update = CollectorStateUpdate(
            status="healthy",
            last_attempted_collection=attempt_ts,
            last_successful_collection=finish_ts,
            last_event_occurred=latest_event_occurred,
            last_event_received=finish_ts if latest_event_occurred is not None else None,
            last_error_category=None,
            resync_status="resync_completed" if resynced else "none",
            last_resync_at=finish_ts if resynced else None,
        )
        commit_res = await commit_fenced_collector_state_for_namespace(
            db,
            lease_holder[0],
            commit_update,
            expected_revision=state_revision,
            cursor_checkpoint=next_delta_link or None,
            reset_retry_count=True,
            now=lease_now,
        )
        if not commit_res.committed or commit_res.revision is None:
            raise CursorRevisionConflictError(
                f"fenced checkpoint commit rejected ({commit_res.reason})"
            )
        state_revision = commit_res.revision

        # Best-effort mirror to Phase 2C scoped cursor key after authoritative fenced commit.
        # Mirror failures never invalidate the committed authoritative checkpoint or healthy state.
        mirror_synced = True
        if next_delta_link and resolved_drive:
            try:
                saved = await save_delta_cursor(
                    db,
                    next_delta_link,
                    drive_id=resolved_drive,
                    changes_count=len(changes),
                    events_ingested=ingested_events,
                    account_id=account_scope,
                    service=svc,
                    expected_revision=cursor_revision,
                )
                if not saved:
                    mirror_synced = False
                    logger.warning(
                        "Compatibility cursor mirror skipped (revision_conflict) after authoritative "
                        "fenced checkpoint commit; mirror will self-heal on next sync."
                    )
            except Exception as mirror_exc:
                mirror_synced = False
                logger.warning(
                    "Compatibility cursor mirror failed safely (%s) after authoritative "
                    "fenced checkpoint commit; mirror will self-heal on next sync.",
                    _safe_error_category(mirror_exc),
                )

        await record_audit(
            db,
            triggered_by,
            actor_role,
            "onedrive.events.ingested",
            "onedrive_drive",
            resolved_drive,
            "success",
            metadata={
                "changes_count": len(changes),
                "events_ingested": ingested_events,
                "duplicates": duplicates,
                "risk_evaluated": risk_evaluated,
                "resynced": resynced,
                "fencing_token": lease_holder[0].fencing_token,
                "cursor_mirror_synced": mirror_synced,
            },
            client_ip=client_ip,
        )

        return {
            "changes": len(changes),
            "events_ingested": ingested_events,
            "duplicates": duplicates,
            "deleted_files": len(deleted_ids),
            "risk_evaluated": risk_evaluated,
            "delta_cursor_saved": bool(next_delta_link),
            "cursor_mirror_synced": mirror_synced,
            "resynced": resynced,
            "fencing_token": lease_holder[0].fencing_token,
            "active_file_ids": [r["id"] for r in active_records if r.get("id")],
        }
    except asyncio.CancelledError:
        logger.info("Graph delta sync cancelled for target; checkpoint was not advanced.")
        raise
    except Exception as exc:
        if not lease_lost.is_set() and not isinstance(exc, (CursorRevisionConflictError, CollectorLeaseConflictError)):
            err_cat = _safe_error_category(exc)
            err_str = str(exc).lower()
            is_resync_err = "410" in err_str or "resync" in err_str
            try:
                await commit_fenced_collector_state_for_namespace(
                    db,
                    lease_holder[0],
                    CollectorStateUpdate(
                        status="error",
                        last_attempted_collection=attempt_ts,
                        last_error_category=err_cat,
                        resync_status="resync_required" if is_resync_err else None,
                    ),
                    expected_revision=state_revision,
                    retry_increment=1,
                    now=lease_now,
                )
            except Exception:
                logger.warning("Failed to record durable failure state for Graph collector: %s", err_cat)
        raise
    finally:
        renewal_stop.set()
        if renewal_task is not None:
            renewal_task.cancel()
            try:
                await renewal_task
            except asyncio.CancelledError:
                pass
        await release_lease(db, lease_holder[0], now=lease_now)


async def run_graph_delta_sync_cycle(
    db=None,
    *,
    service=None,
    worker_id: Optional[str] = None,
    stop_event: Optional[asyncio.Event] = None,
    lease_ttl_seconds: float = DEFAULT_GRAPH_LEASE_TTL_SECONDS,
) -> Dict[str, Any]:
    """Execute one non-overlapping, lease-coordinated delta sync cycle across configured drives."""
    svc = service or onedrive_service
    if _sync_lock.locked():
        return {"status": "skipped_in_progress", "drives_synced": 0}

    if stop_event is not None and stop_event.is_set():
        return {"status": "skipped_shutting_down", "drives_synced": 0}

    if not svc.is_configured():
        return {"status": "skipped_not_configured", "drives_synced": 0}

    target_db = db if db is not None else get_database()
    if target_db is None:
        return {"status": "skipped_no_database", "drives_synced": 0}

    cycle_worker_id = worker_id or _process_worker_id

    async with _sync_lock:
        drives_synced = 0
        drives_skipped_locked = 0
        total_changes = 0
        total_ingested = 0
        errors: List[str] = []

        # 1. Primary configured drive (delegated personal OneDrive or configured drive_id)
        primary_drive_id = svc.drive_id or None
        if stop_event is None or not stop_event.is_set():
            try:
                res = await sync_drive_delta(
                    target_db,
                    drive_id=None,
                    site_id=None,
                    service=svc,
                    worker_id=cycle_worker_id,
                    lease_ttl_seconds=lease_ttl_seconds,
                )
                drives_synced += 1
                total_changes += res["changes"]
                total_ingested += res["events_ingested"]
            except CollectorLeaseConflictError as exc:
                if exc.reason == "held_by_other":
                    drives_skipped_locked += 1
                    logger.info("Scheduled Graph delta sync skipped primary drive: lease held by another worker")
                else:
                    errors.append(f"primary:lease_{exc.reason}")
                    logger.warning("Scheduled Graph delta sync lease error for primary drive: %s", exc.reason)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                err_name = type(exc).__name__
                errors.append(f"primary:{err_name}")
                logger.warning("Scheduled Graph delta sync failed for primary drive: %s", err_name)

        # 2. Optional SharePoint site drives (only when ONEDRIVE_SITE_ID is configured;
        # gracefully skipped if account lacks SharePoint site permissions)
        if getattr(svc, "site_id", "") and (stop_event is None or not stop_event.is_set()):
            try:
                site_drives = await asyncio.to_thread(svc.list_site_drives)
            except Exception as exc:
                err_name = type(exc).__name__
                errors.append(f"site_discovery:{err_name}")
                logger.warning("SharePoint site drive discovery skipped: %s", err_name)
                site_drives = []

            for entry in site_drives:
                if stop_event is not None and stop_event.is_set():
                    break
                sp_drive_id = entry.get("drive_id")
                if not sp_drive_id or sp_drive_id == primary_drive_id:
                    continue
                try:
                    res = await sync_drive_delta(
                        target_db,
                        drive_id=sp_drive_id,
                        site_id=entry.get("site_id") or svc.site_id,
                        service=svc,
                        worker_id=cycle_worker_id,
                        lease_ttl_seconds=lease_ttl_seconds,
                    )
                    drives_synced += 1
                    total_changes += res["changes"]
                    total_ingested += res["events_ingested"]
                except CollectorLeaseConflictError as exc:
                    if exc.reason == "held_by_other":
                        drives_skipped_locked += 1
                        logger.info("Scheduled Graph delta sync skipped SharePoint drive: lease held by another worker")
                    else:
                        errors.append(f"drive:lease_{exc.reason}")
                        logger.warning("Scheduled Graph delta sync lease error for SharePoint drive: %s", exc.reason)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    err_name = type(exc).__name__
                    errors.append(f"drive:{err_name}")
                    logger.warning("Scheduled Graph delta sync failed for SharePoint drive: %s", err_name)

        now = datetime.now(timezone.utc)
        _scheduler_state["last_cycle_at"] = now
        _scheduler_state["cycles_completed"] = int(_scheduler_state.get("cycles_completed", 0)) + 1
        _scheduler_state["drives_skipped_locked"] = drives_skipped_locked
        if errors and drives_synced == 0:
            _scheduler_state["last_cycle_status"] = "error"
            _scheduler_state["last_error"] = "; ".join(errors[:3])
            _scheduler_state["consecutive_failures"] = int(_scheduler_state.get("consecutive_failures", 0)) + 1
        elif drives_synced == 0 and drives_skipped_locked > 0 and not errors:
            _scheduler_state["last_cycle_status"] = "skipped_locked"
            _scheduler_state["last_error"] = None
        else:
            _scheduler_state["last_cycle_status"] = "ok" if not errors else "partial"
            _scheduler_state["last_error"] = "; ".join(errors[:3]) if errors else None
            _scheduler_state["consecutive_failures"] = 0

        return {
            "status": _scheduler_state["last_cycle_status"],
            "drives_synced": drives_synced,
            "drives_skipped_locked": drives_skipped_locked,
            "changes": total_changes,
            "events_ingested": total_ingested,
            "errors": errors,
        }


def _compute_cycle_wait_seconds(interval_seconds: int, consecutive_failures: int) -> float:
    base_interval = float(max(30, int(interval_seconds)))
    if consecutive_failures <= 0:
        return base_interval
    backoff = min(base_interval, 5.0 * (2 ** min(consecutive_failures - 1, 5)))
    jittered = backoff * random.uniform(0.85, 1.15)
    return min(base_interval, max(1.0, jittered))


async def periodic_graph_delta_scheduler(
    interval_seconds: int = 300,
    stop_event: Optional[asyncio.Event] = None,
    service=None,
    db=None,
    worker_id: Optional[str] = None,
    lease_ttl_seconds: float = DEFAULT_GRAPH_LEASE_TTL_SECONDS,
) -> None:
    """Gracefully run Microsoft Graph delta sync on a fixed interval until stop_event is set."""
    wait_seconds = max(30, int(interval_seconds))
    sched_worker_id = worker_id or generate_worker_id("graph_collector")
    _scheduler_state["running"] = True
    logger.info("Microsoft Graph delta scheduler started (interval=%ds)", wait_seconds)
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            cycle_status = "ok"
            try:
                summary = await run_graph_delta_sync_cycle(
                    db=db,
                    service=service,
                    worker_id=sched_worker_id,
                    stop_event=stop_event,
                    lease_ttl_seconds=lease_ttl_seconds,
                )
                cycle_status = str(summary.get("status") or "ok")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                cycle_status = "error"
                _scheduler_state["consecutive_failures"] = int(_scheduler_state.get("consecutive_failures", 0)) + 1
                logger.warning("Microsoft Graph delta scheduler cycle error: %s", type(exc).__name__)

            sleep_for = (
                _compute_cycle_wait_seconds(wait_seconds, int(_scheduler_state.get("consecutive_failures", 0)))
                if cycle_status == "error"
                else float(wait_seconds)
            )
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=sleep_for)
                    break
                except asyncio.TimeoutError:
                    continue
            else:
                await asyncio.sleep(sleep_for)
    except asyncio.CancelledError:
        logger.info("Microsoft Graph delta scheduler cancelled")
        raise
    finally:
        _scheduler_state["running"] = False
        logger.info("Microsoft Graph delta scheduler stopped")


async def get_graph_collector_health(db) -> Dict[str, Any]:
    """Return strictly non-secret durable health for Microsoft Graph collector targets."""
    scheduler = get_graph_delta_scheduler_status()
    targets: List[Dict[str, Any]] = []
    if db is not None:
        now = datetime.now(timezone.utc)
        try:
            cursor = db.system_config.find(
                {"record_type": LEASE_RECORD_TYPE, "provider": "microsoft_graph"}
            )
            docs = await cursor.to_list(length=100)
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                raw_state = doc.get("state") or "unknown"
                expires_at = doc.get("expires_at")
                if raw_state == LEASE_STATE_ACTIVE and isinstance(expires_at, datetime):
                    exp_utc = expires_at.replace(tzinfo=timezone.utc) if expires_at.tzinfo is None else expires_at.astimezone(timezone.utc)
                    lease_state = "expired" if exp_utc <= now else "active"
                else:
                    lease_state = raw_state
                key = str(doc.get("key") or "")
                targets.append({
                    "target_id": key[:28] if key else "unknown",
                    "status": doc.get("status") or "idle",
                    "lease_state": lease_state,
                    "fencing_token": doc.get("fencing_token"),
                    "revision": int(doc.get("revision") or 0),
                    "retry_count": int(doc.get("retry_count") or 0),
                    "collection_lag_seconds": doc.get("collection_lag_seconds"),
                    "resync_status": doc.get("resync_status") or "none",
                    "last_resync_at": doc.get("last_resync_at"),
                    "last_attempted_collection": doc.get("last_attempted_collection"),
                    "last_successful_collection": doc.get("last_successful_collection"),
                    "last_event_occurred": doc.get("last_event_occurred"),
                    "last_event_received": doc.get("last_event_received"),
                    "last_error_category": doc.get("last_error_category"),
                    "cursor_checkpoint_reference": doc.get("cursor_checkpoint_reference"),
                })
        except Exception as exc:
            logger.warning("Could not read durable Graph collector health: %s", type(exc).__name__)
    return {
        "scheduler": scheduler,
        "targets": targets,
    }
