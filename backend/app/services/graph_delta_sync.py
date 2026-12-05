"""Automated Microsoft Graph Delta Synchronization & Background Scheduler.

Periodically polls configured OneDrive and SharePoint drives using Microsoft
Graph ``/root/delta`` links, encrypts persisted delta cursors at rest, prevents
overlapping runs, and normalizes detected file changes into canonical
``EventModel`` records with ``source="provider_api"``.

Security & privacy invariants:
- Delta links (which carry sensitive opaque tokens) are encrypted at rest via
  ``encrypt_oauth_secret`` and are NEVER logged or returned in API responses.
- Never fabricates an actor or claims a delta change proves a file download/view.
- Never stores raw file contents.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Optional

from app.core.security import decrypt_oauth_secret, encrypt_oauth_secret
from app.database.mongodb import get_database
from app.metadata.vector import vector_service
from app.models.event import ActionEnum, EventModel
from app.services.audit import record_audit
from app.services.monitoring import log_event, persist_files
from app.services.onedrive import onedrive_service
from app.services.providers import resolve_microsoft_provider

logger = logging.getLogger(__name__)

# Allowed actions for Graph delta state changes (never DOWNLOAD or ACCESS)
ALLOWED_DELTA_ACTIONS = {
    ActionEnum.UPLOAD,
    ActionEnum.MODIFY,
    ActionEnum.DELETE,
    ActionEnum.PERMISSION_CHANGE,
}

_sync_lock = asyncio.Lock()
_scheduler_state: Dict[str, Any] = {
    "running": False,
    "last_cycle_at": None,
    "last_cycle_status": None,
    "last_error": None,
    "cycles_completed": 0,
}


def get_graph_delta_scheduler_status() -> Dict[str, Any]:
    """Return non-secret runtime status of the Graph delta sync scheduler."""
    return dict(_scheduler_state)


def _cursor_config_key(drive_id: Optional[str] = None) -> str:
    resolved = (drive_id or onedrive_service.drive_id or "default").strip() or "default"
    return f"onedrive_delta_{resolved}"


async def load_delta_cursor(db, drive_id: Optional[str] = None) -> Optional[str]:
    """Load and decrypt the stored Microsoft Graph deltaLink for a drive."""
    if db is None:
        return None
    config_key = _cursor_config_key(drive_id)
    doc = await db.system_config.find_one({"key": config_key})
    if not isinstance(doc, dict):
        return None
    encrypted = doc.get("delta_link_enc")
    if isinstance(encrypted, str) and encrypted:
        return decrypt_oauth_secret(encrypted)
    # Backward-compatible read of legacy plaintext cursor (upgraded on next save)
    legacy = doc.get("delta_link")
    if isinstance(legacy, str) and legacy.strip():
        return legacy.strip()
    return None


async def save_delta_cursor(
    db,
    delta_link: str,
    *,
    drive_id: Optional[str] = None,
    changes_count: int = 0,
    events_ingested: int = 0,
) -> None:
    """Encrypt and persist a Microsoft Graph deltaLink without storing plaintext."""
    if db is None or not delta_link:
        return
    config_key = _cursor_config_key(drive_id)
    now = datetime.now(timezone.utc)
    await db.system_config.update_one(
        {"key": config_key},
        {
            "$set": {
                "key": config_key,
                "delta_link_enc": encrypt_oauth_secret(delta_link),
                "updated_at": now,
                "last_changes_count": changes_count,
                "last_events_ingested": events_ingested,
            },
            "$unset": {"delta_link": ""},
        },
        upsert=True,
    )


async def sync_drive_delta(
    db,
    *,
    drive_id: Optional[str] = None,
    site_id: Optional[str] = None,
    service=None,
    triggered_by: str = "graph_delta_scheduler",
    actor_role: str = "SERVICE",
    client_ip: Optional[str] = None,
) -> Dict[str, Any]:
    """Run one incremental Microsoft Graph delta sync for a single drive."""
    svc = service or onedrive_service
    if db is None:
        raise RuntimeError("Database not connected")

    delta_link = await load_delta_cursor(db, drive_id=drive_id)

    # Preserve single-arg signature compatibility for primary drive calls
    if drive_id:
        changes, next_delta_link = await asyncio.to_thread(
            svc.get_delta_events, delta_link, 500, drive_id
        )
    else:
        changes, next_delta_link = await asyncio.to_thread(
            svc.get_delta_events, delta_link
        )

    await svc.sync_token_state_to_db(db)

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

        # Strict identity rule: only bind user_id when actor_email explicitly
        # matches a registered user in db.users. Never fabricate an actor.
        if actor_email:
            identity_reason = "unmapped_graph_actor"
            user_doc = await db.users.find_one({"email": actor_email})
            if user_doc and user_doc.get("user_id"):
                resolved_user_id = str(user_doc["user_id"])
                identity_verified = True
                identity_status = "VERIFIED"
                identity_reason = "verified_graph_delta_actor"

        resolved_provider = resolve_microsoft_provider(
            site_id=rec.get("site_id") or site_id,
            web_url=rec.get("webUrl"),
        )

        ts = change.get("timestamp") or datetime.now(timezone.utc)
        if isinstance(ts, datetime) and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        event_id = f"msgraph_{change['provider_file_id']}_{action_enum.value.lower()}_{int(ts.timestamp())}"
        metadata: Dict[str, Any] = {
            "tenant_id": rec.get("tenant_id"),
            "site_id": rec.get("site_id") or site_id,
            "drive_id": rec.get("drive_id") or drive_id,
            "container_id": rec.get("container_id"),
            "parent_id": rec.get("parent_id"),
            "parent_path": rec.get("parent_path"),
            "shared": bool(change.get("shared")),
            "deleted": bool(change.get("deleted")),
            "identity_verified": identity_verified,
            "identity_status": identity_status,
            "identity_reason": identity_reason,
        }
        metadata = {k: v for k, v in metadata.items() if v is not None}

        event = EventModel(
            event_id=event_id,
            event_type=f"{resolved_provider}.delta_{action_enum.value.lower()}",
            user_id=resolved_user_id,
            source="provider_api",
            saas_app=resolved_provider,
            action=action_enum,
            resource_id=change["file_id"],
            resource_name=str(rec.get("name") or "")[:256] or None,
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

    if next_delta_link:
        await save_delta_cursor(
            db,
            next_delta_link,
            drive_id=drive_id,
            changes_count=len(changes),
            events_ingested=ingested_events,
        )

    await record_audit(
        db,
        triggered_by,
        actor_role,
        "onedrive.events.ingested",
        "onedrive_drive",
        drive_id or svc.drive_id or None,
        "success",
        metadata={
            "changes_count": len(changes),
            "events_ingested": ingested_events,
            "duplicates": duplicates,
            "risk_evaluated": risk_evaluated,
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
        "active_file_ids": [r["id"] for r in active_records if r.get("id")],
    }


async def run_graph_delta_sync_cycle(
    db=None,
    *,
    service=None,
) -> Dict[str, Any]:
    """Execute one non-overlapping delta sync cycle across configured OneDrive & SharePoint drives."""
    svc = service or onedrive_service
    if _sync_lock.locked():
        return {"status": "skipped_in_progress", "drives_synced": 0}

    if not svc.is_configured():
        return {"status": "skipped_not_configured", "drives_synced": 0}

    target_db = db if db is not None else get_database()
    if target_db is None:
        return {"status": "skipped_no_database", "drives_synced": 0}

    async with _sync_lock:
        drives_synced = 0
        total_changes = 0
        total_ingested = 0
        errors: List[str] = []

        # 1. Primary configured drive (delegated personal OneDrive or configured drive_id)
        primary_drive_id = svc.drive_id or None
        try:
            res = await sync_drive_delta(
                target_db,
                drive_id=None,
                site_id=None,
                service=svc,
            )
            drives_synced += 1
            total_changes += res["changes"]
            total_ingested += res["events_ingested"]
        except Exception as exc:
            err_name = type(exc).__name__
            errors.append(f"primary:{err_name}")
            logger.warning("Scheduled Graph delta sync failed for primary drive: %s", err_name)

        # 2. Optional SharePoint site drives (only when ONEDRIVE_SITE_ID is configured;
        # gracefully skipped if account lacks SharePoint site permissions)
        if getattr(svc, "site_id", ""):
            try:
                site_drives = await asyncio.to_thread(svc.list_site_drives)
            except Exception as exc:
                err_name = type(exc).__name__
                errors.append(f"site_discovery:{err_name}")
                logger.warning("SharePoint site drive discovery skipped: %s", err_name)
                site_drives = []

            for entry in site_drives:
                sp_drive_id = entry.get("drive_id")
                if not sp_drive_id or sp_drive_id == primary_drive_id:
                    continue
                try:
                    res = await sync_drive_delta(
                        target_db,
                        drive_id=sp_drive_id,
                        site_id=entry.get("site_id") or svc.site_id,
                        service=svc,
                    )
                    drives_synced += 1
                    total_changes += res["changes"]
                    total_ingested += res["events_ingested"]
                except Exception as exc:
                    err_name = type(exc).__name__
                    errors.append(f"drive:{err_name}")
                    logger.warning("Scheduled Graph delta sync failed for SharePoint drive: %s", err_name)

        now = datetime.now(timezone.utc)
        _scheduler_state["last_cycle_at"] = now
        _scheduler_state["cycles_completed"] = int(_scheduler_state.get("cycles_completed", 0)) + 1
        if errors and drives_synced == 0:
            _scheduler_state["last_cycle_status"] = "error"
            _scheduler_state["last_error"] = "; ".join(errors[:3])
        else:
            _scheduler_state["last_cycle_status"] = "ok" if not errors else "partial"
            _scheduler_state["last_error"] = "; ".join(errors[:3]) if errors else None

        return {
            "status": _scheduler_state["last_cycle_status"],
            "drives_synced": drives_synced,
            "changes": total_changes,
            "events_ingested": total_ingested,
            "errors": errors,
        }


async def periodic_graph_delta_scheduler(
    interval_seconds: int = 300,
    stop_event: Optional[asyncio.Event] = None,
    service=None,
    db=None,
) -> None:
    """Gracefully run Microsoft Graph delta sync on a fixed interval until stop_event is set."""
    wait_seconds = max(30, int(interval_seconds))
    _scheduler_state["running"] = True
    logger.info("Microsoft Graph delta scheduler started (interval=%ds)", wait_seconds)
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                await run_graph_delta_sync_cycle(db=db, service=service)
            except Exception as exc:
                logger.warning("Microsoft Graph delta scheduler cycle error: %s", type(exc).__name__)
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=wait_seconds)
                    break
                except asyncio.TimeoutError:
                    continue
            else:
                await asyncio.sleep(wait_seconds)
    except asyncio.CancelledError:
        logger.info("Microsoft Graph delta scheduler cancelled")
        raise
    finally:
        _scheduler_state["running"] = False
        logger.info("Microsoft Graph delta scheduler stopped")
