"""Observe changes in the configured Drive folder without inferring actors or actions."""

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timezone

from app.models.event import ActionEnum, EventModel
from app.services.monitoring import log_event
from app.services.event_metadata_sanitizer import sanitize_event_field

logger = logging.getLogger(__name__)
_sync_lock = asyncio.Lock()


def _timestamp(value):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if isinstance(value, datetime):
        return (value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)).isoformat()
    return None


def _state(record, *, stored=False):
    return {
        "name": record.get("name"),
        "mime": record.get("mime_type" if stored else "mimeType"),
        "modified": _timestamp(record.get("modified_time" if stored else "modifiedTime")),
        "size": str(record["size"]) if record.get("size") is not None else None,
    }


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def snapshot_key(folder_id):
    return "google_drive_folder_snapshot_" + _digest(folder_id)


async def observe_folder_changes(db, folder_id, records):
    """Compare a complete successful listing to the previous persisted snapshot.

    First collection establishes a baseline. Missing files may have moved or lost
    access. Observation time is not the provider's action time.
    """
    baseline = await db.system_config.find_one({"key": snapshot_key(folder_id)})
    if not baseline or not baseline.get("last_successful_collection"):
        return 0
    previous = await db.files.find({"source": "google_drive", "folder_id": folder_id,
                                    "available": {"$ne": False}}).to_list(length=None)
    old = {item["file_id"]: item for item in previous if item.get("file_id")}
    new = {item["id"]: item for item in records if item.get("id")}
    count = 0
    for file_id in sorted(old.keys() | new.keys()):
        before = _state(old[file_id], stored=True) if file_id in old else None
        after = _state(new[file_id]) if file_id in new else None
        if before == after:
            continue
        kind = "entered_scope" if before is None else "left_scope" if after is None else "metadata_changed"
        record = new.get(file_id) or old[file_id]
        identity = _digest([folder_id, file_id, kind, before, after,
                            _timestamp(baseline.get("last_successful_collection"))])
        event = EventModel(
            event_id="drive_snapshot_" + identity,
            event_type="google_drive." + kind,
            source="provider_api", saas_app="google_drive",
            action=ActionEnum.MODIFY if kind == "metadata_changed" else ActionEnum.SYSTEM,
            resource_id=sanitize_event_field(file_id, "resource_id"),
            resource_name=sanitize_event_field(str(record.get("name") or "")[:256], "resource_name"),
            correlation_id="drive_snapshot_" + identity,
            metadata={"collection_method": "metadata_snapshot_polling",
                      "event_origin": "delta_metadata_state_change",
                      "timestamp_precision": "observation_time",
                      "identity_verified": False, "identity_status": "UNVERIFIED",
                      "identity_reason": "metadata_snapshot_has_no_actor", "change_kind": kind},
        )
        if await log_event(event):
            count += 1
    return count


async def mark_folder_baseline(db, folder_id):
    await db.system_config.update_one(
        {"key": snapshot_key(folder_id)},
        {"$set": {"last_successful_collection": datetime.now(timezone.utc), "last_error_category": None}}, upsert=True,
    )


async def sync_folder_snapshot(db):
    """Refresh a complete folder listing and record observed changes once per process."""
    from app.services.google_drive import drive_service
    from app.services.monitoring import persist_files

    async with _sync_lock:
        records = await asyncio.to_thread(drive_service.list_files)
        folder_id = drive_service.folder_id
        for record in records:
            record["_folder_id"] = folder_id
        changes = await observe_folder_changes(db, folder_id, records)
        count = await persist_files(records)
        ids = [item["id"] for item in records]
        await db.files.update_many(
            {"source": "google_drive", "folder_id": folder_id, "file_id": {"$nin": ids}},
            {"$set": {"available": False}},
        )
        await mark_folder_baseline(db, folder_id)
        return count, changes


async def periodic_drive_snapshot(stop_event, interval_seconds=300):
    from app.database.mongodb import get_database
    from app.services.google_drive import drive_service

    interval = max(60, int(interval_seconds))
    while not stop_event.is_set():
        db = get_database()
        if db is not None and drive_service.is_configured():
            try:
                await sync_folder_snapshot(db)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Drive folder observation failed (%s)", type(exc).__name__)
                await db.system_config.update_one(
                    {"key": snapshot_key(drive_service.folder_id)},
                    {"$set": {"last_error_category": type(exc).__name__}}, upsert=True,
                )
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
