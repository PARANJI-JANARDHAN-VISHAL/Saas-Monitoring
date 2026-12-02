"""Truthful runtime health reporting for cloud storage integrations.

This module is deliberately separate from the provider clients so that health
reporting can evolve without modifying the protected Google Drive client.

Semantics used across every provider:

* ``not_configured`` - required credentials/folder settings are absent.
* ``configured``     - settings are present but no live operation has succeeded.
* ``connected``      - a real API probe or recorded sync succeeded.
* ``error``          - the most recent live probe or operation failed.

The module never returns credentials, tokens, folder IDs, service-account
identity, or file contents.
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Any, Dict, Optional

from app.services.google_drive import drive_service

logger = logging.getLogger(__name__)

DRIVE_SYNC_ACTION = "drive.files.synced"

_drive_probe_status: str = "not_configured"
_drive_probe_error: Optional[str] = None
_drive_probe_at: Optional[datetime] = None


async def _drive_sync_audit(db) -> Dict[str, Any]:
    """Return the most recent recorded Drive sync outcome, if any."""
    if db is None:
        return {}
    try:
        cursor = db.audit_logs.find({"action": DRIVE_SYNC_ACTION}).sort("timestamp", -1).limit(1)
        records = await cursor.to_list(length=1)
    except Exception:
        logger.warning("Unable to read Google Drive sync audit history")
        return {}
    if not records:
        return {"last_sync_at": None, "last_sync_result": None, "last_sync_file_count": None}
    doc = records[0]
    metadata = doc.get("metadata") or {}
    return {
        "last_sync_at": doc.get("timestamp"),
        "last_sync_result": doc.get("result"),
        "last_sync_file_count": metadata.get("file_count"),
    }


async def get_google_drive_health(db=None) -> Dict[str, Any]:
    """Build a truthful Google Drive status document.

    Reads only local configuration and append-only audit history; it never
    performs a network call. Use :func:`probe_google_drive` for a live check.
    """
    base = drive_service.get_status()
    audit = await _drive_sync_audit(db)
    configured = bool(base.get("configured"))
    credentials_file_present = bool(base.get("credentials_file_present"))
    folder_configured = bool(base.get("folder_configured"))

    document: Dict[str, Any] = {
        "configured": configured,
        "credentials_file_present": credentials_file_present,
        "folder_configured": folder_configured,
        "credentials_present": credentials_file_present and folder_configured,
        "verified": False,
        "last_probe_at": _drive_probe_at,
        **audit,
    }

    if not configured:
        document.update({"status": "not_configured", "state": "NOT CONFIGURED"})
        return document

    if _drive_probe_status == "error":
        message = _drive_probe_error or "Google Drive probe failed"
        document.update(
            {
                "status": "error",
                "state": "ERROR",
                "error": message,
                "last_error": message,
            }
        )
        return document

    if _drive_probe_status == "connected":
        document.update({"status": "connected", "state": "CONNECTED", "verified": True})
        return document

    if audit.get("last_sync_result") == "success":
        document.update({"status": "connected", "state": "CONNECTED", "verified": True})
        return document

    document.update({"status": "configured", "state": "CONFIGURED"})
    return document


def probe_google_drive() -> None:
    """Verify credentials and shared-folder access with a read-only folder lookup.

    Only an explicit administrator action should call this. The folder is fetched
    with the minimum metadata fields; no files are listed or downloaded.
    """
    global _drive_probe_status, _drive_probe_error, _drive_probe_at

    base = drive_service.get_status()
    if not base.get("configured"):
        _drive_probe_status = "not_configured"
        _drive_probe_error = None
        _drive_probe_at = None
        return

    try:
        client = drive_service.authenticate()
        if client is None:
            raise RuntimeError("Service-account credentials could not be loaded")
        folder_id = drive_service.folder_id
        folder = (
            client.files()
            .get(fileId=folder_id, fields="id,name,mimeType", supportsAllDrives=True)
            .execute()
        )
        if folder.get("mimeType") != "application/vnd.google-apps.folder":
            raise RuntimeError("Configured Google Drive ID is not a folder")
    except Exception as exc:  # noqa: BLE001 - health probes must never raise
        _drive_probe_status = "error"
        _drive_probe_error = _safe_drive_error(exc)
        _drive_probe_at = datetime.now(timezone.utc)
        logger.error("Google Drive connectivity probe failed: %s", _drive_probe_error)
        return

    _drive_probe_status = "connected"
    _drive_probe_error = None
    _drive_probe_at = datetime.now(timezone.utc)


def _safe_drive_error(exc: Exception) -> str:
    """Return a short, non-secret description of a Drive failure."""
    try:
        from googleapiclient.errors import HttpError

        if isinstance(exc, HttpError):
            details = drive_service.safe_http_error_details(exc)
            return f"HTTP {details['status']} ({details['reason']})"
    except Exception:
        pass
    return str(type(exc).__name__)
