from typing import List, Optional
import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, StreamingResponse
from pydantic import BaseModel

from app.core.dependencies import (
    get_current_active_user,
    get_current_admin_user,
    require_admin_mfa_if_enabled,
)
from app.core.security import decrypt_oauth_secret, encrypt_oauth_secret
from app.database.mongodb import get_database
from app.metadata.vector import vector_service
from app.models.file import FileModel
from app.models.user import UserModel
from app.models.event import ActionEnum, EventModel
from app.services.google_drive import drive_service
from app.services.onedrive import onedrive_service
from app.services.monitoring import log_event, persist_files
from app.services.audit import record_audit
from app.services.offline_analysis import (
    get_analysis_job,
    get_offline_analysis_summary,
    retry_failed_analysis_jobs,
    run_offline_analysis,
    start_offline_analysis_job,
)

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/files", response_model=List[FileModel])
async def get_files(
    limit: int = Query(50, ge=1, le=200),
    skip: int = Query(0, ge=0),
    owner_email: Optional[str] = Query(default=None, max_length=254),
    source: Optional[str] = Query(default=None, max_length=64),
    current_user: UserModel = Depends(get_current_active_user),
):
    """List synced cloud file metadata visible to the caller.

    Files are only linked to a user by owner email; content is never stored.
    """
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    query: dict = {}
    if owner_email and current_user.role == "ADMIN":
        query["owner_email"] = owner_email
    elif current_user.role != "ADMIN":
        # Shared cloud records (Google Drive folders or OneDrive drives) are visible across roles;
        # personal metadata remains isolated to its owner.
        email = str(current_user.email).lower() if current_user.email else None
        query["$or"] = (
            [{"folder_id": {"$exists": True}}, {"drive_id": {"$exists": True}}]
            + ([{"owner_email": email}] if email else [])
        )
    if source:
        query["source"] = source

    query["available"] = {"$ne": False}
    files_cursor = db.files.find(query).sort("modified_time", -1).skip(skip).limit(limit)
    return await files_cursor.to_list(length=limit)


@router.get("/files/drive/status")
async def get_drive_status(
    current_user: UserModel = Depends(get_current_active_user),
):
    """Report non-sensitive Google Drive integration status."""
    return drive_service.get_status()


@router.post("/files/sync")
async def sync_drive_files(
    request: Request,
    current_user: UserModel = Depends(get_current_active_user),
):
    """Synchronize metadata for the configured shared Drive folder (ADMIN only)."""
    if current_user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    try:
        records = await asyncio.to_thread(drive_service.list_files)
        for record in records:
            record["_folder_id"] = drive_service.folder_id
        count = await persist_files(records)
        drive_ids = [item["id"] for item in records]
        # Scope cleanup to this provider and configured folder only; no cloud data is deleted.
        await db.files.update_many(
            {"source": "google_drive", "folder_id": drive_service.folder_id,
             "file_id": {"$nin": drive_ids}},
            {"$set": {"available": False}},
        )
        await db.files.update_many(
            {"source": "google_drive", "folder_id": drive_service.folder_id,
             "file_id": {"$in": drive_ids}},
            {"$set": {"available": True, "folder_id": drive_service.folder_id}},
        )
        await record_audit(db, current_user.user_id, current_user.role, "drive.files.synced",
                           "drive_folder", drive_service.folder_id, "success",
                           metadata={"file_count": count},
                           client_ip=request.client.host if request.client else None)
        return {"synchronized": count}
    except RuntimeError as rerr:
        logger.warning("Google Drive configuration error during sync: %s", rerr)
        await record_audit(db, current_user.user_id, current_user.role, "drive.files.synced",
                           "drive_folder", drive_service.folder_id or None, "failure",
                           reason=str(rerr),
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=503, detail=str(rerr)) from rerr
    except Exception as exc:
        logger.exception("Google Drive metadata synchronization failed")
        await record_audit(db, current_user.user_id, current_user.role, "drive.files.synced",
                           "drive_folder", drive_service.folder_id or None, "failure",
                           reason="Provider synchronization failed",
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=502, detail="Google Drive synchronization failed") from exc


@router.get("/files/onedrive/status")
async def get_onedrive_status(
    current_user: UserModel = Depends(get_current_active_user),
):
    """Report non-sensitive Microsoft OneDrive integration status."""
    return onedrive_service.get_status()


@router.post("/files/onedrive/oauth/start")
async def start_onedrive_oauth(
    request: Request,
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Initiate admin-only delegated OAuth 2.0 authorization with PKCE S256 for personal OneDrive."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    if not onedrive_service.is_oauth_app_configured():
        raise HTTPException(
            status_code=503,
            detail="OneDrive OAuth client credentials (ONEDRIVE_CLIENT_ID / ONEDRIVE_CLIENT_SECRET) are not configured",
        )

    try:
        auth_data = onedrive_service.build_authorization_url()
    except RuntimeError as rerr:
        raise HTTPException(status_code=503, detail=str(rerr)) from rerr

    now = datetime.now(timezone.utc)
    await db.oauth_states.insert_one(
        {
            "state": auth_data["state"],
            "provider": "onedrive",
            "user_id": current_user.user_id,
            "code_verifier_enc": encrypt_oauth_secret(auth_data["code_verifier"]),
            "redirect_uri": auth_data["redirect_uri"],
            "created_at": now,
            "expires_at": now + timedelta(minutes=10),
        }
    )
    await record_audit(
        db,
        current_user.user_id,
        current_user.role,
        "onedrive.oauth.started",
        "onedrive_oauth",
        "delegated",
        "success",
        client_ip=request.client.host if request.client else None,
    )
    return {
        "authorization_url": auth_data["authorization_url"],
        "expires_in": 600,
    }


@router.get("/files/onedrive/oauth/callback")
async def onedrive_oauth_callback(
    request: Request,
    code: Optional[str] = Query(default=None),
    state: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
    error_description: Optional[str] = Query(default=None),
    current_user: UserModel = Depends(get_current_admin_user),
):
    """Handle Microsoft OAuth 2.0 redirect, validate state/PKCE, store encrypted tokens, and discover /me/drive."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    if error:
        if state:
            await db.oauth_states.delete_one({"state": state, "provider": "onedrive"})
        safe_err = re.sub(r"[^A-Za-z0-9_.-]", "_", str(error))[:64]
        await record_audit(
            db,
            current_user.user_id,
            current_user.role,
            "onedrive.oauth.connected",
            "onedrive_oauth",
            "delegated",
            "failure",
            reason=safe_err,
            client_ip=request.client.host if request.client else None,
        )
        return RedirectResponse(url=f"/system-health?onedrive=error&reason={quote(safe_err)}", status_code=302)

    if not code or not state:
        raise HTTPException(status_code=400, detail="Missing authorization code or state parameter")

    state_doc = await db.oauth_states.find_one_and_delete({"state": state, "provider": "onedrive"})
    if not state_doc:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")

    now = datetime.now(timezone.utc)
    expires_at = state_doc.get("expires_at")
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= now:
            raise HTTPException(status_code=400, detail="OAuth state has expired; please restart authorization")

    if state_doc.get("user_id") != current_user.user_id:
        raise HTTPException(status_code=403, detail="OAuth state does not match authenticated administrator")

    code_verifier = decrypt_oauth_secret(state_doc.get("code_verifier_enc"))
    if not code_verifier:
        raise HTTPException(status_code=400, detail="OAuth PKCE verifier could not be recovered")

    try:
        summary = await asyncio.to_thread(
            onedrive_service.exchange_code_for_tokens,
            code,
            code_verifier,
            state_doc.get("redirect_uri"),
        )
        await onedrive_service.persist_tokens_to_db(db, connected_by=current_user.user_id)
    except Exception as exc:
        await record_audit(
            db,
            current_user.user_id,
            current_user.role,
            "onedrive.oauth.connected",
            "onedrive_oauth",
            "delegated",
            "failure",
            reason=str(exc)[:200],
            client_ip=request.client.host if request.client else None,
        )
        raise HTTPException(status_code=502, detail="OneDrive OAuth token exchange failed") from exc

    await record_audit(
        db,
        current_user.user_id,
        current_user.role,
        "onedrive.oauth.connected",
        "onedrive_oauth",
        onedrive_service.drive_id or "delegated",
        "success",
        metadata={"drive_type": summary.get("drive_type")},
        client_ip=request.client.host if request.client else None,
    )
    return RedirectResponse(url="/system-health?onedrive=connected", status_code=302)


@router.post("/files/onedrive/oauth/disconnect")
async def disconnect_onedrive_oauth(
    request: Request,
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Revoke local OneDrive OAuth tokens and reset delegated connection state (ADMIN only)."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    onedrive_service.disconnect()
    await onedrive_service.clear_tokens_in_db(db)
    await record_audit(
        db,
        current_user.user_id,
        current_user.role,
        "onedrive.oauth.disconnected",
        "onedrive_oauth",
        "delegated",
        "success",
        client_ip=request.client.host if request.client else None,
    )
    return onedrive_service.get_status()


@router.get("/files/onedrive/drives")
async def get_onedrive_site_drives(
    site_id: Optional[str] = Query(default=None, max_length=128),
    current_user: UserModel = Depends(get_current_active_user),
):
    """List SharePoint document libraries (drives) for the configured SharePoint site (ADMIN only)."""
    if current_user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    try:
        drives = await asyncio.to_thread(onedrive_service.list_site_drives, site_id)
        return {"drives": drives}
    except RuntimeError as rerr:
        raise HTTPException(status_code=503, detail=str(rerr)) from rerr
    except Exception as exc:
        logger.exception("SharePoint drive discovery failed")
        raise HTTPException(status_code=502, detail="SharePoint drive discovery failed") from exc


@router.post("/files/onedrive/sync")
async def sync_onedrive_files(
    request: Request,
    current_user: UserModel = Depends(get_current_active_user),
):
    """Synchronize metadata for the configured OneDrive / SharePoint library (ADMIN only)."""
    if current_user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    try:
        records = await asyncio.to_thread(onedrive_service.list_files, 500, True)
        await onedrive_service.sync_token_state_to_db(db)
        count = await persist_files(records)
        synced_ids = [item["id"] for item in records]
        resolved_drive_id = onedrive_service.drive_id or (records[0].get("drive_id") if records else "")
        # Scope availability update to onedrive source and this drive_id (or all onedrive if single personal drive)
        drive_scope_filter = (
            {"source": "onedrive", "drive_id": resolved_drive_id}
            if resolved_drive_id
            else {"source": "onedrive"}
        )
        await db.files.update_many(
            {**drive_scope_filter, "file_id": {"$nin": synced_ids}},
            {"$set": {"available": False}},
        )
        if resolved_drive_id:
            await db.files.update_many(
                {**drive_scope_filter, "file_id": {"$in": synced_ids}},
                {"$set": {"available": True, "drive_id": resolved_drive_id}},
            )
        vector_items = [
            (
                item["id"],
                {
                    **item,
                    "mime_type": item.get("mimeType") or item.get("mime_type") or "",
                },
            )
            for item in records
            if item.get("id")
        ]
        if vector_items:
            await asyncio.to_thread(vector_service.index_files_batch, vector_items)
        await record_audit(db, current_user.user_id, current_user.role, "onedrive.files.synced",
                           "onedrive_drive", resolved_drive_id or None, "success",
                           metadata={"file_count": count},
                           client_ip=request.client.host if request.client else None)
        return {"synchronized": count}
    except RuntimeError as rerr:
        await onedrive_service.sync_token_state_to_db(db)
        logger.warning("OneDrive configuration error during sync: %s", rerr)
        await record_audit(db, current_user.user_id, current_user.role, "onedrive.files.synced",
                           "onedrive_drive", onedrive_service.drive_id or None, "failure",
                           reason=str(rerr),
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=503, detail=str(rerr)) from rerr
    except Exception as exc:
        logger.exception("OneDrive metadata synchronization failed")
        await record_audit(db, current_user.user_id, current_user.role, "onedrive.files.synced",
                           "onedrive_drive", onedrive_service.drive_id or None, "failure",
                           reason="Provider synchronization failed",
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=502, detail="OneDrive synchronization failed") from exc


@router.post("/files/onedrive/ingest-events")
async def ingest_onedrive_delta_events(
    request: Request,
    run_analysis: bool = Query(default=False),
    current_user: UserModel = Depends(get_current_active_user),
):
    """Ingest incremental Microsoft Graph delta changes into files, vectors, events, and risk analytics (ADMIN only)."""
    if current_user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    config_key = f"onedrive_delta_{onedrive_service.drive_id or 'default'}"
    stored_cursor = await db.system_config.find_one({"key": config_key})
    delta_link = stored_cursor.get("delta_link") if isinstance(stored_cursor, dict) else None

    try:
        changes, next_delta_link = await asyncio.to_thread(
            onedrive_service.get_delta_events, delta_link
        )
        await onedrive_service.sync_token_state_to_db(db)
        active_records = [c["file_record"] for c in changes if not c.get("deleted")]
        deleted_ids = [c["file_id"] for c in changes if c.get("deleted")]

        if active_records:
            await persist_files(active_records)
            vector_items = [
                (rec["id"], {**rec, "mime_type": rec.get("mimeType") or ""})
                for rec in active_records
                if rec.get("id")
            ]
            await asyncio.to_thread(vector_service.index_files_batch, vector_items)

        for del_id in deleted_ids:
            await db.files.update_one(
                {"file_id": del_id, "source": "onedrive"},
                {"$set": {"available": False}},
            )
            await asyncio.to_thread(vector_service.delete_file, del_id)

        from app.services.risk_pipeline import evaluate_persisted_endpoint_event

        ingested_events = 0
        risk_evaluated = 0
        for change in changes:
            rec = change["file_record"]
            raw_action = str(change.get("action") or "MODIFY").upper()
            try:
                action_enum = ActionEnum(raw_action)
            except ValueError:
                action_enum = ActionEnum.MODIFY

            actor_email = (change.get("actor_email") or "").strip().lower()
            resolved_user_id = None
            if actor_email:
                user_doc = await db.users.find_one({"email": actor_email})
                resolved_user_id = user_doc.get("user_id") if user_doc else actor_email

            ts = change.get("timestamp") or datetime.now(timezone.utc)
            if isinstance(ts, datetime) and ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)

            event_id = f"msgraph_{change['provider_file_id']}_{raw_action.lower()}_{int(ts.timestamp())}"
            event = EventModel(
                event_id=event_id,
                event_type=f"microsoft_graph.{raw_action.lower()}",
                user_id=resolved_user_id,
                source="microsoft_graph",
                saas_app="onedrive",
                action=action_enum,
                resource_id=change["file_id"],
                resource_name=str(rec.get("name") or "")[:256],
                timestamp=ts,
                metadata={
                    "tenant_id": rec.get("tenant_id"),
                    "site_id": rec.get("site_id"),
                    "drive_id": rec.get("drive_id"),
                    "container_id": rec.get("container_id"),
                    "parent_id": rec.get("parent_id"),
                    "parent_path": rec.get("parent_path"),
                    "shared": bool(change.get("shared")),
                    "deleted": bool(change.get("deleted")),
                },
            )
            inserted = await log_event(event)
            if inserted:
                ingested_events += 1
                if resolved_user_id:
                    ev_doc = await db.events.find_one({"event_id": event_id})
                    if ev_doc:
                        await evaluate_persisted_endpoint_event(db, ev_doc)
                        risk_evaluated += 1

        if next_delta_link:
            await db.system_config.update_one(
                {"key": config_key},
                {"$set": {"key": config_key, "delta_link": next_delta_link, "updated_at": datetime.now(timezone.utc)}},
                upsert=True,
            )

        analysis_summary = None
        if run_analysis and active_records:
            analysis_summary = await run_offline_analysis(
                user_id=current_user.user_id,
                file_ids=[r["id"] for r in active_records],
            )

        await record_audit(
            db,
            current_user.user_id,
            current_user.role,
            "onedrive.events.ingested",
            "onedrive_drive",
            onedrive_service.drive_id or None,
            "success",
            metadata={
                "changes_count": len(changes),
                "events_ingested": ingested_events,
                "risk_evaluated": risk_evaluated,
            },
            client_ip=request.client.host if request.client else None,
        )
        return {
            "changes": len(changes),
            "events_ingested": ingested_events,
            "risk_evaluated": risk_evaluated,
            "deleted": len(deleted_ids),
            "delta_cursor_saved": bool(next_delta_link),
            "analysis": analysis_summary,
        }
    except RuntimeError as rerr:
        await onedrive_service.sync_token_state_to_db(db)
        logger.warning("Microsoft Graph event ingestion failed: %s", rerr)
        await record_audit(
            db,
            current_user.user_id,
            current_user.role,
            "onedrive.events.ingested",
            "onedrive_drive",
            onedrive_service.drive_id or None,
            "failure",
            reason=str(rerr),
            client_ip=request.client.host if request.client else None,
        )
        raise HTTPException(status_code=503, detail=str(rerr)) from rerr
    except Exception as exc:
        logger.exception("Microsoft Graph event ingestion failed")
        raise HTTPException(status_code=502, detail="OneDrive event ingestion failed") from exc


class OfflineAnalysisRequest(BaseModel):
    file_ids: Optional[List[str]] = None
    force: bool = False
    background: bool = True


@router.post("/files/analyze-offline")
async def trigger_offline_analysis(
    payload: Optional[OfflineAnalysisRequest] = None,
    current_user: UserModel = Depends(get_current_active_user),
):
    """Trigger offline content analysis and vector indexing for cloud files (ADMIN and USER)."""
    if current_user.role not in ("ADMIN", "USER"):
        raise HTTPException(status_code=403, detail="Privileges required for offline content analysis")
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    req = payload or OfflineAnalysisRequest()
    try:
        if req.background:
            job = await start_offline_analysis_job(
                user_id=current_user.user_id,
                file_ids=req.file_ids,
                force_reanalyze=req.force,
            )
            return job
        summary = await run_offline_analysis(
            user_id=current_user.user_id,
            file_ids=req.file_ids,
            force_reanalyze=req.force,
        )
        return summary
    except Exception as exc:
        logger.exception("Offline analysis failed to execute")
        raise HTTPException(status_code=500, detail=f"Offline analysis failed: {exc}") from exc


@router.post("/files/analyze-offline/retry-failed")
async def retry_failed_offline_analysis(
    background: bool = False,
    current_user: UserModel = Depends(get_current_active_user),
):
    """Retry offline content analysis strictly for files in FAILED status (ADMIN and USER)."""
    if current_user.role not in ("ADMIN", "USER"):
        raise HTTPException(status_code=403, detail="Privileges required for offline content analysis")
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    return await retry_failed_analysis_jobs(
        user_id=current_user.user_id,
        background=background,
    )


@router.get("/files/analysis-jobs/{job_id}")
async def get_offline_analysis_job_status(
    job_id: str,
    current_user: UserModel = Depends(get_current_active_user),
):
    """Get status and progress of an offline analysis background job."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    job = await get_analysis_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Analysis job not found")
    return job


@router.get("/files/analysis-summary")
async def get_analysis_summary(
    current_user: UserModel = Depends(get_current_active_user),
):
    """Get offline content analysis and vector indexing summary statistics."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    try:
        return await get_offline_analysis_summary()
    except Exception as exc:
        logger.exception("Failed to get offline analysis summary")
        raise HTTPException(status_code=500, detail="Could not compute analysis summary") from exc


@router.get("/files/{file_id}/download")
async def download_cloud_file(
    file_id: str,
    request: Request,
    current_user: UserModel = Depends(get_current_active_user),
):
    """Backend-mediated download. ADMIN/USER only; never redirects to cloud providers."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    if current_user.role not in ("ADMIN", "USER"):
        await record_audit(db, current_user.user_id, current_user.role, "file.download",
                           "file", file_id, "denied", reason="Role cannot download shared files",
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=403, detail="Your role is not permitted to download files")
    if not file_id or len(file_id) > 256 or any(c in file_id for c in "/\\"):
        raise HTTPException(status_code=400, detail="Invalid file ID")
    file = await db.files.find_one({"file_id": file_id, "available": {"$ne": False}})
    if not file:
        raise HTTPException(status_code=404, detail="File not found")

    source = file.get("source", "google_drive")
    if current_user.role != "ADMIN":
        container_id = file.get("drive_id") if source == "onedrive" else file.get("folder_id")
        user_email = (current_user.email or "").lower()
        file_owner = (file.get("owner_email") or "").lower()
        if file_owner and not container_id and (not user_email or file_owner != user_email):
            await record_audit(db, current_user.user_id, current_user.role, "file.download",
                               "file", file_id, "denied", reason="Not authorized to access file",
                               client_ip=request.client.host if request.client else None)
            raise HTTPException(status_code=404, detail="File not found")

    try:
        if source == "onedrive":
            provider_id = file.get("provider_file_id") or file_id
            content, content_type = await asyncio.to_thread(onedrive_service.download_file, provider_id)
            await onedrive_service.sync_token_state_to_db(db)
        else:
            content, content_type = await asyncio.to_thread(drive_service.download_file, file_id)
    except RuntimeError as rerr:
        if source == "onedrive":
            await onedrive_service.sync_token_state_to_db(db)
        logger.warning("%s configuration error during download: %s", source, rerr)
        await record_audit(db, current_user.user_id, current_user.role, "file.download",
                           "file", file_id, "failure", reason=str(rerr),
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=503, detail=str(rerr)) from rerr
    except ValueError as verr:
        logger.warning("%s invalid download request: %s", source, verr)
        raise HTTPException(status_code=400, detail=str(verr)) from verr
    except Exception as exc:
        logger.exception("%s download failed for file ID %s", source, file_id)
        await record_audit(db, current_user.user_id, current_user.role, "file.download",
                           "file", file_id, "failure", reason="Provider download failed",
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=502, detail="Cloud file is unavailable") from exc

    event_id = str(uuid4())
    timestamp = datetime.now(timezone.utc)
    event = EventModel(
        event_id=event_id, event_type="file.download", user_id=current_user.user_id,
        source="sensitive_files", saas_app=source, action=ActionEnum.DOWNLOAD,
        resource_id=file_id, resource_name=str(file.get("name", ""))[:256],
        timestamp=timestamp, metadata={"file_type": file.get("mime_type"), "outcome": "success",
                                       "endpoint": "/api/files/{file_id}/download", "source": source},
    )
    try:
        inserted = await log_event(event)
        if inserted:
            from app.behavior.schemas import BehaviorAnalysisRequest
            from app.behavior.service import analyze_behavior
            user_doc = await db.users.find_one({"user_id": current_user.user_id})
            await analyze_behavior(
                BehaviorAnalysisRequest(user_id=current_user.user_id, event_id=event_id, timestamp=timestamp),
                business_role=(user_doc or {}).get("business_role", "GENERAL"),
                event=event.model_dump(),
            )
    except Exception:
        logger.exception("Download event persistence/EWMA processing failed")
        content.close()
        await record_audit(db, current_user.user_id, current_user.role, "file.download",
                           "file", file_id, "failure", reason="Monitoring pipeline unavailable",
                           client_ip=request.client.host if request.client else None)
        raise HTTPException(status_code=503, detail="Download monitoring is temporarily unavailable")
    await record_audit(db, current_user.user_id, current_user.role, "file.download",
                       "file", file_id, "success", metadata={"event_id": event_id},
                       client_ip=request.client.host if request.client else None)
    filename = re.sub(r"[\r\n\x00-\x1f\x7f\"\\/]", "_", str(file.get("name", "download")))[:180]
    provider_type = str(file.get("mime_type", content_type))
    if not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+", provider_type):
        provider_type = "application/octet-stream"
    return StreamingResponse(content, media_type=provider_type,
                             headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                      "X-Content-Type-Options": "nosniff"})


@router.get("/files/{file_id}", response_model=FileModel)
async def get_file(
    file_id: str,
    current_user: UserModel = Depends(get_current_active_user),
):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    file = await db.files.find_one({"file_id": file_id})
    if not file:
        raise HTTPException(status_code=404, detail="File not found")
    container_id = file.get("folder_id") or file.get("drive_id")
    if file.get("available") is False or (
        not container_id and current_user.role != "ADMIN"
        and (not current_user.email or (file.get("owner_email") or "").lower() != str(current_user.email).lower())
    ):
        raise HTTPException(status_code=404, detail="File not found")
    return file


@router.get("/files/{file_id}/pii-findings")
async def get_file_pii_findings(
    file_id: str,
    limit: int = Query(50, ge=1, le=200),
    current_user: UserModel = Depends(get_current_active_user),
):
    """Return derived PII metadata for a file the caller is allowed to see."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    file = await db.files.find_one({"file_id": file_id})
    if not file:
        raise HTTPException(status_code=404, detail="File not found")
    container_id = file.get("folder_id") or file.get("drive_id")
    if file.get("available") is False or (
        not container_id and current_user.role != "ADMIN"
        and (not current_user.email or (file.get("owner_email") or "").lower() != str(current_user.email).lower())
    ):
        raise HTTPException(status_code=404, detail="File not found")

    cursor = (
        db.pii_findings.find({"file_id": file_id}).sort("timestamp", -1).limit(limit)
    )
    return await cursor.to_list(length=limit)


@router.get("/files/{file_id}/similar")
async def get_similar_files(
    file_id: str,
    limit: int = Query(5, ge=1, le=20),
    source: Optional[str] = Query(default=None, max_length=64),
    current_user: UserModel = Depends(get_current_active_user),
):
    """Search for similar cloud files based on vectorized safe metadata."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    file = await db.files.find_one({"file_id": file_id})
    if not file:
        raise HTTPException(status_code=404, detail="File not found")
    container_id = file.get("folder_id") or file.get("drive_id")
    if file.get("available") is False or (
        not container_id and current_user.role != "ADMIN"
        and (not current_user.email or (file.get("owner_email") or "").lower() != str(current_user.email).lower())
    ):
        raise HTTPException(status_code=404, detail="File not found")

    missing_items = []
    if file_id not in vector_service.local.index:
        missing_items.append((file_id, file))

    # Index any other available files not yet in the vector store so similarity search has context
    cursor = db.files.find({"available": {"$ne": False}}).limit(100)
    async for item in cursor:
        fid = item.get("file_id")
        if fid and fid != file_id and fid not in vector_service.local.index:
            missing_items.append((fid, item))

    if missing_items:
        await asyncio.to_thread(vector_service.index_files_batch, missing_items)

    metadata_filter = {"source": source} if source else None
    matches = await asyncio.to_thread(
        vector_service.search_similar,
        file_id,
        limit,
        metadata_filter,
    )
    return matches
