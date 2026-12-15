"""Admin OAuth and public Google Drive Changes notification endpoints."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.core.config import settings
from app.core.dependencies import get_current_admin_user, require_admin_mfa_if_enabled
from app.core.secret_envelope import decrypt_versioned_secret, encrypt_versioned_secret
from app.database.mongodb import get_database
from app.models.user import UserModel
from app.services.google_drive_collector import (
    GoogleDriveCollectorError,
    accept_notification,
    build_authorization_request,
    exchange_authorization_code,
    get_collector_health,
    is_oauth_configured,
    run_collector_cycle,
    save_oauth_account,
    verify_identity_token,
)

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/oauth/start")
async def google_drive_oauth_start(current_user: UserModel = Depends(require_admin_mfa_if_enabled)):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    if not is_oauth_configured():
        raise HTTPException(status_code=503, detail="Google Drive Activity OAuth configuration is incomplete")
    try:
        auth = build_authorization_request()
    except GoogleDriveCollectorError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    now = datetime.now(timezone.utc)
    await db.oauth_states.insert_one({
        "state": auth["state"],
        "provider": "google_drive_activity",
        "user_id": current_user.user_id,
        "nonce": auth["nonce"],
        "code_verifier_enc": encrypt_versioned_secret(auth["code_verifier"]),
        "redirect_uri": settings.GOOGLE_DRIVE_OAUTH_REDIRECT_URI,
        "created_at": now,
        "expires_at": now + timedelta(minutes=10),
    })
    return {"authorization_url": auth["authorization_url"], "expires_in": 600}


@router.get("/oauth/callback")
async def google_drive_oauth_callback(
    code: Optional[str] = Query(default=None),
    state: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
):
    """Complete the one-time admin-initiated OAuth flow without browser cookies."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    if not state or len(state) > 256:
        raise HTTPException(status_code=400, detail="Invalid OAuth state")
    state_doc = await db.oauth_states.find_one_and_delete({"state": state, "provider": "google_drive_activity"})
    if not isinstance(state_doc, dict):
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")
    expires_at = state_doc.get("expires_at")
    if isinstance(expires_at, datetime):
        expires_at = expires_at.replace(tzinfo=timezone.utc) if expires_at.tzinfo is None else expires_at.astimezone(timezone.utc)
        if expires_at <= datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="OAuth state expired")
    admin = await db.users.find_one({"user_id": state_doc.get("user_id"), "role": "ADMIN", "is_active": {"$ne": False}})
    if not isinstance(admin, dict):
        raise HTTPException(status_code=403, detail="OAuth flow administrator is unavailable")
    if error:
        # Provider error details and query values are intentionally not returned or logged.
        raise HTTPException(status_code=400, detail="Google authorization was not completed")
    if not code or len(code) > 4096:
        raise HTTPException(status_code=400, detail="Authorization code is missing")
    try:
        verifier = decrypt_versioned_secret(state_doc.get("code_verifier_enc"))
        tokens = await exchange_authorization_code(code, verifier)
        id_token = tokens.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise GoogleDriveCollectorError("Google identity token was not returned")
        identity = await asyncio.to_thread(verify_identity_token, id_token, state_doc.get("nonce", ""))
        refresh_token = tokens.get("refresh_token")
        if not refresh_token:
            # A reconnect can omit a refresh token. Keep the existing encrypted
            # credential only for the same verified immutable subject.
            from app.services.provider_identity import account_namespace
            from app.services.google_drive_collector import _oauth_key
            namespace = account_namespace("google_drive", identity["sub"])
            existing = await db.system_config.find_one({"key": _oauth_key(namespace), "record_type": "google_drive_oauth_account"})
            if existing:
                refresh_token = decrypt_versioned_secret(existing.get("refresh_token_enc"))
        if not refresh_token:
            raise GoogleDriveCollectorError("Google did not issue an offline refresh token")
        namespace = await save_oauth_account(db, subject=identity["sub"], refresh_token=refresh_token, connected_by=admin["user_id"])
        await db.system_config.update_one(
            {"key": "google_drive_oauth_" + namespace.split(":", 1)[1]},
            {"$set": {"sync_requested": True}, "$inc": {"sync_request_seq": 1}},
        )
    except Exception as exc:
        category = type(exc).__name__
        logger.warning("Google Drive OAuth setup failed safely (category=%s)", category[:64])
        raise HTTPException(status_code=502, detail="Google Drive authorization could not be completed safely") from exc
    return {"status": "connected", "provider": "google_drive", "collector": "starting"}


@router.get("/status")
async def google_drive_activity_status(current_user: UserModel = Depends(get_current_admin_user)):
    from app.services.drive_snapshot_monitor import snapshot_key
    from app.services.google_drive import drive_service

    result = await get_collector_health()
    db = get_database()
    configured = drive_service.is_configured()
    state = await db.system_config.find_one({"key": snapshot_key(drive_service.folder_id)}) if db is not None and configured else None
    result["folder_monitor"] = {
        "enabled": settings.GOOGLE_DRIVE_FOLDER_MONITOR_ENABLED,
        "configured": configured,
        "interval_seconds": settings.GOOGLE_DRIVE_FOLDER_MONITOR_INTERVAL_SECONDS,
        "last_successful_collection": (state or {}).get("last_successful_collection"),
        "last_error_category": (state or {}).get("last_error_category"),
    }
    return result


@router.get("/activity")
async def google_drive_activity_events(
    limit: int = Query(default=50, ge=1, le=200),
    skip: int = Query(default=0, ge=0),
    current_user: UserModel = Depends(get_current_admin_user),
):
    """Return Google Drive events from the unified ``events`` collection."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    cursor = (
        db.events.find({"saas_app": "google_drive"})
        .sort("timestamp", -1)
        .skip(skip)
        .limit(limit)
    )
    docs = await cursor.to_list(length=limit)
    for doc in docs:
        doc.pop("_id", None)
    return {"events": docs, "count": len(docs), "limit": limit, "skip": skip}


@router.post("/sync")
async def google_drive_activity_sync(
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Trigger an immediate bounded Google Drive collector cycle."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    return await run_collector_cycle(db)


@router.post("/webhooks/changes", include_in_schema=False)
async def google_drive_changes_webhook(request: Request):
    channel_id = request.headers.get("x-goog-channel-id", "")
    resource_id = request.headers.get("x-goog-resource-id", "")
    token = request.headers.get("x-goog-channel-token", "")
    state = request.headers.get("x-goog-resource-state", "")
    message_number = request.headers.get("x-goog-message-number", "")
    if not channel_id or not resource_id or not token or state not in {"sync", "add", "remove", "update", "trash", "untrash", "change"}:
        raise HTTPException(status_code=404, detail="Unknown notification channel")
    try:
        accepted = await accept_notification(channel_id, resource_id, token, state, message_number)
    except Exception:
        logger.warning("Google Drive notification could not be durably queued")
        raise HTTPException(status_code=503, detail="Notification processing is temporarily unavailable")
    if not accepted:
        raise HTTPException(status_code=404, detail="Unknown notification channel")
    return Response(status_code=204)
