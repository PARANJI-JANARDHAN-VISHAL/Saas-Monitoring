"""Microsoft Graph notification endpoint and administrator status."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response

from app.core.dependencies import get_current_admin_user
from app.database.mongodb import get_database
from app.services.graph_webhooks import accept_notifications, configured_url, record_id
from app.services.onedrive import onedrive_service

router = APIRouter()


@router.post("/notifications", include_in_schema=False)
async def graph_notifications(request: Request):
    if not configured_url():
        raise HTTPException(404, "Graph notifications are disabled")
    token = request.query_params.get("validationToken")
    if token is not None:
        if not token or len(token) > 2048:
            raise HTTPException(400, "Invalid validation token")
        return PlainTextResponse(token, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 65536:
            raise HTTPException(413, "Notification envelope too large")
        body.extend(chunk)
    try:
        envelope = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "Invalid notification envelope")
    if not isinstance(envelope, dict):
        raise HTTPException(400, "Invalid notification envelope")
    db = get_database()
    if db is None:
        raise HTTPException(503, "Notification queue unavailable")
    try:
        accepted = await accept_notifications(db, envelope.get("value"))
    except Exception:
        raise HTTPException(503, "Notification queue unavailable")
    if not accepted:
        raise HTTPException(403, "Unknown notification subscription")
    return Response(status_code=202)


@router.get("/status")
async def graph_notification_status(current=Depends(get_current_admin_user)):
    db = get_database()
    namespace = onedrive_service.account_namespace
    record = await db.system_config.find_one({"_id": record_id(namespace)}) if db is not None and namespace else None
    return {"configured": bool(configured_url()), "state": (record or {}).get("state", "not_subscribed"),
            "expires_at": (record or {}).get("expires_at"),
            "last_notification_at": (record or {}).get("last_notification_at"),
            "last_sync_at": (record or {}).get("last_sync_at"),
            "last_error": (record or {}).get("last_error")}
