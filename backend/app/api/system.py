import asyncio
import os
import platform
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from app.core.config import settings
from app.core.dependencies import get_current_admin_user, require_admin_mfa_if_enabled
from app.database.mongodb import get_database
from app.metadata.vector import vector_service
from app.models.user import UserModel
from app.privacy.ocr import get_ocr_status
from app.privacy.presidio_analyzer import get_privacy_engine_status
from app.services.audit import record_audit, verify_audit_chain
from app.services.google_drive import drive_service
from app.services.graph_delta_sync import get_graph_collector_health
from app.services.google_drive_collector import get_collector_health as get_google_drive_activity_collector_health
from app.services.integration_health import get_google_drive_health, probe_google_drive
from app.services.jira import get_jira_status, is_jira_configured, probe_jira_connection
from app.services.onedrive import onedrive_service
from app.services.memory_monitor import memory_health
from app.services.slack import get_slack_status, is_slack_configured, probe_slack_connection

router = APIRouter()

START_TIME = datetime.now(timezone.utc)
APP_VERSION = "2.0.0"


@router.get("/system/health")
async def system_health(current_user: UserModel = Depends(get_current_admin_user)):
    """Operational health detail for SOC administrators.

    Values are measured from the live database; unavailable collections are
    reported as null rather than silently replaced with synthetic numbers.
    """
    db = get_database()

    async def count(collection: str, query: Optional[dict] = None) -> Optional[int]:
        if db is None:
            return None
        try:
            return await db[collection].count_documents(query or {})
        except Exception:
            return None

    database_ok = False
    if db is not None:
        try:
            await db.command("ping")
            database_ok = True
        except Exception:
            database_ok = False

    now = datetime.now(timezone.utc)
    stale_cutoff = now.timestamp() - settings.AGENT_HEARTBEAT_STALE_SECONDS
    active_devices = await count("devices", {"status": "ACTIVE"})
    stale_devices = 0
    if db is not None and active_devices:
        try:
            stale_devices = await db.devices.count_documents(
                {
                    "status": "ACTIVE",
                    "last_heartbeat": {"$lt": datetime.fromtimestamp(stale_cutoff, tz=timezone.utc)},
                }
            )
        except Exception:
            stale_devices = 0

    # Perform a real runtime probe (not just a package-presence check) so the
    # console can never display AVAILABLE without a successful engine build.
    pii_status = await asyncio.to_thread(get_privacy_engine_status, True)
    google_drive_status = await get_google_drive_health(db)
    google_drive_activity_status = await get_google_drive_activity_collector_health(db)
    graph_collector_status = await get_graph_collector_health(db)

    return {
        "version": APP_VERSION,
        "server_time": now,
        "uptime_seconds": int((now - START_TIME).total_seconds()),
        "environment": settings.APP_ENV,
        "database": {
            "connected": database_ok,
            "name": settings.MONGO_DB_NAME,
            "collections": {
                "users": await count("users"),
                "devices": await count("devices"),
                "events": await count("events"),
                "alerts": await count("alerts"),
                "incidents": await count("incidents"),
                "pii_findings": await count("pii_findings"),
                "anomalies": await count("anomalies"),
                "risk_assessments": await count("risk_assessments"),
                "enforcement_responses": await count("enforcement_responses"),
                "audit_logs": await count("audit_logs"),
            },
        },
        "devices": {
            "active": active_devices,
            "revoked": await count("devices", {"status": "REVOKED"}),
            "stale": stale_devices,
            "stale_after_seconds": settings.AGENT_HEARTBEAT_STALE_SECONDS,
        },
        "privacy_engine": pii_status,
        "ocr_engine": get_ocr_status(),
        "risk_engine": {"auto_enabled": settings.AUTO_RISK_ENABLED},
        "retention": {
            "events_days": settings.EVENT_RETENTION_DAYS,
            "audit_days": settings.AUDIT_RETENTION_DAYS,
        },
        "integrations": {
            "slack_configured": is_slack_configured(),
            "jira_configured": is_jira_configured(),
            "google_drive_configured": drive_service.is_configured(),
            "onedrive_configured": onedrive_service.is_configured(),
            "slack": get_slack_status(),
            "jira": get_jira_status(),
            "google_drive": google_drive_status,
            "google_drive_activity_collector": google_drive_activity_status,
            "onedrive": onedrive_service.get_status(),
            "pinecone": vector_service.get_status(),
        },
        "graph_collector": graph_collector_status,
        "memory": await memory_health(db),
        "runtime": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
    }


@router.post("/system/integrations/slack/test")
async def test_slack_integration(
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Deliver one real Slack test message and report the measured result.

    Credentials are never returned. When no webhook is configured the response
    is ``not_configured`` and nothing is sent.
    """
    return await asyncio.to_thread(probe_slack_connection)


@router.post("/system/integrations/jira/test")
async def test_jira_integration(
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Verify Jira credentials with a read-only ``/myself`` API call.

    This does not create an issue. Credentials are never returned.
    """
    return await asyncio.to_thread(probe_jira_connection)


@router.post("/system/integrations/google-drive/test")
async def test_google_drive_integration(
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Verify Google Drive credentials and shared-folder access.

    Performs one read-only folder lookup and never lists or downloads files.
    Credentials and the folder ID are never returned.
    """
    await asyncio.to_thread(probe_google_drive)
    return await get_google_drive_health(get_database())


@router.post("/system/integrations/onedrive/test")
async def test_onedrive_integration(
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Verify Microsoft Graph credentials with a read-only drive lookup.

    Never lists or downloads files and never returns credentials.
    """
    status = await asyncio.to_thread(onedrive_service.probe_connection)
    db = get_database()
    if db is not None:
        await onedrive_service.sync_token_state_to_db(db)
    return status


@router.post("/system/integrations/pinecone/test")
async def test_pinecone_integration(
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Verify Pinecone credentials with a read-only index statistics call.

    Never returns the API key or index vectors.
    """
    return await asyncio.to_thread(vector_service.probe_connection)


@router.get("/system/audit-logs")
async def get_audit_logs(
    limit: int = Query(100, ge=1, le=500),
    skip: int = Query(0, ge=0),
    actor_id: Optional[str] = Query(default=None, max_length=64),
    action: Optional[str] = Query(default=None, max_length=64),
    target_type: Optional[str] = Query(default=None, max_length=64),
    current_user: UserModel = Depends(get_current_admin_user),
):
    """Append-only audit trail. Tokens and payload contents are never stored."""
    db = get_database()
    query: dict = {}
    if actor_id:
        query["actor_id"] = actor_id
    if action:
        query["action"] = action
    if target_type:
        query["target_type"] = target_type

    cursor = db.audit_logs.find(query).sort("timestamp", -1).skip(skip).limit(limit)
    logs = await cursor.to_list(length=limit)
    for entry in logs:
        entry["_id"] = str(entry["_id"])
    return logs


@router.get("/system/consent-history")
async def get_consent_history(
    limit: int = Query(100, ge=1, le=500),
    user_id: Optional[str] = Query(default=None, max_length=64),
    current_user: UserModel = Depends(get_current_admin_user),
):
    db = get_database()
    query: dict = {}
    if user_id:
        query["user_id"] = user_id
    cursor = db.consent_history.find(query).sort("timestamp", -1).limit(limit)
    history = await cursor.to_list(length=limit)
    for entry in history:
        entry["_id"] = str(entry["_id"])
    return history


@router.get("/system/audit-logs/verify")
async def verify_audit_log_integrity(
    limit: int = Query(1000, ge=1, le=5000),
    current_user: UserModel = Depends(get_current_admin_user),
):
    """Verify cryptographic SHA-256 hash chain integrity across audit log entries (ADMIN only)."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    return await verify_audit_chain(db, limit=limit)


class ProxyConfigPayload(BaseModel):
    allowed_saas_domains: List[str] = ["drive.google.com", "www.googleapis.com", "graph.microsoft.com", "127.0.0.1", "localhost"]
    sni_bypass_enabled: bool = True
    redact_authorization_headers: bool = True
    require_tls_pfs: bool = True


@router.get("/system/proxy-config")
async def get_proxy_config(
    current_user: UserModel = Depends(get_current_admin_user),
):
    """Retrieve enterprise proxy selective-interception and TLS/PFS security settings (ADMIN only)."""
    db = get_database()
    stored = await db.system_config.find_one({"key": "proxy_security_config"}, {"_id": 0}) if db is not None else None
    if stored:
        return stored
    defaults = ProxyConfigPayload().model_dump()
    return {"key": "proxy_security_config", **defaults, "updated_at": None, "updated_by": None}


@router.put("/system/proxy-config")
async def update_proxy_config(
    payload: ProxyConfigPayload,
    request: Request,
    current_user: UserModel = Depends(require_admin_mfa_if_enabled),
):
    """Update enterprise proxy allowlist / SNI bypass configuration (ADMIN + MFA when enabled)."""
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    now = datetime.now(timezone.utc)
    cleaned_domains = sorted({d.strip().lower() for d in payload.allowed_saas_domains if d.strip()})
    config_doc = {
        "key": "proxy_security_config",
        "allowed_saas_domains": cleaned_domains,
        "sni_bypass_enabled": payload.sni_bypass_enabled,
        "redact_authorization_headers": payload.redact_authorization_headers,
        "require_tls_pfs": payload.require_tls_pfs,
        "updated_at": now,
        "updated_by": current_user.user_id,
    }
    await db.system_config.update_one(
        {"key": "proxy_security_config"},
        {"$set": config_doc},
        upsert=True,
    )
    await record_audit(
        db,
        current_user.user_id,
        current_user.role,
        "proxy.config_updated",
        "system_config",
        "proxy_security_config",
        "success",
        metadata={
            "domain_count": len(cleaned_domains),
            "sni_bypass_enabled": payload.sni_bypass_enabled,
            "mfa_verified": getattr(current_user, "mfa_enabled", False),
        },
        client_ip=request.client.host if request.client else None,
    )
    return config_doc
