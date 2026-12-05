import logging
import re
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.core.dependencies import (
    ensure_self_or_admin,
    get_current_active_user,
    require_ingestion_key,
)
from app.database.mongodb import get_database
from app.models.event import EventModel
from app.models.user import UserModel
from app.proxy.event_mapper import EventMapper
from app.services.audit import record_audit
from app.services.monitoring import log_event
from app.services.providers import normalize_provider
from app.services.token_validator import IdentityValidationStatus, verify_identity_proof

logger = logging.getLogger(__name__)
router = APIRouter()


async def _correlate_file_resource(db, event: EventModel) -> None:
    """Deterministically correlate a proxy event with a synced db.files record.

    Rules:
    - Never guess when multiple candidate files remain ambiguous or unsynced.
    - When resource_id is already present and resource_name is missing, enrich resource_name.
    - When resource_id is absent and resource_name is present, match exact source + name;
      if duplicate filenames exist, disambiguate using exact response_size. Bind resource_id
      only when exactly one match exists.
    """
    if db is None:
        return

    meta = dict(event.metadata or {})
    source = (event.saas_app or "").strip().lower()

    if event.resource_id:
        if not event.resource_name:
            candidates = [event.resource_id]
            if source and not event.resource_id.startswith(f"{source}_"):
                candidates.append(f"{source}_{event.resource_id}")
            file_doc = await db.files.find_one(
                {
                    "$or": [
                        {"file_id": {"$in": candidates}},
                        {"provider_file_id": event.resource_id},
                    ],
                    "available": {"$ne": False},
                }
            )
            if file_doc:
                event.resource_id = file_doc.get("file_id") or event.resource_id
                event.resource_name = file_doc.get("name")
                meta["resource_correlated"] = True
                meta["correlation_method"] = "file_id_lookup"
                event.metadata = meta
        return

    if not event.resource_name or not source:
        return

    if source == "google_drive":
        file_query = {
            "source": {"$in": ["google_drive", None]},
            "name": event.resource_name,
            "available": {"$ne": False},
        }
    elif source == "sharepoint":
        file_query = {
            "$or": [
                {"source": "sharepoint"},
                {"source": "onedrive", "site_id": {"$nin": [None, ""]}},
            ],
            "name": event.resource_name,
            "available": {"$ne": False},
        }
    else:
        file_query = {
            "source": source,
            "name": event.resource_name,
            "available": {"$ne": False},
        }
    matches = await db.files.find(file_query).to_list(length=10)

    if len(matches) == 1:
        event.resource_id = matches[0].get("file_id")
        event.resource_name = matches[0].get("name") or event.resource_name
        meta["resource_correlated"] = True
        meta["correlation_method"] = "exact_source_and_name"
        event.metadata = meta
        return

    if len(matches) > 1:
        raw_size = meta.get("response_size")
        try:
            resp_size = int(raw_size) if raw_size is not None else 0
        except (TypeError, ValueError):
            resp_size = 0
        if resp_size > 0:
            size_matches = [m for m in matches if m.get("size") == resp_size]
            if len(size_matches) == 1:
                event.resource_id = size_matches[0].get("file_id")
                event.resource_name = size_matches[0].get("name") or event.resource_name
                meta["resource_correlated"] = True
                meta["correlation_method"] = "exact_name_and_size"
                event.metadata = meta
                return
        meta["resource_correlated"] = False
        meta["correlation_method"] = "ambiguous_not_bound"
        event.metadata = meta
        return

    meta["resource_correlated"] = False
    meta["correlation_method"] = "unsynced_filename_only"
    event.metadata = meta


@router.post("/events", status_code=201, response_model=dict)
async def create_event(
    event: EventModel,
    request: Request,
    _: None = Depends(require_ingestion_key),
):
    """Ingest a SaaS proxy event using a server-side ingestion credential.

    The proxy session identity is explicitly marked unverified. ``user_id`` is
    cleared regardless of the payload so a proxy cannot impersonate a user.
    """
    now = datetime.now(timezone.utc)
    timestamp = event.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    timestamp = timestamp.astimezone(timezone.utc)
    if timestamp > now + timedelta(minutes=5):
        raise HTTPException(status_code=400, detail="Event timestamp is in the future")
    if timestamp < now - timedelta(days=365):
        raise HTTPException(status_code=400, detail="Event timestamp is too old")

    meta = event.metadata or {}
    raw_status = str(meta.get("identity_status", "UNVERIFIED")).upper()
    proof = meta.get("identity_proof")

    # Cryptographically verify proxy-generated identity evidence
    is_trusted_proof = verify_identity_proof(
        status=raw_status,
        user_id=event.user_id,
        session_id=event.session_id,
        provider=event.saas_app,
        proof=proof,
        event_id=event.event_id,
    )

    if raw_status == IdentityValidationStatus.VERIFIED.value and is_trusted_proof:
        # Legitimate verified identity generated by trusted proxy
        verified_user_id = event.user_id
        identity_status = IdentityValidationStatus.VERIFIED.value
        identity_verified = True
        identity_reason = meta.get("identity_reason", "verified_provider_jwt")
    else:
        # If client attempted to forge VERIFIED status or identity_verified=True without valid proof
        if raw_status == IdentityValidationStatus.VERIFIED.value or meta.get("identity_verified") is True:
            logger.warning(
                "Security alert: Client submitted forged or unverified identity evidence for event %s",
                event.event_id,
            )
            identity_status = IdentityValidationStatus.INVALID.value
            identity_reason = "forged_or_untrusted_identity_evidence"
        elif raw_status in IdentityValidationStatus.__members__:
            identity_status = raw_status
            identity_reason = meta.get("identity_reason", "unverified_identity")
        else:
            identity_status = IdentityValidationStatus.UNVERIFIED.value
            identity_reason = meta.get("identity_reason", "unverified_identity")

        verified_user_id = None
        identity_verified = False

    event.source = "saas_proxy"
    event.saas_app = normalize_provider(event.saas_app)
    event.user_id = verified_user_id
    event.device_id = None
    event.schema_version = "1.0"
    event.timestamp = timestamp
    sanitized_meta = dict(event.metadata or {})
    if isinstance(sanitized_meta.get("query"), str):
        sanitized_meta["query"] = EventMapper.sanitize_query(sanitized_meta["query"])
    event.metadata = {
        **sanitized_meta,
        "identity_status": identity_status,
        "identity_verified": identity_verified,
        "identity_reason": identity_reason,
    }
    try:
        db = get_database()
        await _correlate_file_resource(db, event)
        inserted = await log_event(event)
        if db is not None:
            await record_audit(
                db,
                "saas_proxy",
                "SERVICE",
                "event.ingested",
                "event",
                event.event_id,
                "success" if inserted else "duplicate",
                client_ip=request.client.host if request.client else None,
                metadata={"source": "saas_proxy", "identity_status": identity_status},
            )
            # When an authenticated verified user identity is present, trigger automatic risk & behavioral evaluation
            if inserted and verified_user_id:
                try:
                    from app.services.risk_pipeline import evaluate_persisted_endpoint_event
                    event_doc = await db.events.find_one({"event_id": event.event_id})
                    if event_doc:
                        await evaluate_persisted_endpoint_event(db, event_doc)
                except Exception as auto_risk_exc:
                    logger.warning("Auto risk evaluation failed for proxy event %s: %s", event.event_id, auto_risk_exc)
        return {
            "status": "success" if inserted else "duplicate",
            "event_id": event.event_id,
            "duplicate": not inserted,
            "identity_status": identity_status,
            "identity_verified": identity_verified,
            "user_id": verified_user_id,
        }
    except Exception:
        logger.exception("SaaS proxy event ingestion failed")
        raise HTTPException(status_code=500, detail="Event ingestion failed")


@router.get("/events", response_model=List[EventModel])
async def get_events(
    response: Response,
    limit: int = Query(50, ge=1, le=200),
    skip: int = Query(0, ge=0),
    user_id: Optional[str] = Query(None, max_length=64),
    device_id: Optional[str] = Query(None, max_length=128),
    source: Optional[str] = Query(None, max_length=32),
    saas_app: Optional[str] = Query(None, max_length=64),
    action: Optional[str] = Query(None, max_length=32),
    event_type: Optional[str] = Query(None, max_length=64),
    q: Optional[str] = Query(None, max_length=100),
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
    current_user: UserModel = Depends(get_current_active_user),
):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    if current_user.role in ("EDITOR", "VISITOR"):
        raise HTTPException(
            status_code=403,
            detail="Live Activity monitoring is restricted to SOC administrators.",
        )

    if start and end and start > end:
        raise HTTPException(status_code=400, detail="start must be before end")

    query: dict = {}
    if current_user.role == "ADMIN":
        if user_id:
            query["user_id"] = user_id
        if device_id:
            query["device_id"] = device_id
    else:
        query["user_id"] = current_user.user_id
    if source:
        query["source"] = source
    if saas_app:
        query["saas_app"] = normalize_provider(saas_app)
    if action:
        query["action"] = action
    if event_type:
        query["event_type"] = event_type
    if q:
        safe = re.escape(q)
        query["$or"] = [
            {"resource_id": {"$regex": safe, "$options": "i"}},
            {"resource_name": {"$regex": safe, "$options": "i"}},
            {"saas_app": {"$regex": safe, "$options": "i"}},
            {"application.name": {"$regex": safe, "$options": "i"}},
        ]
    if start or end:
        time_filter = {}
        if start:
            time_filter["$gte"] = start
        if end:
            time_filter["$lte"] = end
        query["timestamp"] = time_filter

    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    cursor = db.events.find(query).sort("timestamp", -1).skip(skip).limit(limit)
    return await cursor.to_list(length=limit)


@router.get("/events/{event_id}", response_model=EventModel)
async def get_event(event_id: str, current_user: UserModel = Depends(get_current_active_user)):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    event = await db.events.find_one({"event_id": event_id})
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    ensure_self_or_admin(current_user, event.get("user_id"))
    return event
