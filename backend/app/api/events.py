import hashlib
import logging
import re
import traceback
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.core.dependencies import (
    ensure_self_or_admin,
    get_current_active_user,
    require_ingestion_key,
)
from app.database.mongodb import get_database
from app.models.cloud_activity import CollectionMethod, EventOrigin
from app.models.event import EventModel
from app.models.user import UserModel
from app.services.audit import record_audit
from app.services.event_metadata_sanitizer import (
    is_safe_event_id,
    sanitize_event_field,
    sanitize_event_metadata,
)
from app.services.monitoring import log_event
from app.services.provider_identity import safe_jira_display_name
from app.services.providers import normalize_provider
from app.services.token_validator import IdentityValidationStatus, verify_identity_proof

logger = logging.getLogger(__name__)
router = APIRouter()


class EventView(EventModel):
    """Read-only presentation field resolved from the application directory."""

    user_display_name: Optional[str] = None
    display_identity_status: Optional[str] = None


async def event_views(db, events: list[dict]) -> list[dict]:
    """Resolve current display mappings without rewriting stored identity evidence."""
    actor_keys = {}
    for event in events:
        meta = event.get("metadata") or {}
        if not event.get("user_id") and event.get("source") in {"provider_api", "provider_webhook"}:
            key = (event.get("saas_app"), meta.get("account_namespace"), meta.get("actor_id"))
            if all(isinstance(part, str) and part for part in key):
                actor_keys[key] = None
    if actor_keys:
        clauses = [
            {"provider": p, "account_namespace": n, "provider_actor_id": a}
            for p, n, a in actor_keys
        ]
        mappings = await db.provider_identities.find(
            {"active": True, "$or": clauses},
            {"_id": 0, "provider": 1, "account_namespace": 1, "provider_actor_id": 1, "user_id": 1},
        ).to_list(length=len(clauses))
        for mapping in mappings:
            key = (mapping.get("provider"), mapping.get("account_namespace"), mapping.get("provider_actor_id"))
            if key in actor_keys:
                actor_keys[key] = mapping.get("user_id")
    resolved = []
    for event in events:
        meta = event.get("metadata") or {}
        key = (event.get("saas_app"), meta.get("account_namespace"), meta.get("actor_id"))
        mapped = actor_keys.get(key) if all(isinstance(part, str) for part in key) and event.get("source") in {"provider_api", "provider_webhook"} else None
        resolved.append((event, event.get("user_id") or mapped, bool(mapped and not event.get("user_id"))))
    ids = {uid for _, uid, _ in resolved if isinstance(uid, str)}
    names = {}
    if ids:
        users = await db.users.find(
            {"user_id": {"$in": list(ids)}, "is_active": {"$ne": False}},
            {"_id": 0, "user_id": 1, "display_name": 1}
        ).to_list(length=len(ids))
        names = {user["user_id"]: user.get("display_name") for user in users if user.get("user_id")}
    views = []
    for event, uid, mapped in resolved:
        meta = event.get("metadata") or {}
        reported_name = None
        if (not uid and event.get("source") == "provider_webhook"
                and event.get("saas_app") == "jira"
                and str(event.get("event_type", "")).startswith("jira.")
                and meta.get("jira_actor_account_id")):
            reported_name = safe_jira_display_name(meta.get("jira_actor_display_name"))
        status = "CURRENT_MAPPING" if mapped and uid in names else None
        if reported_name:
            status = "PROVIDER_REPORTED"
        views.append({**event, "user_display_name": names.get(uid) or reported_name,
                      "display_identity_status": status})
    return views


class _DuplicateEventIdRedactionFilter(logging.Filter):
    """Keep duplicate diagnostics useful without writing caller IDs to logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if (
            record.name == "app.services.monitoring"
            and record.msg == "Duplicate event delivery ignored: %s"
        ):
            args = record.args if isinstance(record.args, tuple) else (record.args,)
            if args:
                digest = hashlib.sha256(str(args[0]).encode("utf-8")).hexdigest()[:12]
                record.args = (f"event-digest:{digest}",)
        return True


_monitoring_logger = logging.getLogger("app.services.monitoring")
if not any(isinstance(item, _DuplicateEventIdRedactionFilter) for item in _monitoring_logger.filters):
    _monitoring_logger.addFilter(_DuplicateEventIdRedactionFilter())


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
    if not is_safe_event_id(event.event_id):
        raise HTTPException(status_code=400, detail="Invalid event identifier")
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
        identity_reason_from_input = "identity_reason" in meta
    else:
        # If client attempted to forge VERIFIED status or identity_verified=True without valid proof
        if raw_status == IdentityValidationStatus.VERIFIED.value or meta.get("identity_verified") is True:
            logger.warning(
                "Security alert: Client submitted forged or unverified identity evidence for event digest %s",
                hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()[:12],
            )
            identity_status = IdentityValidationStatus.INVALID.value
            identity_reason = "forged_or_untrusted_identity_evidence"
            identity_reason_from_input = False
        elif raw_status in IdentityValidationStatus.__members__:
            identity_status = raw_status
            identity_reason = meta.get("identity_reason", "unverified_identity")
            identity_reason_from_input = "identity_reason" in meta
        else:
            identity_status = IdentityValidationStatus.UNVERIFIED.value
            identity_reason = meta.get("identity_reason", "unverified_identity")
            identity_reason_from_input = "identity_reason" in meta

        verified_user_id = None
        identity_verified = False

    event.source = "saas_proxy"
    event.saas_app = normalize_provider(event.saas_app)
    event.user_id = verified_user_id
    event.device_id = None
    event.session_id = sanitize_event_field(event.session_id, "session_id")
    event.resource_id = sanitize_event_field(event.resource_id, "resource_id")
    event.resource_name = sanitize_event_field(event.resource_name, "resource_name")
    event.correlation_id = sanitize_event_field(event.correlation_id, "correlation_id")
    event.schema_version = "1.0"
    event.timestamp = timestamp
    sanitized_meta = sanitize_event_metadata(event.metadata, strip_provenance=True)
    # If this reason came from input, use only its sanitized form. A server
    # decision such as forged-identity rejection retains its server reason.
    if identity_reason_from_input:
        identity_reason = sanitized_meta.get("identity_reason", identity_reason)
    event.application = (
        sanitize_event_metadata(event.application, strip_provenance=True)
        if event.application is not None else None
    )
    event.device_info = (
        sanitize_event_metadata(event.device_info, strip_provenance=True)
        if event.device_info is not None else None
    )
    event.metadata = {
        **sanitized_meta,
        # Provenance describes this authenticated ingestion path; never trust
        # the client-supplied metadata value (including proxy-generated JSON).
        "collection_method": CollectionMethod.PROXY_OBSERVED_ACTION.value,
        "event_origin": EventOrigin.PROXY_OBSERVED_ACTION.value,
        "identity_status": identity_status,
        "identity_verified": identity_verified,
        "identity_reason": identity_reason,
    }
    try:
        db = get_database()
        await _correlate_file_resource(db, event)
        # Correlation can enrich resource fields from synchronized file data;
        # sanitize those final values too before persistence.
        event.resource_id = sanitize_event_field(event.resource_id, "resource_id")
        event.resource_name = sanitize_event_field(event.resource_name, "resource_name")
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
                    frames = traceback.extract_tb(auto_risk_exc.__traceback__)
                    location = f"{frames[-1].name}:{frames[-1].lineno}" if frames else "unknown"
                    logger.warning(
                        "Auto risk evaluation failed for proxy event digest %s (%s at %s)",
                        hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()[:12],
                        type(auto_risk_exc).__name__,
                        location,
                    )
        return {
            "status": "success" if inserted else "duplicate",
            "event_id": event.event_id,
            "duplicate": not inserted,
            "identity_status": identity_status,
            "identity_verified": identity_verified,
            "user_id": verified_user_id,
        }
    except Exception as exc:
        # Exception messages can contain driver URLs or provider-controlled
        # input. Keep the failure class while avoiding raw exception text.
        frames = traceback.extract_tb(exc.__traceback__)
        location = f"{frames[-1].name}:{frames[-1].lineno}" if frames else "unknown"
        logger.error(
            "SaaS proxy event ingestion failed (%s at %s)",
            type(exc).__name__,
            location,
        )
        raise HTTPException(status_code=500, detail="Event ingestion failed")


@router.get("/events", response_model=List[EventView])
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
    return await event_views(db, await cursor.to_list(length=limit))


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
