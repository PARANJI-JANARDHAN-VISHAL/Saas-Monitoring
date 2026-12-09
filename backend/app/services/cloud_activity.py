"""Idempotent mapping from collector contract to the existing event pipeline."""

from __future__ import annotations

import hashlib
import inspect
import json
import uuid
from typing import Any, Optional

from app.models.cloud_activity import COLLECTION_EVENT_ORIGIN, CloudActivityEvent
from app.models.event import EventModel
from app.services import monitoring
from app.services.event_metadata_sanitizer import sanitize_event_field, sanitize_event_metadata
from app.services.monitoring import sanitize_metadata
from app.services.provider_identity import resolve_provider_identity


def provider_event_identifier(event: CloudActivityEvent) -> str:
    """Create deterministic provider/account-scoped IDs without raw IDs.

    Without a provider event ID, identical normalized same-second events can
    coalesce. Adapters should pass provider-issued IDs whenever available.
    Historical event documents and their IDs are never rewritten. Since the
    old unscoped IDs cannot identify an account safely, this version starts a
    new ID namespace; historical rows remain readable under their stored IDs.
    """
    if event.provider_event_id:
        identity: Any = {"provider_event_id": event.provider_event_id}
    else:
        identity = {
            "event_type": event.event_type,
            "action": event.action.value,
            "source": event.source,
            "resource_id": event.resource_id,
            "resource_type": event.resource_type,
            "actor_id": event.actor_id,
            "occurred_at": event.occurred_at.isoformat(),
            "metadata": sanitize_metadata(event.metadata),
        }
    canonical = json.dumps(
        {
            "provider": event.provider,
            "account_namespace": event.account_namespace,
            "identity": identity,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"cloud_{event.provider[:48]}_{digest}"


def _to_event_model(event: CloudActivityEvent, resolved_user_id: Optional[str] = None) -> EventModel:
    """Map an event after trusted, account-scoped identity resolution."""
    verified = bool(resolved_user_id)
    metadata = sanitize_event_metadata(event.metadata, strip_provenance=True)
    metadata.update({
        "provider_event_id": event.provider_event_id,
        "account_namespace": event.account_namespace,
        "resource_type": event.resource_type,
        "actor_id": event.actor_id,
        "identity_verified": verified,
        "identity_status": "VERIFIED" if verified else "UNVERIFIED",
        "identity_reason": "explicit_provider_mapping" if verified else (
            "missing_provider_actor" if not event.actor_id else "unmapped_provider_actor"
        ),
        "collection_method": event.collection_method.value,
        "event_origin": COLLECTION_EVENT_ORIGIN[event.collection_method].value,
    })
    metadata = {key: value for key, value in metadata.items() if value is not None}
    raw_resource_name = metadata.get("resource_name")
    resource_name = (
        sanitize_event_field(str(raw_resource_name)[:256], "resource_name")
        if isinstance(raw_resource_name, str) and raw_resource_name.strip()
        else None
    )
    return EventModel(
        event_id=provider_event_identifier(event),
        event_type=event.event_type,
        user_id=resolved_user_id if verified else None,
        source=event.source,
        saas_app=event.provider,
        action=event.action,
        resource_id=sanitize_event_field(event.resource_id, "resource_id"),
        resource_name=resource_name,
        timestamp=event.occurred_at,
        ingestion_timestamp=event.received_at,
        correlation_id=sanitize_event_field(
            event.correlation_id or str(uuid.uuid4()), "correlation_id"
        ),
        metadata=metadata,
    )


def to_event_model(event: CloudActivityEvent) -> EventModel:
    """Safe adapter-only preview; caller assertions never create verified identity."""
    return _to_event_model(event, None)


async def persist_cloud_activity(event: CloudActivityEvent) -> bool:
    """Resolve actors only through trusted mappings, then persist idempotently."""
    db = monitoring.get_database()
    resolved_user_id = await resolve_provider_identity(
        db,
        provider=event.provider,
        account_namespace_value=event.account_namespace,
        provider_actor_id=event.actor_id,
    )
    model = _to_event_model(event, resolved_user_id)
    if "preserve_ingestion_timestamp" in inspect.signature(monitoring.log_event).parameters:
        return await monitoring.log_event(
            model,
            preserve_ingestion_timestamp=True,
        )
    return await monitoring.log_event(model)
