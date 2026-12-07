"""Provider-neutral validated contract for collected cloud activity."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.event import ActionEnum
from app.services.providers import normalize_provider


class EventOrigin(str, Enum):
    """Canonical provenance classification stored in ``EventModel.metadata['event_origin']``."""

    PROVIDER_AUDIT = "provider_audit"
    PROVIDER_ACTIVITY = "provider_activity"
    DELTA_METADATA_STATE_CHANGE = "delta_metadata_state_change"
    PROVIDER_WEBHOOK = "provider_webhook"
    APP_MEDIATED_ACTION = "app_mediated_action"
    PROXY_OBSERVED_ACTION = "proxy_observed_action"


class CollectionMethod(str, Enum):
    PROVIDER_AUDIT_RECORD = "provider_audit_record"
    PROVIDER_ACTIVITY = "provider_activity"
    WEBHOOK_NOTIFICATION = "webhook_notification"
    DELTA_STATE_CHANGE = "delta_state_change"
    # Explicit Graph polling label already present on persisted Graph events.
    # DELTA_STATE_CHANGE remains supported for existing adapters and documents.
    DELTA_POLLING = "delta_polling"
    APPLICATION_MEDIATED_ACTION = "application_mediated_action"
    PROXY_OBSERVED_ACTION = "proxy_observed_action"


COLLECTION_SOURCE = {
    CollectionMethod.PROVIDER_AUDIT_RECORD: "provider_audit",
    CollectionMethod.PROVIDER_ACTIVITY: "provider_api",
    CollectionMethod.WEBHOOK_NOTIFICATION: "provider_webhook",
    CollectionMethod.DELTA_STATE_CHANGE: "provider_api",
    CollectionMethod.DELTA_POLLING: "provider_api",
    CollectionMethod.APPLICATION_MEDIATED_ACTION: "application_action",
    CollectionMethod.PROXY_OBSERVED_ACTION: "saas_proxy",
}

COLLECTION_EVENT_ORIGIN = {
    CollectionMethod.PROVIDER_AUDIT_RECORD: EventOrigin.PROVIDER_AUDIT,
    CollectionMethod.PROVIDER_ACTIVITY: EventOrigin.PROVIDER_ACTIVITY,
    CollectionMethod.WEBHOOK_NOTIFICATION: EventOrigin.PROVIDER_WEBHOOK,
    CollectionMethod.DELTA_STATE_CHANGE: EventOrigin.DELTA_METADATA_STATE_CHANGE,
    CollectionMethod.DELTA_POLLING: EventOrigin.DELTA_METADATA_STATE_CHANGE,
    CollectionMethod.APPLICATION_MEDIATED_ACTION: EventOrigin.APP_MEDIATED_ACTION,
    CollectionMethod.PROXY_OBSERVED_ACTION: EventOrigin.PROXY_OBSERVED_ACTION,
}


class CloudActivityEvent(BaseModel):
    """Normalized collector input. Actor claims are always unverified at input;
    persistence can verify only through an account-scoped trusted mapping.
    """

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=2, max_length=64)
    account_namespace: str = Field(min_length=71, max_length=71)
    provider_event_id: Optional[str] = Field(default=None, min_length=1, max_length=256)
    event_type: str = Field(min_length=1, max_length=64)
    action: ActionEnum
    source: str = Field(min_length=1, max_length=32)
    resource_id: Optional[str] = Field(default=None, max_length=256)
    resource_type: Optional[str] = Field(default=None, max_length=64)
    actor_id: Optional[str] = Field(default=None, max_length=128)
    # Input is deliberately unverified. Persistence resolves actor_id through
    # the trusted account-scoped provider_identities mapping collection.
    identity_status: Literal["UNVERIFIED"] = "UNVERIFIED"
    identity_reason: Optional[str] = Field(default=None, max_length=64)
    occurred_at: datetime
    received_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_id: Optional[str] = Field(default=None, max_length=128)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    collection_method: CollectionMethod

    @field_validator("provider")
    @classmethod
    def canonical_provider(cls, value: str) -> str:
        value = value.strip().lower().replace(" ", "_")
        canonical = normalize_provider(value)
        if canonical != "unknown_saas":
            return canonical
        # Permit future providers while rejecting free-form or unsafe identifiers.
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", value):
            raise ValueError("provider must be a provider identifier")
        return value

    @field_validator("account_namespace")
    @classmethod
    def validate_account_namespace(cls, value: str) -> str:
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
            raise ValueError("account_namespace must be an opaque SHA-256 namespace")
        return value

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        value = value.strip().lower()
        if not value or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789._-" for ch in value):
            raise ValueError("event_type must be a lowercase dotted identifier")
        return value

    @field_validator("source")
    @classmethod
    def validate_source(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"provider_audit", "provider_webhook", "provider_api", "application_action", "saas_proxy"}:
            raise ValueError("unsupported cloud collection source")
        return value

    @field_validator("occurred_at", "received_at")
    @classmethod
    def normalize_datetime(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_identity_and_source(self) -> "CloudActivityEvent":
        if self.source != COLLECTION_SOURCE[self.collection_method]:
            raise ValueError("source does not match collection_method")
        return self
