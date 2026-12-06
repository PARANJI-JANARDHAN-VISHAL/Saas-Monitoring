"""Contract and persistence tests for provider-neutral cloud activity."""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.models.cloud_activity import CloudActivityEvent, CollectionMethod
from app.models.event import ActionEnum
from app.services import cloud_activity, monitoring
from app.services.provider_identity import account_namespace


def make_cloud_event(**overrides):
    values = {
        "provider": "google_drive",
        "account_namespace": account_namespace("google_drive", "tenant-a"),
        "provider_event_id": "provider-event-123",
        "event_type": "saas.activity",
        "action": ActionEnum.UPLOAD,
        "source": "provider_audit",
        "resource_id": "file-123",
        "resource_type": "file",
        "actor_id": "provider-actor-1",
        "identity_status": "UNVERIFIED",
        "occurred_at": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        "received_at": datetime(2026, 1, 2, 3, 5, 5, tzinfo=timezone.utc),
        "correlation_id": "corr-123",
        "metadata": {"safe_field": "ok"},
        "collection_method": CollectionMethod.PROVIDER_AUDIT_RECORD,
    }
    values.update(overrides)
    return CloudActivityEvent(**values)


def test_contract_validates_provider_event_source_and_identity():
    assert make_cloud_event(provider="OneDrive").provider == "onedrive"
    with pytest.raises(ValidationError):
        make_cloud_event(source="provider_api")
    with pytest.raises(ValidationError):
        make_cloud_event(identity_status="VERIFIED", actor_id=None)
    with pytest.raises(ValidationError):
        make_cloud_event(identity_status="GUESS")
    with pytest.raises(ValidationError):
        make_cloud_event(event_type="File Created")


def test_timestamp_and_collection_method_mapping_preserve_contract():
    event = make_cloud_event()
    mapped = cloud_activity.to_event_model(event)
    assert mapped.timestamp == event.occurred_at
    assert mapped.ingestion_timestamp == event.received_at
    assert mapped.source == "provider_audit"
    assert mapped.metadata["collection_method"] == "provider_audit_record"
    assert mapped.metadata["resource_type"] == "file"

    webhook = make_cloud_event(
        provider_event_id="webhook-1",
        collection_method=CollectionMethod.WEBHOOK_NOTIFICATION,
        source="provider_webhook",
    )
    delta = make_cloud_event(
        provider_event_id="delta-1",
        collection_method=CollectionMethod.DELTA_STATE_CHANGE,
        source="provider_api",
    )
    action = make_cloud_event(
        provider_event_id="action-1",
        collection_method=CollectionMethod.APPLICATION_MEDIATED_ACTION,
        source="application_action",
    )
    assert [cloud_activity.to_event_model(item).source for item in (webhook, delta, action)] == [
        "provider_webhook", "provider_api", "application_action"
    ]


@pytest.mark.asyncio
async def test_identity_is_only_bound_through_explicit_provider_mapping(db, monkeypatch):
    await db.users.insert_one({"user_id": "internal-7"})
    await db.provider_identities.insert_one({
            "provider": "google_drive", "account_namespace": account_namespace("google_drive", "tenant-a"),
            "provider_actor_id": "provider-actor-1", "user_id": "internal-7", "active": True,
    })
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    mapped = make_cloud_event(provider_event_id="mapped")
    assert await cloud_activity.persist_cloud_activity(mapped)
    other_account = make_cloud_event(provider_event_id="other", account_namespace=account_namespace("google_drive", "tenant-b"))
    assert await cloud_activity.persist_cloud_activity(other_account)
    row = await db.events.find_one({"event_id": cloud_activity.provider_event_identifier(mapped)})
    other = await db.events.find_one({"event_id": cloud_activity.provider_event_identifier(other_account)})
    assert row["user_id"] == "internal-7"
    assert other["user_id"] is None
    unverified = cloud_activity.to_event_model(make_cloud_event())
    assert unverified.user_id is None
    assert unverified.metadata["actor_id"] == "provider-actor-1"
    assert unverified.metadata["identity_status"] == "UNVERIFIED"
    assert unverified.metadata["identity_verified"] is False


def test_provider_event_ids_are_replay_safe_and_namespaced():
    original = make_cloud_event()
    replay = make_cloud_event(provider="google_drive")
    same_id_other_provider = make_cloud_event(provider="box")
    assert cloud_activity.provider_event_identifier(original) == cloud_activity.provider_event_identifier(replay)
    assert cloud_activity.provider_event_identifier(original) != cloud_activity.provider_event_identifier(same_id_other_provider)
    assert cloud_activity.provider_event_identifier(original) != cloud_activity.provider_event_identifier(
        make_cloud_event(account_namespace=account_namespace("google_drive", "tenant-b")))


def test_missing_provider_event_id_uses_deterministic_fallback():
    first = make_cloud_event(provider_event_id=None)
    replay = make_cloud_event(provider_event_id=None, correlation_id="different-request")
    changed = make_cloud_event(provider_event_id=None, resource_id="different-file")
    assert cloud_activity.provider_event_identifier(first) == cloud_activity.provider_event_identifier(replay)
    assert cloud_activity.provider_event_identifier(first) != cloud_activity.provider_event_identifier(changed)
    assert cloud_activity.provider_event_identifier(first) != cloud_activity.provider_event_identifier(
        make_cloud_event(provider_event_id=None, account_namespace=account_namespace("google_drive", "tenant-b")))


@pytest.mark.asyncio
async def test_cloud_event_persistence_deduplicates_replays_and_preserves_times(db, monkeypatch, caplog):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    event = make_cloud_event()
    assert await cloud_activity.persist_cloud_activity(event) is True
    assert await cloud_activity.persist_cloud_activity(event) is False
    stored = await db.events.find_one({"event_id": cloud_activity.provider_event_identifier(event)})
    assert await db.events.count_documents({"event_id": stored["event_id"]}) == 1
    assert stored["timestamp"] == event.occurred_at
    assert stored["ingestion_timestamp"] == event.received_at

    unsafe = make_cloud_event(metadata={"filename": "private-name.txt", "access_token": "secret-token"})
    await cloud_activity.persist_cloud_activity(unsafe)
    assert "private-name.txt" not in caplog.text
    assert "secret-token" not in caplog.text


def test_cloud_activity_metadata_is_sanitized_and_bounded():
    event = make_cloud_event(metadata={"safe": "x" * 900, "access_token": "do-not-persist"})
    mapped = cloud_activity.to_event_model(event)
    cleaned = monitoring.sanitize_metadata(mapped.metadata)
    assert len(cleaned["safe"]) <= monitoring.MAX_STRING_LENGTH
    assert cleaned["access_token"] == "[REDACTED]"
