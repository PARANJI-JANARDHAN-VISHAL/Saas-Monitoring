"""Persistence, revision, secret-access and consistency tests for collector state."""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.services.cloud_collector_state import (
    CollectorStateDecryptionError, CollectorStateUpdate, collector_state_key,
    get_cursor_checkpoint, get_subscription_secret, load_collector_state,
    save_collector_state,
)


@pytest.mark.asyncio
async def test_collector_state_revision_secret_separation_and_lag(db):
    now = datetime.now(timezone.utc)
    cursor, subscription = "opaque-cursor-secret", "subscription-secret"
    rev = await save_collector_state(db, "onedrive", "tenant-a", CollectorStateUpdate(
        status="healthy", last_event_occurred=now-timedelta(seconds=8), last_event_received=now,
    ), expected_revision=0, cursor_checkpoint=cursor, subscription_secret=subscription,
       retry_increment=2, now=now)
    assert rev == 1
    stored = await db.system_config.find_one({"key": collector_state_key("onedrive", "tenant-a")})
    assert stored["collection_lag_seconds"] == pytest.approx(8)
    assert stored["cursor_checkpoint_reference"].startswith("sha256:")
    assert cursor not in json.dumps(stored, default=str) and subscription not in json.dumps(stored, default=str)
    safe = await load_collector_state(db, "onedrive", "tenant-a")
    assert "cursor_checkpoint" not in safe and "subscription_secret" not in safe
    assert "cursor_checkpoint_enc" not in safe and "subscription_secret_enc" not in safe
    assert await get_cursor_checkpoint(db, "onedrive", "tenant-a") == cursor
    assert await get_subscription_secret(db, "onedrive", "tenant-a") == subscription
    assert await save_collector_state(db, "onedrive", "tenant-a", CollectorStateUpdate(status="idle"), expected_revision=0) is None
    # Status-only patch preserves cursor and checkpoint reference; retries only increase.
    assert await save_collector_state(db, "onedrive", "tenant-a", CollectorStateUpdate(status="idle"), expected_revision=1, retry_increment=1) == 2
    after = await db.system_config.find_one({"key": collector_state_key("onedrive", "tenant-a")})
    assert after["cursor_checkpoint_reference"] == stored["cursor_checkpoint_reference"]
    assert after["cursor_checkpoint_enc"] == stored["cursor_checkpoint_enc"]
    assert after["retry_count"] == 3


@pytest.mark.asyncio
async def test_concurrent_revision_cas_and_account_isolation(db):
    update = CollectorStateUpdate(status="healthy")
    results = await asyncio.gather(*[
        save_collector_state(db, "onedrive", "tenant-a", update, expected_revision=0),
        save_collector_state(db, "onedrive", "tenant-a", update, expected_revision=0),
    ])
    assert sorted(value is not None for value in results) == [False, True]
    assert await save_collector_state(db, "onedrive", "tenant-b", update, expected_revision=0) == 1
    assert collector_state_key("onedrive", "tenant-a") != collector_state_key("onedrive", "tenant-b")


@pytest.mark.asyncio
async def test_tampered_secret_fails_closed(db):
    await save_collector_state(db, "onedrive", "tenant-a", CollectorStateUpdate(status="healthy"),
                               expected_revision=0, cursor_checkpoint="cursor")
    key = collector_state_key("onedrive", "tenant-a")
    await db.system_config.update_one({"key": key}, {"$set": {"cursor_checkpoint_enc": "v1:tampered"}})
    with pytest.raises(CollectorStateDecryptionError):
        await get_cursor_checkpoint(db, "onedrive", "tenant-a")


def test_state_contract_rejects_caller_owned_lag_checkpoint_and_retry():
    with pytest.raises(ValidationError):
        CollectorStateUpdate(collection_lag_seconds=100)
    with pytest.raises(ValidationError):
        CollectorStateUpdate(cursor_checkpoint_reference="caller-value")
    with pytest.raises(ValidationError):
        CollectorStateUpdate(retry_count=0)
