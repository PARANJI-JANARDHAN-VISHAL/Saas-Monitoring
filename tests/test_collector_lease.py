"""Tests for the MongoDB-backed distributed collector lease and fencing foundation.

Designed to run cleanly against both MockDatabase (default test mode) and
real MongoDB (``TEST_USE_REAL_MONGO=1``).
"""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from unittest.mock import AsyncMock, MagicMock

import pytest
from pymongo.errors import NetworkTimeout, PyMongoError, ServerSelectionTimeoutError

from app.services.cloud_collector_state import (
    CollectorStateUpdate,
    collector_state_key,
    load_collector_state,
    save_collector_state,
)
from app.services.collector_lease import (
    LEASE_KEY_PREFIX,
    LEASE_RECORD_TYPE,
    LEASE_STATE_ACTIVE,
    LEASE_STATE_RELEASED,
    CollectorLeaseTarget,
    acquire_lease,
    commit_fenced_collector_state,
    commit_fenced_document,
    generate_worker_id,
    inspect_lease,
    release_lease,
    renew_lease,
    verify_lease,
)


def _target(
    provider: str = "onedrive",
    account_id: str = "tenant-alpha",
    resource_scope: str = "drive-001",
) -> CollectorLeaseTarget:
    return CollectorLeaseTarget.from_account(provider, account_id, resource_scope=resource_scope)


# ---------------------------------------------------------------------------
# Identity, key opaqueness, and validation
# ---------------------------------------------------------------------------


def test_worker_id_generation_is_unique_and_bounded():
    ids = {generate_worker_id("collector") for _ in range(25)}
    assert len(ids) == 25
    for worker_id in ids:
        assert 1 <= len(worker_id) <= 128
        assert worker_id.startswith("collector:")


def test_lease_target_key_is_deterministic_opaque_and_isolated():
    t1 = _target("onedrive", "secret-tenant-123", "secret-drive-xyz")
    t2 = _target("onedrive", "secret-tenant-123", "secret-drive-xyz")
    t3 = _target("onedrive", "secret-tenant-123", "secret-drive-other")
    t4 = _target("google_drive", "secret-tenant-123", "secret-drive-xyz")

    assert t1.lease_key == t2.lease_key
    assert t1.lease_key.startswith(LEASE_KEY_PREFIX)
    assert "secret-tenant-123" not in t1.lease_key
    assert "secret-drive-xyz" not in t1.lease_key
    assert t1.lease_key != t3.lease_key
    assert t1.lease_key != t4.lease_key


@pytest.mark.asyncio
async def test_validation_rejects_invalid_owner_and_ttl(db):
    target = _target()
    with pytest.raises(ValueError):
        await acquire_lease(db, target, "bad owner with spaces")
    with pytest.raises(ValueError):
        await acquire_lease(db, target, "")
    with pytest.raises(ValueError):
        await acquire_lease(db, target, "worker-1", ttl_seconds=0)
    with pytest.raises(ValueError):
        await acquire_lease(db, target, "worker-1", ttl_seconds=99999)
    with pytest.raises(ValueError):
        await acquire_lease(db, target, "worker-1", ttl_seconds=True)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Atomic acquisition & concurrency races
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_two_workers_racing_to_acquire_same_lease_have_exactly_one_owner(db):
    target = _target(resource_scope="race-two")
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    res_a, res_b = await asyncio.gather(
        acquire_lease(db, target, "worker-a", ttl_seconds=30, now=now),
        acquire_lease(db, target, "worker-b", ttl_seconds=30, now=now),
    )

    winners = [r for r in (res_a, res_b) if r.acquired]
    losers = [r for r in (res_a, res_b) if not r.acquired]

    assert len(winners) == 1
    assert len(losers) == 1
    assert losers[0].lease is None
    assert losers[0].reason == "held_by_other"

    winner = winners[0].lease
    assert winner is not None
    assert winner.fencing_token == 1
    assert winner.expires_at == now + timedelta(seconds=30)

    stored = await inspect_lease(db, target)
    assert stored is not None
    assert stored["owner_id"] == winner.owner_id
    assert stored["fencing_token"] == 1
    assert stored["state"] == LEASE_STATE_ACTIVE
    assert stored["record_type"] == LEASE_RECORD_TYPE


@pytest.mark.asyncio
async def test_many_workers_racing_initial_and_expired_takeover(db):
    target = _target(resource_scope="race-many")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    # 10 workers race for initial acquisition
    results = await asyncio.gather(
        *[acquire_lease(db, target, f"worker-{i}", ttl_seconds=15, now=t0) for i in range(10)]
    )
    winners = [r for r in results if r.acquired]
    assert len(winners) == 1
    first_lease = winners[0].lease
    assert first_lease is not None
    assert first_lease.fencing_token == 1

    # 10 workers race immediately after expiration
    t_expired = t0 + timedelta(seconds=16)
    takeover_results = await asyncio.gather(
        *[acquire_lease(db, target, f"takeover-{i}", ttl_seconds=15, now=t_expired) for i in range(10)]
    )
    takeover_winners = [r for r in takeover_results if r.acquired]
    assert len(takeover_winners) == 1
    second_lease = takeover_winners[0].lease
    assert second_lease is not None
    assert second_lease.fencing_token == 2
    assert second_lease.owner_id.startswith("takeover-")


# ---------------------------------------------------------------------------
# Renewal, release, expiration, and monotonic fencing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_owner_can_renew_and_release_own_lease_with_monotonic_fencing(db):
    target = _target(resource_scope="renew-release")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    acq = await acquire_lease(db, target, "worker-1", ttl_seconds=30, now=t0)
    assert acq.acquired and acq.lease is not None
    lease = acq.lease
    assert lease.fencing_token == 1
    assert await verify_lease(db, lease, now=t0 + timedelta(seconds=10)) is True

    # Renew at t0 + 20s -> extends expiry without changing fencing_token
    t_renew = t0 + timedelta(seconds=20)
    ren = await renew_lease(db, lease, ttl_seconds=30, now=t_renew)
    assert ren.renewed is True
    assert ren.lease is not None
    assert ren.lease.fencing_token == 1
    assert ren.lease.owner_id == "worker-1"
    assert ren.lease.expires_at == t_renew + timedelta(seconds=30)

    # Another worker still cannot acquire while renewed lease is active
    contender = await acquire_lease(db, target, "worker-2", ttl_seconds=30, now=t0 + timedelta(seconds=35))
    assert contender.acquired is False
    assert contender.reason == "held_by_other"

    # Owner releases cleanly
    t_rel = t0 + timedelta(seconds=40)
    rel = await release_lease(db, ren.lease, now=t_rel)
    assert rel.released is True
    assert rel.reason == "released"

    # Document is preserved with state=released and fencing_token=1
    stored = await inspect_lease(db, target)
    assert stored is not None
    assert stored["state"] == LEASE_STATE_RELEASED
    assert stored["owner_id"] is None
    assert stored["fencing_token"] == 1

    # Re-releasing by the same owner is rejected
    rel_again = await release_lease(db, ren.lease, now=t_rel)
    assert rel_again.released is False

    # Next worker acquires immediately with fencing_token == 2
    acq2 = await acquire_lease(db, target, "worker-2", ttl_seconds=30, now=t_rel)
    assert acq2.acquired is True
    assert acq2.lease is not None
    assert acq2.lease.owner_id == "worker-2"
    assert acq2.lease.fencing_token == 2


@pytest.mark.asyncio
async def test_expired_lease_reacquisition_and_stale_owner_rejection(db):
    target = _target(resource_scope="expiry-takeover")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    acq1 = await acquire_lease(db, target, "worker-old", ttl_seconds=20, now=t0)
    assert acq1.acquired and acq1.lease is not None
    old_lease = acq1.lease
    assert old_lease.fencing_token == 1

    # Expired owner cannot renew even before anyone else takes over
    t_exp = t0 + timedelta(seconds=20)
    stale_renew_before = await renew_lease(db, old_lease, now=t_exp)
    assert stale_renew_before.renewed is False
    assert stale_renew_before.reason == "stale_lease"
    assert await verify_lease(db, old_lease, now=t_exp) is False

    # New worker acquires expired lease -> fencing generation advances to 2
    acq2 = await acquire_lease(db, target, "worker-new", ttl_seconds=20, now=t_exp)
    assert acq2.acquired and acq2.lease is not None
    new_lease = acq2.lease
    assert new_lease.owner_id == "worker-new"
    assert new_lease.fencing_token == 2

    # Old owner cannot renew or release the newer owner's lease (even with earlier timestamp)
    stale_renew = await renew_lease(db, old_lease, now=t_exp + timedelta(seconds=1))
    assert stale_renew.renewed is False
    assert stale_renew.reason == "stale_lease"

    stale_release = await release_lease(db, old_lease, now=t_exp + timedelta(seconds=1))
    assert stale_release.released is False
    assert stale_release.reason == "stale_lease"

    # Newer owner still holds the lease intact
    assert await verify_lease(db, new_lease, now=t_exp + timedelta(seconds=5)) is True
    stored = await inspect_lease(db, target)
    assert stored is not None
    assert stored["owner_id"] == "worker-new"
    assert stored["fencing_token"] == 2
    assert stored["state"] == LEASE_STATE_ACTIVE


# ---------------------------------------------------------------------------
# Fencing enforcement at protected-state commit time
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_old_fencing_generation_cannot_commit_collector_state(db):
    account_id = "tenant-fenced"
    target = _target("onedrive", account_id, resource_scope="default")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    # Worker 1 acquires generation 1 and commits revision 1
    acq1 = await acquire_lease(db, target, "worker-1", ttl_seconds=10, now=t0)
    assert acq1.acquired and acq1.lease is not None
    lease1 = acq1.lease

    commit1 = await commit_fenced_collector_state(
        db,
        lease1,
        account_id,
        CollectorStateUpdate(status="running"),
        expected_revision=0,
        cursor_checkpoint="cursor-gen-1",
        now=t0 + timedelta(seconds=1),
    )
    assert commit1.committed is True
    assert commit1.revision == 1
    assert commit1.fencing_token == 1

    # Lease expires; Worker 2 acquires generation 2
    t_takeover = t0 + timedelta(seconds=15)
    acq2 = await acquire_lease(db, target, "worker-2", ttl_seconds=30, now=t_takeover)
    assert acq2.acquired and acq2.lease is not None
    lease2 = acq2.lease
    assert lease2.fencing_token == 2

    # Stale Worker 1 attempts to commit BEFORE Worker 2 has written state -> rejected via stale_lease
    stale_commit_before = await commit_fenced_collector_state(
        db,
        lease1,
        account_id,
        CollectorStateUpdate(status="error"),
        expected_revision=1,
        now=t_takeover + timedelta(seconds=1),
    )
    assert stale_commit_before.committed is False
    assert stale_commit_before.reason == "stale_lease"

    # Worker 2 commits revision 2 with fencing_token=2
    commit2 = await commit_fenced_collector_state(
        db,
        lease2,
        account_id,
        CollectorStateUpdate(status="healthy"),
        expected_revision=1,
        cursor_checkpoint="cursor-gen-2",
        now=t_takeover + timedelta(seconds=2),
    )
    assert commit2.committed is True
    assert commit2.revision == 2
    assert commit2.fencing_token == 2

    # Even bypassing verify_lease and calling save_collector_state directly with
    # the current revision (2) but old fencing_token (1), MongoDB rejects the write!
    direct_stale = await save_collector_state(
        db,
        "onedrive",
        account_id,
        CollectorStateUpdate(status="error"),
        expected_revision=2,
        fencing_token=1,
        now=t_takeover + timedelta(seconds=3),
    )
    assert direct_stale is None

    # Protected state remains at Worker 2's committed state
    state = await load_collector_state(db, "onedrive", account_id)
    assert state is not None
    assert state["status"] == "healthy"
    assert state["revision"] == 2
    assert state["fencing_token"] == 2


@pytest.mark.asyncio
async def test_fenced_document_commit_rejects_stale_generation_and_lease_overwrite(db):
    target = _target("onedrive", "tenant-doc", resource_scope="drive-doc")
    state_key = target.lease_key
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    acq1 = await acquire_lease(db, target, "worker-1", ttl_seconds=10, now=t0)
    assert acq1.acquired and acq1.lease is not None
    lease1 = acq1.lease

    # Writes must target the co-located lease/state document.
    with pytest.raises(ValueError):
        await commit_fenced_document(db, lease1, f"{LEASE_KEY_PREFIX}other", {"val": 1}, now=t0)

    c1 = await commit_fenced_document(db, lease1, state_key, {"checkpoint": "v1"}, now=t0 + timedelta(seconds=1))
    assert c1.committed is True
    assert c1.fencing_token == 1

    # Expire and reacquire with worker-2 (gen 2)
    t2 = t0 + timedelta(seconds=12)
    acq2 = await acquire_lease(db, target, "worker-2", ttl_seconds=20, now=t2)
    assert acq2.acquired and acq2.lease is not None
    lease2 = acq2.lease
    assert lease2.fencing_token == 2

    c2 = await commit_fenced_document(db, lease2, state_key, {"checkpoint": "v2"}, now=t2 + timedelta(seconds=1))
    assert c2.committed is True
    assert c2.fencing_token == 2

    # Stale worker-1 cannot commit
    stale = await commit_fenced_document(db, lease1, state_key, {"checkpoint": "stale"}, now=t2 + timedelta(seconds=2))
    assert stale.committed is False
    assert stale.reason == "stale_lease"

    doc = await db.system_config.find_one({"key": state_key})
    assert doc["checkpoint"] == "v2"
    assert doc["fencing_token"] == 2
    assert doc["owner_id"] == "worker-2"


@pytest.mark.asyncio
async def test_commit_fenced_collector_state_rejects_cross_account_lease(db):
    target_a = _target("onedrive", "tenant-a", resource_scope="default")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    acq = await acquire_lease(db, target_a, "worker-a", ttl_seconds=30, now=t0)
    assert acq.acquired and acq.lease is not None

    with pytest.raises(ValueError, match="account_namespace"):
        await commit_fenced_collector_state(
            db,
            acq.lease,
            "tenant-b",
            CollectorStateUpdate(status="healthy"),
            expected_revision=0,
            now=t0,
        )


# ---------------------------------------------------------------------------
# Simulated worker restarts
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lease_behavior_across_simulated_worker_restarts(db):
    target = _target("onedrive", "tenant-restart", resource_scope="drive-r1")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    # Boot 1: acquires generation 1, then crashes (no release)
    worker_boot1 = generate_worker_id("worker")
    acq1 = await acquire_lease(db, target, worker_boot1, ttl_seconds=15, now=t0)
    assert acq1.acquired and acq1.lease is not None
    assert acq1.lease.fencing_token == 1

    # Boot 2 starts immediately before TTL expires -> blocked until TTL lapses
    worker_boot2 = generate_worker_id("worker")
    assert worker_boot2 != worker_boot1
    early_attempt = await acquire_lease(db, target, worker_boot2, ttl_seconds=15, now=t0 + timedelta(seconds=5))
    assert early_attempt.acquired is False
    assert early_attempt.reason == "held_by_other"

    # Once crashed worker's TTL expires, Boot 2 takes over with generation 2
    t_recover = t0 + timedelta(seconds=16)
    acq2 = await acquire_lease(db, target, worker_boot2, ttl_seconds=15, now=t_recover)
    assert acq2.acquired and acq2.lease is not None
    assert acq2.lease.fencing_token == 2

    # Boot 2 shuts down gracefully (releases lease)
    rel2 = await release_lease(db, acq2.lease, now=t_recover + timedelta(seconds=3))
    assert rel2.released is True

    # Boot 3 starts immediately after graceful shutdown -> acquires immediately with generation 3
    worker_boot3 = generate_worker_id("worker")
    acq3 = await acquire_lease(db, target, worker_boot3, ttl_seconds=15, now=t_recover + timedelta(seconds=4))
    assert acq3.acquired and acq3.lease is not None
    assert acq3.lease.fencing_token == 3
    assert acq3.lease.owner_id == worker_boot3


# ---------------------------------------------------------------------------
# Independent target isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_independent_targets_do_not_block_one_another(db):
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    t_drive_a = _target("onedrive", "tenant-1", resource_scope="drive-a")
    t_drive_b = _target("onedrive", "tenant-1", resource_scope="drive-b")
    t_other_acct = _target("onedrive", "tenant-2", resource_scope="drive-a")
    t_other_prov = _target("google_drive", "tenant-1", resource_scope="drive-a")

    r1, r2, r3, r4 = await asyncio.gather(
        acquire_lease(db, t_drive_a, "worker-1", ttl_seconds=30, now=t0),
        acquire_lease(db, t_drive_b, "worker-2", ttl_seconds=30, now=t0),
        acquire_lease(db, t_other_acct, "worker-3", ttl_seconds=30, now=t0),
        acquire_lease(db, t_other_prov, "worker-4", ttl_seconds=30, now=t0),
    )

    assert all(r.acquired and r.lease is not None and r.lease.fencing_token == 1 for r in (r1, r2, r3, r4))
    assert len({r.lease.key for r in (r1, r2, r3, r4) if r.lease}) == 4


# ---------------------------------------------------------------------------
# MongoDB failure & timeout safety (fail closed)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mongodb_errors_and_timeouts_fail_safely():
    target = _target("onedrive", "tenant-err", resource_scope="drive-err")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Disconnected DB (None)
    acq_none = await acquire_lease(None, target, "worker-1", now=t0)
    assert acq_none.acquired is False
    assert acq_none.reason == "backend_error"
    assert acq_none.error_category == "DatabaseNotConnected"

    # 2. PyMongoError / ServerSelectionTimeoutError / NetworkTimeout
    failing_col = MagicMock()
    failing_col.find_one_and_update = AsyncMock(side_effect=ServerSelectionTimeoutError("cluster unreachable"))
    failing_col.find_one = AsyncMock(side_effect=NetworkTimeout("socket timeout"))
    failing_db = MagicMock()
    failing_db.system_config = failing_col

    acq_err = await acquire_lease(failing_db, target, "worker-1", now=t0)
    assert acq_err.acquired is False
    assert acq_err.reason == "backend_error"
    assert acq_err.error_category == "NetworkTimeout"

    # Build a valid lease handle using a mock DB first, then test renew/release/verify/commit against failing DB
    from tests.mock_database import MockDatabase
    good_db = MockDatabase()
    good_acq = await acquire_lease(good_db, target, "worker-1", ttl_seconds=30, now=t0)
    assert good_acq.acquired and good_acq.lease is not None
    lease = good_acq.lease

    ren_err = await renew_lease(failing_db, lease, now=t0 + timedelta(seconds=5))
    assert ren_err.renewed is False
    assert ren_err.reason == "backend_error"
    assert ren_err.error_category == "ServerSelectionTimeoutError"

    rel_err = await release_lease(failing_db, lease, now=t0 + timedelta(seconds=5))
    assert rel_err.released is False
    assert rel_err.reason == "backend_error"
    assert rel_err.error_category == "ServerSelectionTimeoutError"

    assert await verify_lease(failing_db, lease, now=t0 + timedelta(seconds=5)) is False
    assert await inspect_lease(failing_db, target) is None

    # 3. Slow MongoDB operation triggers asyncio timeout and fails closed
    async def _hang(*args, **kwargs):
        await asyncio.sleep(5)

    slow_col = MagicMock()
    slow_col.find_one_and_update = AsyncMock(side_effect=_hang)
    slow_col.find_one = AsyncMock(side_effect=_hang)
    slow_col.update_one = AsyncMock(side_effect=_hang)
    slow_db = MagicMock()
    slow_db.system_config = slow_col

    acq_to = await acquire_lease(slow_db, target, "worker-1", now=t0, operation_timeout_seconds=0.05)
    assert acq_to.acquired is False
    assert acq_to.reason == "backend_error"
    assert acq_to.error_category == "TimeoutError"

    commit_to = await commit_fenced_collector_state(
        slow_db,
        lease,
        "tenant-err",
        CollectorStateUpdate(status="healthy"),
        expected_revision=0,
        now=t0 + timedelta(seconds=1),
        operation_timeout_seconds=0.05,
    )
    assert commit_to.committed is False
    assert commit_to.reason == "backend_error"

    # Generic PyMongoError during commit_fenced_document fails closed
    err_col2 = MagicMock()
    err_col2.find_one = AsyncMock(return_value=await good_db.system_config.find_one({"key": lease.key}))
    err_col2.update_one = AsyncMock(side_effect=PyMongoError("write concern failed"))
    err_db2 = MagicMock()
    err_db2.system_config = err_col2

    doc_err = await commit_fenced_document(err_db2, lease, lease.key, {"x": 1}, now=t0)
    assert doc_err.committed is False
    assert doc_err.reason == "backend_error"
    assert doc_err.error_category == "PyMongoError"


@pytest.mark.asyncio
async def test_no_new_collections_or_indexes_required(db):
    target = _target("onedrive", "tenant-idx", resource_scope="drive-idx")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    acq = await acquire_lease(db, target, "worker-idx", ttl_seconds=30, now=t0)
    assert acq.acquired and acq.lease is not None

    # Lease lives in system_config under its existing unique key
    doc = await db.system_config.find_one({"key": target.lease_key})
    assert doc is not None
    assert doc["record_type"] == LEASE_RECORD_TYPE
    assert doc["fencing_token"] == 1


@pytest.mark.asyncio
async def test_malformed_lease_generations_fail_closed_without_increment(db):
    target = _target("onedrive", "tenant-malformed", "malformed-gen")
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    acquired = await acquire_lease(db, target, "worker-one", ttl_seconds=30, now=now)
    assert acquired.acquired and acquired.lease is not None
    original = await db.system_config.find_one({"key": target.lease_key})

    for malformed in (0, -1, "2", True, None):
        await db.system_config.update_one(
            {"key": target.lease_key}, {"$set": {"fencing_token": malformed}}
        )
        result = await acquire_lease(
            db, target, "worker-two", ttl_seconds=30, now=now + timedelta(seconds=60)
        )
        assert result.acquired is False
        assert result.reason == "invalid_state"
        current = await db.system_config.find_one({"key": target.lease_key})
        assert current["fencing_token"] == malformed
        assert current["owner_id"] == "worker-one"
        await db.system_config.update_one(
            {"key": target.lease_key}, {"$set": {"fencing_token": original["fencing_token"]}}
        )


@pytest.mark.asyncio
async def test_missing_lease_fields_and_wrong_scope_fail_closed(db):
    target = _target("onedrive", "tenant-malformed-fields", "scope-a")
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    acquired = await acquire_lease(db, target, "worker-one", ttl_seconds=30, now=now)
    assert acquired.acquired and acquired.lease is not None
    await db.system_config.update_one({"key": target.lease_key}, {"$unset": {"expires_at": ""}})

    assert await inspect_lease(db, target) == {"key": target.lease_key, "state": "invalid_state"}
    result = await acquire_lease(db, target, "worker-two", now=now + timedelta(seconds=60))
    assert result.acquired is False and result.reason == "invalid_state"

    other_scope = _target("onedrive", "tenant-malformed-fields", "scope-b")
    other = await acquire_lease(db, other_scope, "worker-two", now=now)
    assert other.acquired and other.lease is not None
    assert other.lease.key != target.lease_key


@pytest.mark.asyncio
async def test_missing_generation_is_invalid_and_revision_conflicts_are_distinct(db):
    target = _target("onedrive", "tenant-missing-generation", "missing-generation")
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    acquired = await acquire_lease(db, target, "worker-one", ttl_seconds=30, now=now)
    assert acquired.acquired and acquired.lease is not None

    await db.system_config.update_one({"key": target.lease_key}, {"$unset": {"fencing_token": ""}})
    result = await acquire_lease(db, target, "worker-two", now=now + timedelta(seconds=60))
    assert result.acquired is False and result.reason == "invalid_state"
    doc = await db.system_config.find_one({"key": target.lease_key})
    assert "fencing_token" not in doc

    # Restore only for the independent revision-conflict assertion.
    await db.system_config.update_one(
        {"key": target.lease_key}, {"$set": {"fencing_token": acquired.lease.fencing_token}}
    )
    result = await commit_fenced_collector_state(
        db,
        acquired.lease,
        "tenant-missing-generation",
        CollectorStateUpdate(status="healthy"),
        expected_revision=4,
        now=now + timedelta(seconds=1),
    )
    assert result.committed is False and result.reason == "revision_conflict"


@pytest.mark.asyncio
async def test_unfenced_state_write_cannot_mutate_a_fenced_document(db):
    target = _target("onedrive", "tenant-unfenced", "unfenced")
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    acquired = await acquire_lease(db, target, "worker-one", ttl_seconds=30, now=now)
    assert acquired.acquired
    result = await save_collector_state(
        db,
        "onedrive",
        "tenant-unfenced",
        CollectorStateUpdate(status="error"),
        expected_revision=0,
        resource_scope="unfenced",
        now=now + timedelta(seconds=1),
    )
    assert result is None
    doc = await db.system_config.find_one({"key": target.lease_key})
    assert "status" not in doc
    assert doc["revision"] == 0
    assert doc["owner_id"] == "worker-one"


class _PausedUpdateCollection:
    def __init__(self, collection):
        self.collection = collection
        self.entered = asyncio.Event()
        self.resume = asyncio.Event()

    def __getattr__(self, name):
        return getattr(self.collection, name)

    async def update_one(self, query, update, *args, **kwargs):
        self.entered.set()
        await self.resume.wait()
        return await self.collection.update_one(query, update, *args, **kwargs)


class _PausedUpdateDatabase:
    def __init__(self, db):
        self.system_config = _PausedUpdateCollection(db.system_config)


@pytest.mark.asyncio
async def test_stale_collector_worker_paused_before_atomic_write_cannot_overwrite_takeover(db):
    target = _target("onedrive", "tenant-paused-worker", "paused")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    first = await acquire_lease(db, target, "worker-old", ttl_seconds=10, now=t0)
    assert first.acquired and first.lease is not None

    paused_db = _PausedUpdateDatabase(db)
    old_task = asyncio.create_task(
        commit_fenced_collector_state(
            paused_db,
            first.lease,
            "tenant-paused-worker",
            CollectorStateUpdate(status="error"),
            expected_revision=0,
            now=t0 + timedelta(seconds=11),
        )
    )
    await asyncio.wait_for(paused_db.system_config.entered.wait(), timeout=2)
    takeover = await acquire_lease(db, target, "worker-new", ttl_seconds=30, now=t0 + timedelta(seconds=11))
    assert takeover.acquired and takeover.lease is not None
    paused_db.system_config.resume.set()
    stale = await old_task
    assert stale.committed is False and stale.reason == "stale_lease"

    current = await commit_fenced_collector_state(
        db,
        takeover.lease,
        "tenant-paused-worker",
        CollectorStateUpdate(status="healthy"),
        expected_revision=0,
        now=t0 + timedelta(seconds=12),
    )
    assert current.committed and current.revision == 1
    state = await load_collector_state(db, "onedrive", "tenant-paused-worker", "paused")
    assert state["status"] == "healthy"
    assert state["fencing_token"] == 2


@pytest.mark.asyncio
async def test_stale_generic_worker_paused_before_atomic_write_cannot_overwrite_takeover(db):
    target = _target("onedrive", "tenant-paused-generic", "generic-paused")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    first = await acquire_lease(db, target, "worker-old", ttl_seconds=10, now=t0)
    assert first.acquired and first.lease is not None
    assert (await commit_fenced_document(db, first.lease, target.lease_key, {"checkpoint": "old"}, now=t0 + timedelta(seconds=1))).committed

    paused_db = _PausedUpdateDatabase(db)
    old_task = asyncio.create_task(
        commit_fenced_document(
            paused_db,
            first.lease,
            target.lease_key,
            {"checkpoint": "stale"},
            now=t0 + timedelta(seconds=11),
        )
    )
    await asyncio.wait_for(paused_db.system_config.entered.wait(), timeout=2)
    takeover = await acquire_lease(db, target, "worker-new", ttl_seconds=30, now=t0 + timedelta(seconds=11))
    assert takeover.acquired and takeover.lease is not None
    paused_db.system_config.resume.set()
    stale = await old_task
    assert stale.committed is False and stale.reason == "stale_lease"

    current = await commit_fenced_document(
        db,
        takeover.lease,
        target.lease_key,
        {"checkpoint": "new"},
        expected_revision=1,
        now=t0 + timedelta(seconds=12),
    )
    assert current.committed
    doc = await db.system_config.find_one({"key": target.lease_key})
    assert doc["checkpoint"] == "new"
    assert doc["owner_id"] == "worker-new"
    assert doc["fencing_token"] == 2


@pytest.mark.asyncio
async def test_real_standalone_mongodb_commit_time_fencing_race():
    """Opt-in standalone-Mongo integration for the lease takeover/write race."""
    if os.getenv("TEST_USE_REAL_MONGO") != "1":
        pytest.skip("Set TEST_USE_REAL_MONGO=1 to run the standalone MongoDB lease race")

    from motor.motor_asyncio import AsyncIOMotorClient
    from pymongo import ASCENDING

    client = AsyncIOMotorClient("mongodb://localhost:27017", serverSelectionTimeoutMS=4000, tz_aware=True)
    db_name = f"saas_monitor_phase3b2_lease_{uuid4().hex}"
    real_db = client[db_name]
    try:
        hello = await client.admin.command("hello")
        assert "setName" not in hello, "This integration specifically requires standalone MongoDB"
        await real_db.system_config.create_index([("key", ASCENDING)], unique=True)
        race_target = _target("onedrive", "phase3b2-real-race", "parallel-acquire")
        race_results = await asyncio.gather(
            acquire_lease(real_db, race_target, "parallel-a", ttl_seconds=20),
            acquire_lease(real_db, race_target, "parallel-b", ttl_seconds=20),
        )
        assert sum(result.acquired for result in race_results) == 1
        assert {result.reason for result in race_results if not result.acquired} == {"held_by_other"}

        target = _target("onedrive", "phase3b2-real-race", "collector")
        first = await acquire_lease(real_db, target, "worker-old", ttl_seconds=1)
        assert first.acquired and first.lease is not None

        paused_db = _PausedUpdateDatabase(real_db)
        old_task = asyncio.create_task(
            commit_fenced_collector_state(
                paused_db,
                first.lease,
                "phase3b2-real-race",
                CollectorStateUpdate(status="error"),
                expected_revision=0,
            )
        )
        await asyncio.wait_for(paused_db.system_config.entered.wait(), timeout=4)
        await asyncio.sleep(1.1)
        takeover = await acquire_lease(real_db, target, "worker-new", ttl_seconds=20)
        assert takeover.acquired and takeover.lease is not None
        paused_db.system_config.resume.set()
        stale = await asyncio.wait_for(old_task, timeout=4)
        assert stale.committed is False and stale.reason == "stale_lease"

        current = await commit_fenced_collector_state(
            real_db,
            takeover.lease,
            "phase3b2-real-race",
            CollectorStateUpdate(status="healthy"),
            expected_revision=0,
        )
        assert current.committed and current.revision == 1
        state = await load_collector_state(real_db, "onedrive", "phase3b2-real-race", "collector")
        assert state["status"] == "healthy" and state["fencing_token"] == 2

        generic_target = _target("onedrive", "phase3b2-real-race", "generic")
        generic_first = await acquire_lease(real_db, generic_target, "generic-old", ttl_seconds=1)
        assert generic_first.acquired and generic_first.lease is not None
        assert (
            await commit_fenced_document(
                real_db, generic_first.lease, generic_target.lease_key, {"checkpoint": "before"}
            )
        ).committed
        generic_paused_db = _PausedUpdateDatabase(real_db)
        generic_old_task = asyncio.create_task(
            commit_fenced_document(
                generic_paused_db,
                generic_first.lease,
                generic_target.lease_key,
                {"checkpoint": "stale"},
            )
        )
        await asyncio.wait_for(generic_paused_db.system_config.entered.wait(), timeout=4)
        await asyncio.sleep(1.1)
        generic_takeover = await acquire_lease(real_db, generic_target, "generic-new", ttl_seconds=20)
        assert generic_takeover.acquired and generic_takeover.lease is not None
        generic_paused_db.system_config.resume.set()
        generic_stale = await asyncio.wait_for(generic_old_task, timeout=4)
        assert generic_stale.committed is False and generic_stale.reason == "stale_lease"
        generic_current = await commit_fenced_document(
            real_db,
            generic_takeover.lease,
            generic_target.lease_key,
            {"checkpoint": "after"},
            expected_revision=1,
        )
        assert generic_current.committed
        generic_doc = await real_db.system_config.find_one({"key": generic_target.lease_key})
        assert generic_doc["checkpoint"] == "after"
        assert generic_doc["owner_id"] == "generic-new"
    finally:
        await client.drop_database(db_name)
        client.close()
