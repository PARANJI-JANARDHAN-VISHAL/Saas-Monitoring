"""Phase 3C.1 tests: distributed lease integration in the Graph collector scheduler,
manual ingestion coordination, durable collector state, retry/resync, shutdown safety,
health reporting, and real standalone MongoDB concurrency verification."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.services.cloud_collector_state import get_cursor_checkpoint_by_key
from app.services.collector_lease import (
    LEASE_STATE_RELEASED,
    CollectorLeaseTarget,
    acquire_lease,
    generate_worker_id,
    inspect_lease,
)
from app.services.graph_delta_sync import (
    CollectorLeaseConflictError,
    CursorRevisionConflictError,
    _compute_cycle_wait_seconds,
    get_graph_collector_health,
    load_delta_cursor,
    periodic_graph_delta_scheduler,
    run_graph_delta_sync_cycle,
    sync_drive_delta,
)
from app.services.onedrive import OneDriveService
from app.services.provider_identity import account_namespace


def _org_service(tenant_id: str = "tenant-3c1", drive_id: str = "drv-3c1", site_id: str = "") -> OneDriveService:
    svc = OneDriveService(
        tenant_id=tenant_id,
        client_id="client-id",
        client_secret="client-secret",
        drive_id=drive_id,
        site_id=site_id,
    )
    svc._token = "SECRET_OAUTH_ACCESS_TOKEN_3C1"
    svc._token_expires_at = 9_999_999_999
    return svc


def _make_change(
    *,
    provider_file_id: str = "file-3c1",
    name: str = "Report.xlsx",
    action: str = "MODIFY",
    ts: datetime | None = None,
    drive_id: str = "drv-3c1",
):
    now = ts or datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    return {
        "file_id": f"onedrive_{provider_file_id}",
        "provider_file_id": provider_file_id,
        "action": action,
        "actor_email": None,
        "timestamp": now,
        "deleted": False,
        "shared": False,
        "file_record": {
            "id": f"onedrive_{provider_file_id}",
            "provider_file_id": provider_file_id,
            "name": name,
            "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "size": 1024,
            "source": "onedrive",
            "drive_id": drive_id,
        },
    }


def _lease_target(tenant_id: str, drive_id: str) -> CollectorLeaseTarget:
    scope = account_namespace("microsoft_graph", f"tenant:{tenant_id.lower()}")
    return CollectorLeaseTarget(provider="microsoft_graph", account_namespace=scope, resource_scope=drive_id)


# ---------------------------------------------------------------------------
# 1. Scheduler acquires and releases a lease correctly
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scheduler_acquires_and_releases_lease_and_records_durable_state(db):
    svc = _org_service("tenant-lease-life", "drv-life")
    target = _lease_target("tenant-lease-life", "drv-life")
    cursor_val = "https://graph.microsoft.com/v1.0/drives/drv-life/root/delta?token=TOK_LIFE_1"
    change = _make_change(provider_file_id="f-life-1", drive_id="drv-life")

    with patch.object(svc, "get_delta_events", return_value=([change], cursor_val)), \
         patch.object(svc, "sync_token_state_to_db"):
        summary = await run_graph_delta_sync_cycle(db=db, service=svc, worker_id="worker-sched-1")

    assert summary["status"] == "ok"
    assert summary["drives_synced"] == 1
    assert summary["events_ingested"] == 1

    # Lease was released after cycle completion, preserving monotonic fencing_token=1
    lease_doc = await inspect_lease(db, target)
    assert lease_doc is not None
    assert lease_doc["state"] == LEASE_STATE_RELEASED
    assert lease_doc["owner_id"] is None
    assert lease_doc["fencing_token"] == 1

    # Durable state and encrypted checkpoint recorded in co-located doc
    stored = await db.system_config.find_one({"key": target.lease_key})
    assert stored["status"] == "healthy"
    assert stored["retry_count"] == 0
    assert stored["last_successful_collection"] is not None
    assert stored["last_attempted_collection"] is not None
    assert stored["collection_lag_seconds"] is not None
    assert "TOK_LIFE_1" not in json.dumps(stored, default=str)
    assert await get_cursor_checkpoint_by_key(db, target.lease_key) == cursor_val

    # Event metadata explicitly distinguishes delta metadata from download/view audit
    ev = await db.events.find_one({})
    assert ev["metadata"]["event_origin"] == "delta_metadata_state_change"
    assert ev["metadata"]["collection_method"] == "delta_polling"
    assert ev["action"] != "DOWNLOAD"


# ---------------------------------------------------------------------------
# 2. Two simulated worker instances cannot collect the same target concurrently
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_two_simulated_workers_cannot_collect_same_target_concurrently(db):
    svc = _org_service("tenant-two-workers", "drv-race")
    entered = asyncio.Event()
    release_gate = asyncio.Event()
    call_count = 0

    def slow_delta(delta_link=None):
        nonlocal call_count
        call_count += 1
        return [_make_change(drive_id="drv-race")], "https://graph.microsoft.com/delta?token=WIN"

    orig_to_thread = asyncio.to_thread

    async def gated_to_thread(fn, *args, **kwargs):
        if fn == svc.get_delta_events:
            entered.set()
            await release_gate.wait()
        return await orig_to_thread(fn, *args, **kwargs)

    with patch.object(svc, "get_delta_events", side_effect=slow_delta), \
         patch.object(svc, "sync_token_state_to_db"), \
         patch("app.services.graph_delta_sync.asyncio.to_thread", side_effect=gated_to_thread):
        t1 = asyncio.create_task(sync_drive_delta(db, service=svc, worker_id="worker-A"))
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        # Worker B attempts to collect the same target while Worker A holds the lease
        with pytest.raises(CollectorLeaseConflictError) as exc_info:
            await sync_drive_delta(db, service=svc, worker_id="worker-B")
        assert exc_info.value.reason == "held_by_other"

        # Scheduled cycle from Worker B also skips cleanly without error
        cycle_b = await run_graph_delta_sync_cycle(db=db, service=svc, worker_id="worker-B")
        assert cycle_b["status"] == "skipped_locked"
        assert cycle_b["drives_skipped_locked"] == 1
        assert cycle_b["drives_synced"] == 0

        release_gate.set()
        res1 = await t1

    assert res1["events_ingested"] == 1
    assert call_count == 1


# ---------------------------------------------------------------------------
# 3. Manual and scheduled sync cannot overlap (HTTP 409 Conflict)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_manual_and_scheduled_sync_cannot_overlap(client, db):
    from conftest import create_user, csrf_headers, login

    await create_user("admin-3c1", role="ADMIN")
    tok = (await login(client, "admin-3c1"))["access_token"]
    headers = {"Authorization": f"Bearer {tok}", **csrf_headers(client)}

    svc = _org_service("tenant-manual-overlap", "drv-manual")
    target = _lease_target("tenant-manual-overlap", "drv-manual")

    # Simulate scheduled worker holding active lease for this target
    sched_acq = await acquire_lease(db, target, "worker-scheduler-live", ttl_seconds=60)
    assert sched_acq.acquired

    with patch("app.api.files.onedrive_service", svc), \
         patch.object(svc, "get_delta_events") as mock_delta:
        resp = await client.post("/api/files/onedrive/ingest-events", headers=headers)

    assert resp.status_code == 409
    assert "already in progress" in resp.json()["detail"].lower()
    mock_delta.assert_not_called()


# ---------------------------------------------------------------------------
# 4. Lease expiry during collection prevents stale checkpoint commits
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lease_expiry_during_collection_prevents_stale_checkpoint_commit(db):
    svc = _org_service("tenant-exp-mid", "drv-exp-mid")
    target = _lease_target("tenant-exp-mid", "drv-exp-mid")
    t0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)

    entered = asyncio.Event()
    resume = asyncio.Event()
    orig_to_thread = asyncio.to_thread

    async def paused_to_thread(fn, *args, **kwargs):
        if fn == svc.get_delta_events:
            entered.set()
            await resume.wait()
        return await orig_to_thread(fn, *args, **kwargs)

    with patch.object(
        svc,
        "get_delta_events",
        return_value=([_make_change(drive_id="drv-exp-mid")], "https://graph.microsoft.com/delta?token=STALE_CURSOR"),
    ), patch.object(svc, "sync_token_state_to_db"), \
       patch("app.services.graph_delta_sync.asyncio.to_thread", side_effect=paused_to_thread):
        stale_task = asyncio.create_task(
            sync_drive_delta(db, service=svc, worker_id="worker-stale", lease_ttl_seconds=10, lease_now=t0)
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        # Lease expires and Worker 2 takes over with generation 2
        takeover = await acquire_lease(db, target, "worker-fresh", ttl_seconds=30, now=t0 + timedelta(seconds=15))
        assert takeover.acquired and takeover.lease is not None
        assert takeover.lease.fencing_token == 2

        resume.set()
        with pytest.raises(CursorRevisionConflictError):
            await stale_task

    # Stale cursor was NEVER saved to either co-located state or v2 cursor doc
    assert await get_cursor_checkpoint_by_key(db, target.lease_key) is None
    scope = account_namespace("microsoft_graph", "tenant:tenant-exp-mid")
    assert await load_delta_cursor(db, drive_id="drv-exp-mid", account_id=scope) is None
    # Worker 2 still holds generation 2 intact
    cur = await inspect_lease(db, target)
    assert cur["owner_id"] == "worker-fresh"
    assert cur["fencing_token"] == 2


# ---------------------------------------------------------------------------
# 5. Checkpoint advances ONLY after event persistence
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_checkpoint_does_not_advance_when_event_persistence_fails(db):
    svc = _org_service("tenant-persist-fail", "drv-pfail")
    target = _lease_target("tenant-persist-fail", "drv-pfail")
    change = _make_change(drive_id="drv-pfail")

    with patch.object(svc, "get_delta_events", return_value=([change], "https://graph.microsoft.com/delta?token=NEVER_SAVE")), \
         patch.object(svc, "sync_token_state_to_db"), \
         patch("app.services.graph_delta_sync.log_event", side_effect=RuntimeError("db write failed")):
        with pytest.raises(RuntimeError, match="db write failed"):
            await sync_drive_delta(db, service=svc, worker_id="worker-1")

    assert await get_cursor_checkpoint_by_key(db, target.lease_key) is None
    stored = await db.system_config.find_one({"key": target.lease_key})
    assert stored["status"] == "error"
    assert stored["retry_count"] == 1
    assert stored["last_error_category"] == "RuntimeError"
    assert stored["state"] == LEASE_STATE_RELEASED


# ---------------------------------------------------------------------------
# 6. Crash / restart replays safely without duplicate events
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_crash_and_restart_replays_idempotently_with_fresh_worker_id(db):
    svc = _org_service("tenant-crash", "drv-crash")
    target = _lease_target("tenant-crash", "drv-crash")
    change = _make_change(provider_file_id="f-crash-1", drive_id="drv-crash")
    cursor_final = "https://graph.microsoft.com/delta?token=AFTER_RESTART"

    # Simulated crash AFTER event persisted but BEFORE checkpoint commit (e.g. CancelledError)
    worker_boot1 = generate_worker_id("graph_collector")
    with patch.object(svc, "get_delta_events", return_value=([change], cursor_final)), \
         patch.object(svc, "sync_token_state_to_db"), \
         patch("app.services.graph_delta_sync.commit_fenced_collector_state_for_namespace", side_effect=[
             MagicMock(committed=True, revision=1),  # attempt commit
             asyncio.CancelledError(),               # crash before final checkpoint commit
         ]):
        with pytest.raises(asyncio.CancelledError):
            await sync_drive_delta(db, service=svc, worker_id=worker_boot1)

    assert await db.events.count_documents({}) == 1
    assert await get_cursor_checkpoint_by_key(db, target.lease_key) is None

    # Restarted process with fresh worker identity replays the same delta cleanly without duplicates
    worker_boot2 = generate_worker_id("graph_collector")
    assert worker_boot2 != worker_boot1
    with patch.object(svc, "get_delta_events", return_value=([change], cursor_final)), \
         patch.object(svc, "sync_token_state_to_db"):
        res2 = await sync_drive_delta(db, service=svc, worker_id=worker_boot2)

    assert res2["events_ingested"] == 0
    assert res2["duplicates"] == 1
    assert res2["fencing_token"] == 2
    assert await db.events.count_documents({}) == 1
    assert await get_cursor_checkpoint_by_key(db, target.lease_key) == cursor_final


# ---------------------------------------------------------------------------
# 7. Retry count increments on failure and resets after success
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_retry_count_increments_on_failure_and_resets_after_success(db):
    svc = _org_service("tenant-retry", "drv-retry")
    target = _lease_target("tenant-retry", "drv-retry")

    # Failure 1 & 2
    with patch.object(svc, "get_delta_events", side_effect=RuntimeError("Graph transient 503")), \
         patch.object(svc, "sync_token_state_to_db"):
        for expected_retries in (1, 2):
            with pytest.raises(RuntimeError):
                await sync_drive_delta(db, service=svc, worker_id="worker-retry")
            stored = await db.system_config.find_one({"key": target.lease_key})
            assert stored["status"] == "error"
            assert stored["retry_count"] == expected_retries
            assert stored["last_error_category"] == "RuntimeError"

    # Success resets retry_count to 0 and clears error
    with patch.object(svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/delta?token=OK")), \
         patch.object(svc, "sync_token_state_to_db"):
        res = await sync_drive_delta(db, service=svc, worker_id="worker-retry")

    assert res["delta_cursor_saved"] is True
    stored_ok = await db.system_config.find_one({"key": target.lease_key})
    assert stored_ok["status"] == "healthy"
    assert stored_ok["retry_count"] == 0
    assert stored_ok["last_error_category"] is None

    # Bounded backoff helper grows monotonically up to interval
    b1 = _compute_cycle_wait_seconds(300, 1)
    b3 = _compute_cycle_wait_seconds(300, 3)
    assert 1.0 <= b1 < b3 <= 300.0


# ---------------------------------------------------------------------------
# 8. Cursor expiry produces visible resynchronization state
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cursor_expiry_produces_visible_resynchronization_state(db):
    svc = _org_service("tenant-resync", "drv-resync")
    target = _lease_target("tenant-resync", "drv-resync")

    # Simulate 410 Gone -> OneDriveService sets per-drive resync flag and returns fresh baseline
    def resync_delta(delta_link=None):
        svc._set_delta_resynced("drv-resync", True)
        return [_make_change(drive_id="drv-resync")], "https://graph.microsoft.com/delta?token=FRESH_BASE"

    with patch.object(svc, "get_delta_events", side_effect=resync_delta), \
         patch.object(svc, "sync_token_state_to_db"):
        res = await sync_drive_delta(db, service=svc, worker_id="worker-resync")

    assert res["resynced"] is True
    stored = await db.system_config.find_one({"key": target.lease_key})
    assert stored["resync_status"] == "resync_completed"
    assert stored["last_resync_at"] is not None
    assert stored["status"] == "healthy"


# ---------------------------------------------------------------------------
# 9. Multiple resource scopes remain isolated
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_multiple_resource_scopes_remain_isolated(db):
    svc = _org_service("tenant-multi", "drv-alpha")
    target_a = _lease_target("tenant-multi", "drv-alpha")
    target_b = _lease_target("tenant-multi", "drv-beta")

    # Hold lease on drv-alpha
    hold_a = await acquire_lease(db, target_a, "worker-hold-a", ttl_seconds=60)
    assert hold_a.acquired

    # drv-beta on the SAME account must still sync cleanly without being blocked by drv-alpha
    with patch.object(
        svc,
        "get_delta_events",
        return_value=([_make_change(provider_file_id="f-beta", drive_id="drv-beta")], "https://graph.microsoft.com/delta?token=BETA_1"),
    ), patch.object(svc, "sync_token_state_to_db"):
        res_b = await sync_drive_delta(db, drive_id="drv-beta", service=svc, worker_id="worker-b")

    assert res_b["events_ingested"] == 1
    assert await get_cursor_checkpoint_by_key(db, target_b.lease_key) == "https://graph.microsoft.com/delta?token=BETA_1"
    assert await get_cursor_checkpoint_by_key(db, target_a.lease_key) is None


# ---------------------------------------------------------------------------
# 10. Shutdown during active cycle does not commit stale checkpoints
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_shutdown_cancellation_during_active_cycle_does_not_commit_checkpoint(db):
    svc = _org_service("tenant-shut", "drv-shut")
    target = _lease_target("tenant-shut", "drv-shut")
    entered = asyncio.Event()
    never = asyncio.Event()
    orig_to_thread = asyncio.to_thread

    async def hang_to_thread(fn, *args, **kwargs):
        if fn == svc.get_delta_events:
            entered.set()
            await never.wait()
        return await orig_to_thread(fn, *args, **kwargs)

    with patch.object(svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/delta?token=SHOULD_NOT_SAVE")), \
         patch.object(svc, "sync_token_state_to_db"), \
         patch("app.services.graph_delta_sync.asyncio.to_thread", side_effect=hang_to_thread):
        stop_event = asyncio.Event()
        task = asyncio.create_task(
            periodic_graph_delta_scheduler(interval_seconds=60, stop_event=stop_event, service=svc, db=db)
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        stop_event.set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert await get_cursor_checkpoint_by_key(db, target.lease_key) is None
    lease_doc = await inspect_lease(db, target)
    assert lease_doc is not None
    assert lease_doc["state"] == LEASE_STATE_RELEASED


# ---------------------------------------------------------------------------
# 11. Health endpoints do not leak tokens, cursors, or raw account identifiers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_health_endpoints_expose_safe_collector_status_without_secrets(client, db):
    from conftest import create_user, login

    await create_user("admin-health-3c1", role="ADMIN")
    tok = (await login(client, "admin-health-3c1"))["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    secret_tenant = "SENSITIVE_TENANT_999"
    secret_drive = "SENSITIVE_DRIVE_888"
    secret_cursor = "https://graph.microsoft.com/delta?token=TOP_SECRET_DELTA_LINK_777"
    svc = _org_service(secret_tenant, secret_drive)

    with patch.object(svc, "get_delta_events", return_value=([], secret_cursor)), \
         patch.object(svc, "sync_token_state_to_db"):
        await sync_drive_delta(db, service=svc, worker_id="worker-health-secret-host")

    # Public /health must not contain account or collector details
    pub = await client.get("/health")
    assert pub.status_code == 200
    pub_text = pub.text
    assert "graph_collector" not in pub_text
    assert secret_tenant not in pub_text
    assert secret_drive not in pub_text
    assert secret_cursor not in pub_text
    assert "SECRET_OAUTH_ACCESS_TOKEN_3C1" not in pub_text

    # Admin /api/system/health exposes safe durable collector summary without secrets
    adm = await client.get("/api/system/health", headers=headers)
    assert adm.status_code == 200
    adm_json = adm.json()
    assert "graph_collector" in adm_json
    gc = adm_json["graph_collector"]
    assert len(gc["targets"]) == 1
    tgt = gc["targets"][0]
    assert tgt["status"] == "healthy"
    assert tgt["fencing_token"] == 1
    assert tgt["retry_count"] == 0
    assert tgt["cursor_checkpoint_reference"].startswith("sha256:")

    adm_text = json.dumps(gc, default=str)
    for forbidden in (
        secret_tenant,
        secret_drive,
        secret_cursor,
        "TOP_SECRET_DELTA_LINK_777",
        "SECRET_OAUTH_ACCESS_TOKEN_3C1",
        "worker-health-secret-host",
        "cursor_checkpoint_enc",
        "account_namespace",
    ):
        assert forbidden not in adm_text


# ---------------------------------------------------------------------------
# 12. Real standalone MongoDB concurrency & lease-expiry fencing test
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_real_standalone_mongodb_graph_collector_concurrency_and_fencing():
    if os.getenv("TEST_USE_REAL_MONGO") != "1":
        pytest.skip("Set TEST_USE_REAL_MONGO=1 to run real standalone MongoDB Graph collector test")

    from motor.motor_asyncio import AsyncIOMotorClient
    from pymongo import ASCENDING

    client = AsyncIOMotorClient("mongodb://localhost:27017", serverSelectionTimeoutMS=4000, tz_aware=True)
    db_name = f"saas_monitor_phase3c1_{uuid4().hex[:12]}"
    real_db = client[db_name]
    try:
        hello = await client.admin.command("hello")
        assert "setName" not in hello, "Requires standalone MongoDB"
        await real_db.system_config.create_index([("key", ASCENDING)], unique=True)
        await real_db.events.create_index([("event_id", ASCENDING)], unique=True)

        svc = _org_service("tenant-real-3c1", "drv-real-3c1")
        target = _lease_target("tenant-real-3c1", "drv-real-3c1")
        change = _make_change(provider_file_id="f-real-1", drive_id="drv-real-3c1")

        # 1. Two workers overlap concurrently on real MongoDB -> exactly one collects, one gets conflict
        gate_entered = asyncio.Event()
        gate_release = asyncio.Event()
        orig_to_thread = asyncio.to_thread

        async def overlap_to_thread(fn, *args, **kwargs):
            if fn == svc.get_delta_events:
                gate_entered.set()
                await gate_release.wait()
            return await orig_to_thread(fn, *args, **kwargs)

        with patch.object(svc, "get_delta_events", return_value=([change], "https://graph.microsoft.com/delta?token=REAL_1")), \
             patch.object(svc, "sync_token_state_to_db"), \
             patch("app.services.graph_delta_sync.persist_files", new_callable=AsyncMock), \
             patch("app.services.graph_delta_sync.vector_service.index_files_batch"), \
             patch("app.services.graph_delta_sync.log_event", new_callable=AsyncMock, return_value=True), \
             patch("app.services.graph_delta_sync.record_audit", new_callable=AsyncMock), \
             patch("app.services.graph_delta_sync.asyncio.to_thread", side_effect=overlap_to_thread):
            t_w1 = asyncio.create_task(sync_drive_delta(real_db, service=svc, worker_id="real-w1"))
            await asyncio.wait_for(gate_entered.wait(), timeout=4.0)
            with pytest.raises(CollectorLeaseConflictError) as conflict_exc:
                await sync_drive_delta(real_db, service=svc, worker_id="real-w2")
            assert conflict_exc.value.reason == "held_by_other"
            gate_release.set()
            res_w1 = await asyncio.wait_for(t_w1, timeout=4.0)

        assert res_w1["events_ingested"] == 1
        assert await get_cursor_checkpoint_by_key(real_db, target.lease_key) == "https://graph.microsoft.com/delta?token=REAL_1"

        # 2. Lease expiry during sync on real MongoDB $$NOW prevents stale worker from advancing cursor
        entered = asyncio.Event()
        resume = asyncio.Event()
        orig_to_thread = asyncio.to_thread

        async def paused_to_thread(fn, *args, **kwargs):
            if fn == svc.get_delta_events:
                entered.set()
                await resume.wait()
            return await orig_to_thread(fn, *args, **kwargs)

        with patch.object(svc, "get_delta_events", return_value=([change], "https://graph.microsoft.com/delta?token=STALE_REAL")), \
             patch.object(svc, "sync_token_state_to_db"), \
             patch("app.services.graph_delta_sync.persist_files", new_callable=AsyncMock), \
             patch("app.services.graph_delta_sync.vector_service.index_files_batch"), \
             patch("app.services.graph_delta_sync.log_event", new_callable=AsyncMock, return_value=True), \
             patch("app.services.graph_delta_sync.record_audit", new_callable=AsyncMock), \
             patch("app.services.graph_delta_sync.asyncio.to_thread", side_effect=paused_to_thread), \
             patch("app.services.graph_delta_sync._lease_renewal_loop", new_callable=AsyncMock):
            stale_task = asyncio.create_task(
                sync_drive_delta(real_db, service=svc, worker_id="real-stale", lease_ttl_seconds=1.0)
            )
            await asyncio.wait_for(entered.wait(), timeout=4.0)
            await asyncio.sleep(1.15)
            takeover = await acquire_lease(real_db, target, "real-takeover", ttl_seconds=20.0)
            assert takeover.acquired and takeover.lease is not None
            resume.set()
            with pytest.raises(CursorRevisionConflictError):
                await asyncio.wait_for(stale_task, timeout=4.0)

        # Checkpoint must still be REAL_1, never STALE_REAL
        assert await get_cursor_checkpoint_by_key(real_db, target.lease_key) == "https://graph.microsoft.com/delta?token=REAL_1"
    finally:
        await client.drop_database(db_name)
        client.close()
