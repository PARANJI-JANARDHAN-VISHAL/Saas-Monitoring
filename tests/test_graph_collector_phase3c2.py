"""Phase 3C.2 post-deployment hardening tests for M-1, M-2, and L-1.

- M-1: Legacy compatibility cursor mirror failure isolation & self-healing.
- M-2: Delegated cold-start drive discovery before lease acquisition.
- L-1: Per-drive delta resynchronization tracking under concurrent drive syncs.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import os
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from pymongo.errors import PyMongoError

from app.services.cloud_collector_state import get_cursor_checkpoint_by_key
from app.services.collector_lease import (
    CollectorLeaseTarget,
    acquire_lease,
    inspect_lease,
)
from app.services.graph_delta_sync import (
    CursorRevisionConflictError,
    MissingImmutableAccountIdentityError,
    get_graph_collector_health,
    load_delta_cursor,
    sync_drive_delta,
)
from app.services.onedrive import OneDriveService
from app.services.provider_identity import account_namespace


def _org_service(tenant_id: str = "tenant-3c2", drive_id: str = "drv-3c2") -> OneDriveService:
    svc = OneDriveService(
        tenant_id=tenant_id,
        client_id="client-id",
        client_secret="client-secret",
        drive_id=drive_id,
        auth_mode="application",
    )
    svc._token = "SECRET_ACCESS_TOKEN_3C2"
    svc._token_expires_at = 9_999_999_999
    return svc


def _delegated_service(
    *,
    user_id: str | None = "ms-user-immutable-42",
    drive_id: str = "",
    namespace_version: int = 2,
) -> OneDriveService:
    svc = OneDriveService(
        client_id="client-id",
        client_secret="client-secret",
        auth_mode="delegated",
        authority="consumers",
        drive_id=drive_id,
    )
    svc._token = "SECRET_DELEGATED_TOKEN_3C2"
    svc._refresh_token = "SECRET_REFRESH_TOKEN_3C2"
    svc._token_expires_at = 9_999_999_999
    if user_id is not None:
        svc._account_namespace = account_namespace("microsoft_graph", f"user:{user_id}")
        svc._account_namespace_version = namespace_version
    return svc


def _make_change(provider_file_id: str = "file-3c2", drive_id: str = "drv-3c2"):
    return {
        "file_id": f"onedrive_{provider_file_id}",
        "provider_file_id": provider_file_id,
        "action": "MODIFY",
        "actor_email": None,
        "timestamp": datetime(2026, 12, 6, 11, 0, 0, tzinfo=timezone.utc),
        "deleted": False,
        "shared": False,
        "file_record": {
            "id": f"onedrive_{provider_file_id}",
            "provider_file_id": provider_file_id,
            "name": "Quarterly.xlsx",
            "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "size": 512,
            "source": "onedrive",
            "drive_id": drive_id,
        },
    }


def _mock_http_response(status_code: int, payload: dict):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {}
    resp.json.return_value = payload
    resp.raise_for_status = MagicMock()
    return resp


# ---------------------------------------------------------------------------
# M-1: Legacy mirror failure isolation & self-healing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m1_mirror_false_return_preserves_authoritative_commit_and_healthy_state(db, caplog):
    svc = _org_service("tenant-m1-false", "drv-m1-false")
    scope = account_namespace("microsoft_graph", "tenant:tenant-m1-false")
    target = CollectorLeaseTarget("microsoft_graph", scope, "drv-m1-false")
    secret_cursor = "https://graph.microsoft.com/delta?token=SECRET_M1_FALSE_CUR"

    with caplog.at_level(logging.WARNING), \
         patch.object(svc, "get_delta_events", return_value=([_make_change("f-m1a", "drv-m1-false")], secret_cursor)), \
         patch.object(svc, "sync_token_state_to_db"), \
         patch("app.services.graph_delta_sync.save_delta_cursor", new_callable=AsyncMock, return_value=False):
        res = await sync_drive_delta(db, service=svc, worker_id="w-m1-false")

    assert res["delta_cursor_saved"] is True
    assert res["cursor_mirror_synced"] is False
    assert res["events_ingested"] == 1
    assert await get_cursor_checkpoint_by_key(db, target.lease_key) == secret_cursor

    stored = await db.system_config.find_one({"key": target.lease_key})
    assert stored["status"] == "healthy"
    assert stored["retry_count"] == 0
    assert stored["last_error_category"] is None

    # Logs must never leak cursor contents, tokens, or account namespace
    log_text = caplog.text
    assert "SECRET_M1_FALSE_CUR" not in log_text
    assert "SECRET_ACCESS_TOKEN_3C2" not in log_text
    assert scope not in log_text


@pytest.mark.asyncio
async def test_m1_mirror_pymongo_error_preserves_healthy_state_and_repairs_on_next_sync(db):
    svc = _org_service("tenant-m1-err", "drv-m1-err")
    scope = account_namespace("microsoft_graph", "tenant:tenant-m1-err")
    target = CollectorLeaseTarget("microsoft_graph", scope, "drv-m1-err")
    cursor_v1 = "https://graph.microsoft.com/delta?token=M1_V1"
    cursor_v2 = "https://graph.microsoft.com/delta?token=M1_V2"

    # Sync 1: authoritative commit succeeds, legacy mirror raises transient PyMongoError
    with patch.object(svc, "get_delta_events", return_value=([_make_change("f-m1b", "drv-m1-err")], cursor_v1)), \
         patch.object(svc, "sync_token_state_to_db"), \
         patch("app.services.graph_delta_sync.save_delta_cursor", new_callable=AsyncMock, side_effect=PyMongoError("transient mirror write error")):
        res1 = await sync_drive_delta(db, service=svc, worker_id="w-m1-err-1")

    assert res1["delta_cursor_saved"] is True
    assert res1["cursor_mirror_synced"] is False
    assert await get_cursor_checkpoint_by_key(db, target.lease_key) == cursor_v1
    assert await load_delta_cursor(db, drive_id="drv-m1-err", account_id=scope) is None

    stored1 = await db.system_config.find_one({"key": target.lease_key})
    assert stored1["status"] == "healthy"
    assert stored1["retry_count"] == 0

    # Sync 2 (after restart with fresh worker): reads authoritative cursor_v1 and repairs mirror to cursor_v2
    seen_cursors = []

    def sync2_delta(delta_link=None):
        seen_cursors.append(delta_link)
        return [], cursor_v2

    with patch.object(svc, "get_delta_events", side_effect=sync2_delta), \
         patch.object(svc, "sync_token_state_to_db"):
        res2 = await sync_drive_delta(db, service=svc, worker_id="w-m1-err-2")

    assert seen_cursors == [cursor_v1]
    assert res2["delta_cursor_saved"] is True
    assert res2["cursor_mirror_synced"] is True
    assert await get_cursor_checkpoint_by_key(db, target.lease_key) == cursor_v2
    assert await load_delta_cursor(db, drive_id="drv-m1-err", account_id=scope) == cursor_v2


# ---------------------------------------------------------------------------
# M-2: Delegated cold-start drive discovery before lease acquisition
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m2_delegated_cold_start_discovers_drive_before_lease_acquisition(db):
    svc = _delegated_service(user_id="user-cold-1", drive_id="")
    scope = svc.account_namespace
    assert scope is not None
    assert svc.drive_id == ""

    def fake_discover(access_token: str):
        svc._discovered_drive_id = "drv-personal-discovered"

    with patch.object(svc, "get_access_token", return_value="tok-1"), \
         patch.object(svc, "_discover_personal_drive", side_effect=fake_discover) as mock_discover, \
         patch.object(svc, "sync_token_state_to_db", new_callable=AsyncMock), \
         patch.object(svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/delta?token=COLD_1")):
        res1 = await sync_drive_delta(db, service=svc, worker_id="w-cold-1")

    assert mock_discover.call_count == 1
    assert res1["fencing_token"] == 1

    # Lease MUST be on discovered drive scope, NEVER "default"
    discovered_target = CollectorLeaseTarget("microsoft_graph", scope, "drv-personal-discovered")
    default_target = CollectorLeaseTarget("microsoft_graph", scope, "default")
    assert await inspect_lease(db, discovered_target) is not None
    assert await inspect_lease(db, default_target) is None

    # Subsequent sync on now-hydrated service skips discovery and advances same lease to generation 2
    with patch.object(svc, "_discover_personal_drive") as mock_discover2, \
         patch.object(svc, "sync_token_state_to_db", new_callable=AsyncMock), \
         patch.object(svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/delta?token=COLD_2")):
        res2 = await sync_drive_delta(db, service=svc, worker_id="w-cold-2")

    mock_discover2.assert_not_called()
    assert res2["fencing_token"] == 2
    assert await get_cursor_checkpoint_by_key(db, discovered_target.lease_key) == "https://graph.microsoft.com/delta?token=COLD_2"


@pytest.mark.asyncio
async def test_m2_delegated_cold_start_and_hydrated_manual_endpoint_contend_on_same_lease(client, db):
    from conftest import create_user, csrf_headers, login

    await create_user("admin-m2", role="ADMIN")
    tok = (await login(client, "admin-m2"))["access_token"]
    headers = {"Authorization": f"Bearer {tok}", **csrf_headers(client)}

    # Cold-start delegated service (no drive_id yet) vs hydrated lease already held on discovered drive
    svc = _delegated_service(user_id="user-m2-contend", drive_id="")
    scope = svc.account_namespace
    assert scope is not None
    target = CollectorLeaseTarget("microsoft_graph", scope, "drv-personal-shared")
    acq = await acquire_lease(db, target, "worker-sched-hydrated", ttl_seconds=60)
    assert acq.acquired

    def fake_discover(access_token: str):
        svc._discovered_drive_id = "drv-personal-shared"

    with patch("app.api.files.onedrive_service", svc), \
         patch.object(svc, "get_access_token", return_value="tok-1"), \
         patch.object(svc, "_discover_personal_drive", side_effect=fake_discover), \
         patch.object(svc, "sync_token_state_to_db", new_callable=AsyncMock), \
         patch.object(svc, "get_delta_events") as mock_delta:
        resp = await client.post("/api/files/onedrive/ingest-events", headers=headers)

    assert resp.status_code == 409
    mock_delta.assert_not_called()


@pytest.mark.asyncio
async def test_m2_delegated_missing_drive_or_identity_shift_fails_closed(db):
    # Case 1: Delegated discovery fails to populate drive_id -> fails closed before acquiring "default" lease
    svc_nodrv = _delegated_service(user_id="user-nodrv", drive_id="")
    scope_nodrv = svc_nodrv.account_namespace
    assert scope_nodrv is not None

    with patch.object(svc_nodrv, "get_access_token", return_value="tok-1"), \
         patch.object(svc_nodrv, "_discover_personal_drive", return_value=None), \
         patch.object(svc_nodrv, "sync_token_state_to_db", new_callable=AsyncMock):
        with pytest.raises(RuntimeError, match="resolved drive identifier"):
            await sync_drive_delta(db, service=svc_nodrv, worker_id="w-nodrv")

    assert await inspect_lease(db, CollectorLeaseTarget("microsoft_graph", scope_nodrv, "default")) is None

    # Case 2: Delegated account identity shifts during drive discovery -> aborts before lease acquisition
    svc_shift = _delegated_service(user_id="user-before-shift", drive_id="")

    def shifting_discover(access_token: str):
        svc_shift._discovered_drive_id = "drv-shifted"
        svc_shift._account_namespace = account_namespace("microsoft_graph", "user:user-after-shift")

    with patch.object(svc_shift, "get_access_token", return_value="tok-1"), \
         patch.object(svc_shift, "_discover_personal_drive", side_effect=shifting_discover), \
         patch.object(svc_shift, "sync_token_state_to_db", new_callable=AsyncMock):
        with pytest.raises(CursorRevisionConflictError, match="identity changed"):
            await sync_drive_delta(db, service=svc_shift, worker_id="w-shift")

    assert await db.system_config.count_documents({}) == 0

    # Case 3: Missing immutable identity -> MissingImmutableAccountIdentityError
    svc_noid = _delegated_service(user_id=None, drive_id="")
    with patch.object(svc_noid, "get_access_token", return_value="tok-1"), \
         patch.object(svc_noid, "_discover_personal_drive", return_value=None):
        with pytest.raises(MissingImmutableAccountIdentityError):
            await sync_drive_delta(db, service=svc_noid, worker_id="w-noid")

    # Case 4: Organization (app-only) account does NOT run delegated discovery
    org_svc = _org_service("tenant-m2-org", "drv-m2-org")
    with patch.object(org_svc, "_discover_personal_drive") as mock_org_disc, \
         patch.object(org_svc, "sync_token_state_to_db"), \
         patch.object(org_svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/delta?token=ORG_OK")):
        res_org = await sync_drive_delta(db, service=org_svc, worker_id="w-org")
    mock_org_disc.assert_not_called()
    assert res_org["delta_cursor_saved"] is True


# ---------------------------------------------------------------------------
# L-1: Per-drive resync tracking under concurrent drive syncs
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_l1_concurrent_drive_syncs_isolate_resync_status_on_shared_singleton(db):
    svc = _org_service("tenant-l1-conc", "drv-a")
    scope = account_namespace("microsoft_graph", "tenant:tenant-l1-conc")
    target_a = CollectorLeaseTarget("microsoft_graph", scope, "drv-a")
    target_b = CollectorLeaseTarget("microsoft_graph", scope, "drv-b")

    # Seed an expired cursor for drv-a so get_delta_events receives a non-None delta_link
    with patch.object(svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/v1.0/drives/drv-a/root/delta?token=EXPIRED_A")), \
         patch.object(svc, "sync_token_state_to_db"):
        await sync_drive_delta(db, drive_id="drv-a", service=svc, worker_id="w-seed")

    # Now run drv-a (hits 410 resyncRequired) and drv-b (normal 200) CONCURRENTLY on the same svc singleton
    def fake_graph_get(url: str, **kwargs):
        if "drv-a" in url and "EXPIRED_A" in url:
            return _mock_http_response(410, {"error": {"code": "resyncRequired"}})
        if "drv-a" in url:
            return _mock_http_response(200, {"value": [], "@odata.deltaLink": "https://graph.microsoft.com/v1.0/drives/drv-a/root/delta?token=FRESH_A"})
        return _mock_http_response(200, {"value": [], "@odata.deltaLink": "https://graph.microsoft.com/v1.0/drives/drv-b/root/delta?token=NORMAL_B"})

    with patch.object(svc, "_graph_get", side_effect=fake_graph_get), \
         patch.object(svc, "sync_token_state_to_db"):
        res_a, res_b = await asyncio.gather(
            sync_drive_delta(db, drive_id="drv-a", service=svc, worker_id="w-conc-a"),
            sync_drive_delta(db, drive_id="drv-b", service=svc, worker_id="w-conc-b"),
        )

    assert res_a["resynced"] is True
    assert res_b["resynced"] is False

    doc_a = await db.system_config.find_one({"key": target_a.lease_key})
    doc_b = await db.system_config.find_one({"key": target_b.lease_key})
    assert doc_a["resync_status"] == "resync_completed"
    assert doc_a["last_resync_at"] is not None
    assert doc_b["resync_status"] == "none"
    assert doc_b.get("last_resync_at") is None

    # Health reporting reflects both targets accurately
    health = await get_graph_collector_health(db)
    resync_states = sorted(t["resync_status"] for t in health["targets"])
    assert resync_states == ["none", "resync_completed"]


# ---------------------------------------------------------------------------
# Real standalone MongoDB verification for M-1 & L-1
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_real_standalone_mongodb_m1_mirror_isolation_and_repair():
    if os.getenv("TEST_USE_REAL_MONGO") != "1":
        pytest.skip("Set TEST_USE_REAL_MONGO=1 to run real standalone MongoDB Phase 3C.2 test")

    from motor.motor_asyncio import AsyncIOMotorClient
    from pymongo import ASCENDING

    client = AsyncIOMotorClient("mongodb://localhost:27017", serverSelectionTimeoutMS=4000, tz_aware=True)
    db_name = f"saas_monitor_phase3c2_{uuid4().hex[:12]}"
    real_db = client[db_name]
    try:
        hello = await client.admin.command("hello")
        assert "setName" not in hello, "Requires standalone MongoDB"
        await real_db.system_config.create_index([("key", ASCENDING)], unique=True)
        await real_db.events.create_index([("event_id", ASCENDING)], unique=True)

        svc = _org_service("tenant-real-3c2", "drv-real-3c2")
        scope = account_namespace("microsoft_graph", "tenant:tenant-real-3c2")
        target = CollectorLeaseTarget("microsoft_graph", scope, "drv-real-3c2")

        with patch.object(svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/delta?token=REAL_M1_1")), \
             patch.object(svc, "sync_token_state_to_db"), \
             patch("app.services.graph_delta_sync.save_delta_cursor", new_callable=AsyncMock, side_effect=PyMongoError("mirror down")), \
             patch("app.services.graph_delta_sync.record_audit", new_callable=AsyncMock):
            r1 = await sync_drive_delta(real_db, service=svc, worker_id="real-3c2-w1")

        assert r1["delta_cursor_saved"] is True
        assert r1["cursor_mirror_synced"] is False
        assert await get_cursor_checkpoint_by_key(real_db, target.lease_key) == "https://graph.microsoft.com/delta?token=REAL_M1_1"
        doc1 = await real_db.system_config.find_one({"key": target.lease_key})
        assert doc1["status"] == "healthy"
        assert doc1["retry_count"] == 0

        # Next sync repairs mirror cleanly
        with patch.object(svc, "get_delta_events", return_value=([], "https://graph.microsoft.com/delta?token=REAL_M1_2")), \
             patch.object(svc, "sync_token_state_to_db"), \
             patch("app.services.graph_delta_sync.record_audit", new_callable=AsyncMock):
            r2 = await sync_drive_delta(real_db, service=svc, worker_id="real-3c2-w2")

        assert r2["cursor_mirror_synced"] is True
        assert await get_cursor_checkpoint_by_key(real_db, target.lease_key) == "https://graph.microsoft.com/delta?token=REAL_M1_2"
        assert await load_delta_cursor(real_db, drive_id="drv-real-3c2", account_id=scope) == "https://graph.microsoft.com/delta?token=REAL_M1_2"
    finally:
        await client.drop_database(db_name)
        client.close()
