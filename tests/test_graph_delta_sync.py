"""Comprehensive tests for automated Microsoft Graph delta monitoring and background scheduler."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from unittest.mock import MagicMock, patch

import pytest
import requests

from app.services.graph_delta_sync import (
    _sync_lock,
    get_graph_delta_scheduler_status,
    load_delta_cursor,
    periodic_graph_delta_scheduler,
    run_graph_delta_sync_cycle,
    save_delta_cursor,
    sync_drive_delta,
)
from app.services.onedrive import OneDriveService
from app.services.provider_identity import account_namespace
from app.services.graph_delta_sync import _cursor_config_key, _legacy_cursor_config_key


def _mock_response(status_code: int = 200, payload: dict | None = None, headers: dict | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = payload or {}
    if status_code >= 400:
        err = requests.HTTPError(f"HTTP {status_code}")
        err.response = resp
        resp.raise_for_status.side_effect = err
    else:
        resp.raise_for_status.return_value = None
    return resp


def _configured_service(site_id: str = "") -> OneDriveService:
    svc = OneDriveService(
        tenant_id="tenant-1",
        client_id="client-1",
        client_secret="secret-1",
        drive_id="drv-primary",
        site_id=site_id,
    )
    svc._token = "fake-access-token"
    svc._token_expires_at = 9_999_999_999
    return svc


def test_delta_pagination_expired_410_reset_throttling_and_network_retry():
    """Verify @odata.nextLink pagination, 410 Gone cursor reset, 429 Retry-After, and ConnectionError retry."""
    svc = _configured_service()

    # 1. Pagination across 2 pages + strict actor rule (missing lastModifiedBy must NOT fall back to owner)
    page1 = _mock_response(200, {
        "value": [
            {
                "id": "item-p1",
                "name": "Q1_Report.pdf",
                "size": 1024,
                "file": {"mimeType": "application/pdf"},
                "createdDateTime": "2026-12-01T10:00:00Z",
                "lastModifiedDateTime": "2026-12-01T10:00:00Z",
                "createdBy": {"user": {"email": "owner@corp.com"}},
                # No lastModifiedBy -> actor_email must remain None (never fabricated from owner)
                "parentReference": {"driveId": "drv-primary"},
            }
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/drives/drv-primary/root/delta?skiptoken=page2",
    })
    page2 = _mock_response(200, {
        "value": [
            {
                "id": "item-p2",
                "name": "Budget.xlsx",
                "size": 2048,
                "file": {"mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
                "createdDateTime": "2026-12-01T09:00:00Z",
                "lastModifiedDateTime": "2026-12-01T11:00:00Z",
                "lastModifiedBy": {"user": {
                    "email": "editor@corp.com",
                    "id": "graph-editor",
                    "displayName": "Editor Example",
                }},
                "parentReference": {"driveId": "drv-primary"},
            }
        ],
        "@odata.deltaLink": "https://graph.microsoft.com/v1.0/drives/drv-primary/root/delta?token=final_cursor_xyz",
    })

    with patch("app.services.onedrive.requests.get", side_effect=[page1, page2]):
        changes, next_link = svc.get_delta_events()

    assert len(changes) == 2
    assert changes[0]["action"] == "UPLOAD"
    assert changes[0]["actor_email"] is None  # Never fabricated from owner
    assert changes[0]["actor_id"] is None
    assert changes[0]["actor_display_name"] is None
    assert changes[1]["action"] == "MODIFY"
    assert changes[1]["actor_email"] == "editor@corp.com"
    assert changes[1]["actor_id"] == "graph-editor"
    assert changes[1]["actor_display_name"] == "Editor Example"
    assert next_link.endswith("token=final_cursor_xyz")

    # 2. Expired delta token (410 Gone) automatically resets to fresh baseline
    gone_resp = _mock_response(410, {"error": {"code": "resyncRequired"}})
    fresh_resp = _mock_response(200, {
        "value": [
            {
                "id": "item-fresh",
                "name": "Fresh.docx",
                "size": 512,
                "file": {"mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
                "createdDateTime": "2026-12-02T10:00:00Z",
                "lastModifiedDateTime": "2026-12-02T11:00:00Z",
                "parentReference": {"driveId": "drv-primary"},
            }
        ],
        "@odata.deltaLink": "https://graph.microsoft.com/v1.0/drives/drv-primary/root/delta?token=fresh_cursor",
    })
    with patch("app.services.onedrive.requests.get", side_effect=[gone_resp, fresh_resp]) as mock_get:
        changes_reset, next_reset = svc.get_delta_events(
            delta_link="https://graph.microsoft.com/v1.0/drives/drv-primary/root/delta?token=expired_old"
        )
    assert len(changes_reset) == 1
    assert next_reset.endswith("token=fresh_cursor")
    assert mock_get.call_count == 2
    assert "/root/delta?$top=100" in mock_get.call_args_list[1].args[0]

    # 3. 429 Retry-After throttling + transient ConnectionError retry
    throttled = _mock_response(429, headers={"Retry-After": "0.01"})
    ok_after_retry = _mock_response(200, {"value": [], "@odata.deltaLink": "https://graph.microsoft.com/delta?token=ok"})
    with patch("app.services.onedrive.requests.get", side_effect=[requests.ConnectionError("reset"), throttled, ok_after_retry]):
        changes_ok, cursor_ok = svc.get_delta_events()
    assert changes_ok == []
    assert cursor_ok.endswith("token=ok")


def test_delta_token_refresh_failure_raises_clean_runtime_error():
    """401 followed by failed token refresh raises clean RuntimeError without leaking tokens."""
    svc = _configured_service()
    unauth = _mock_response(401, {"error": {"code": "InvalidAuthenticationToken"}})
    with patch("app.services.onedrive.requests.get", return_value=unauth), \
         patch.object(svc, "get_access_token", side_effect=["expired-tok", RuntimeError("Refresh failed")]):
        with pytest.raises(RuntimeError):
            svc.get_delta_events()


@pytest.mark.asyncio
async def test_encrypted_cursor_persistence_initial_subsequent_and_deduplication(db):
    """Delta links are encrypted at rest, reused on subsequent syncs, and duplicate events are ignored."""
    secret_cursor = "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=SENSITIVE_DELTA_TOKEN_999"
    scope = account_namespace("microsoft_graph", "tenant-test")
    await save_delta_cursor(db, secret_cursor, drive_id="drv-enc", account_id=scope, changes_count=1, events_ingested=1)

    raw_doc = await db.system_config.find_one({"key": _cursor_config_key("drv-enc", scope)})
    assert raw_doc is not None
    assert "delta_link_enc" in raw_doc
    assert "delta_link" not in raw_doc
    assert "SENSITIVE_DELTA_TOKEN_999" not in json.dumps(raw_doc, default=str)

    loaded = await load_delta_cursor(db, drive_id="drv-enc", account_id=scope)
    assert loaded == secret_cursor
    # Run initial + subsequent sync with same change -> second run deduplicates cleanly
    svc = _configured_service()
    ts = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
    change = {
        "file_id": "onedrive_dup_1",
        "provider_file_id": "dup_1",
        "action": "MODIFY",
        "actor_email": None,
        "timestamp": ts,
        "deleted": False,
        "shared": False,
        "file_record": {
            "id": "onedrive_dup_1",
            "provider_file_id": "dup_1",
            "name": "Notes.docx",
            "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "size": 100,
            "source": "onedrive",
            "drive_id": "drv-primary",
        },
    }

    received_cursors = []

    def fake_get_delta(delta_link=None):
        received_cursors.append(delta_link)
        return [change], "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=CURSOR_V2"

    with patch.object(svc, "get_delta_events", side_effect=fake_get_delta), \
         patch.object(svc, "sync_token_state_to_db"):
        res1 = await sync_drive_delta(db, service=svc)
        res2 = await sync_drive_delta(db, service=svc)

    assert received_cursors[0] is None
    assert received_cursors[1] == "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=CURSOR_V2"
    assert res1["events_ingested"] == 1
    assert res2["events_ingested"] == 0
    assert res2["duplicates"] == 1
    assert await db.events.count_documents({"resource_id": "onedrive_dup_1"}) == 1


@pytest.mark.asyncio
async def test_legacy_plaintext_delta_cursor_is_encrypted_on_load(db):
    legacy_cursor = "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=legacy-sensitive"
    scope = account_namespace("microsoft_graph", "tenant:tenant-legacy")
    await db.system_config.insert_one({
        "key": _legacy_cursor_config_key("legacy-drive"),
        "account_namespace": scope,
        "delta_link": legacy_cursor,
        "last_changes_count": 3,
        "last_events_ingested": 2,
    })
    loaded = await load_delta_cursor(db, drive_id="legacy-drive", account_id=scope)
    stored = await db.system_config.find_one({"key": _legacy_cursor_config_key("legacy-drive")})
    assert loaded == legacy_cursor
    assert "delta_link" not in stored
    scoped = await db.system_config.find_one({"key": _cursor_config_key("legacy-drive", scope)})
    assert scoped["delta_link_enc"] != legacy_cursor
    assert "legacy-sensitive" not in json.dumps(scoped, default=str)
    assert scoped["last_changes_count"] == 3
    assert scoped["last_events_ingested"] == 2


@pytest.mark.asyncio
async def test_graph_cursor_account_isolation_and_revision_cas(db):
    first_scope = account_namespace("microsoft_graph", "tenant-one")
    second_scope = account_namespace("microsoft_graph", "tenant-two")
    assert await save_delta_cursor(db, "cursor-one", drive_id="shared-drive", account_id=first_scope, expected_revision=0)
    assert await save_delta_cursor(db, "cursor-two", drive_id="shared-drive", account_id=second_scope, expected_revision=0)
    assert await load_delta_cursor(db, "shared-drive", account_id=first_scope) == "cursor-one"
    assert await load_delta_cursor(db, "shared-drive", account_id=second_scope) == "cursor-two"
    assert not await save_delta_cursor(db, "stale", drive_id="shared-drive", account_id=first_scope, expected_revision=0)
    assert await load_delta_cursor(db, "shared-drive", account_id=first_scope) == "cursor-one"


@pytest.mark.asyncio
async def test_graph_cursor_concurrent_initial_writes_and_tampered_ciphertext_fail_closed(db):
    scope = account_namespace("microsoft_graph", "tenant-concurrent")
    results = await asyncio.gather(*[
        save_delta_cursor(db, f"cursor-{i}", drive_id="concurrent-drive", account_id=scope, expected_revision=0)
        for i in range(2)
    ])
    assert sorted(results) == [False, True]
    key = _cursor_config_key("concurrent-drive", scope)
    await db.system_config.update_one({"key": key}, {"$set": {"delta_link_enc": "v1:tampered"}})
    from app.services.graph_delta_sync import CursorDecryptionError
    with pytest.raises(CursorDecryptionError):
        await load_delta_cursor(db, "concurrent-drive", account_id=scope)


@pytest.mark.asyncio
async def test_multi_drive_cycle_sharepoint_vs_onedrive_and_live_activity_retrieval(client, db):
    """Scheduled cycle syncs OneDrive & SharePoint drives, tolerates missing permissions, and feeds Live Activity."""
    from conftest import create_user, login

    await create_user("delta-soc-admin", role="ADMIN")
    await create_user("alice-verified", email="alice@corp.com", role="USER")

    svc = _configured_service(site_id="contoso.sharepoint.com,site-1,web-1")
    await db.provider_identities.insert_one({
        "provider": "onedrive", "account_namespace": svc.account_namespace,
        "provider_actor_id": "graph-alice", "user_id": "alice-verified", "active": True,
    })
    ts = datetime(2026, 12, 5, 11, 0, 0, tzinfo=timezone.utc)

    od_change = {
        "file_id": "onedrive_od_item",
        "provider_file_id": "od_item",
        "action": "UPLOAD",
        "actor_email": "alice@corp.com",
        "actor_id": "graph-alice",
        "actor_display_name": "Alice Example",
        "timestamp": ts,
        "deleted": False,
        "shared": False,
        "file_record": {
            "id": "onedrive_od_item",
            "provider_file_id": "od_item",
            "name": "Personal_Budget.xlsx",
            "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "size": 500,
            "source": "onedrive",
            "drive_id": "drv-primary",
            "webUrl": "https://contoso-my.sharepoint.com/personal/alice/Documents/Personal_Budget.xlsx",
        },
    }
    sp_change = {
        "file_id": "onedrive_sp_item",
        "provider_file_id": "sp_item",
        "action": "PERMISSION_CHANGE",
        "actor_email": "unknown_external@other.com",  # Unmapped -> must stay unverified
        "timestamp": ts,
        "deleted": False,
        "shared": True,
        "file_record": {
            "id": "onedrive_sp_item",
            "provider_file_id": "sp_item",
            "name": "Board_Strategy.pptx",
            "mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "size": 900,
            "source": "onedrive",
            "site_id": "contoso.sharepoint.com,site-1,web-1",
            "drive_id": "drv-sp-board",
            "webUrl": "https://contoso.sharepoint.com/sites/Board/Shared%20Documents/Board_Strategy.pptx",
        },
    }

    def fake_get_delta(delta_link=None, max_items=500, drive_id=None):
        if drive_id == "drv-sp-board":
            return [sp_change], "https://graph.microsoft.com/delta?token=sp_cur"
        return [od_change], "https://graph.microsoft.com/delta?token=od_cur"

    with patch.object(svc, "get_delta_events", side_effect=fake_get_delta), \
         patch.object(svc, "list_site_drives", return_value=[{"drive_id": "drv-sp-board", "site_id": svc.site_id}]), \
         patch.object(svc, "sync_token_state_to_db"):
        summary = await run_graph_delta_sync_cycle(db=db, service=svc)

    assert summary["status"] == "ok"
    assert summary["drives_synced"] == 2
    assert summary["events_ingested"] == 2

    token = (await login(client, "delta-soc-admin"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Verify OneDrive event in Live Activity (verified mapped user, source=provider_api, action=UPLOAD)
    od_resp = await client.get("/api/events", params={"saas_app": "onedrive", "source": "provider_api"}, headers=headers)
    assert od_resp.status_code == 200
    od_items = od_resp.json()
    assert len(od_items) == 1
    assert od_items[0]["resource_name"] == "Personal_Budget.xlsx"
    assert od_items[0]["action"] == "UPLOAD"
    assert od_items[0]["user_id"] == "alice-verified"
    assert od_items[0]["metadata"]["identity_verified"] is True
    assert od_items[0]["user_display_name"] == "Alice Example"
    assert od_items[0]["display_identity_status"] == "PROVIDER_REPORTED"

    # Verify SharePoint event in Live Activity (unmapped actor stays unverified, provider=sharepoint)
    sp_resp = await client.get("/api/events", params={"saas_app": "sharepoint", "source": "provider_api"}, headers=headers)
    assert sp_resp.status_code == 200
    sp_items = sp_resp.json()
    assert len(sp_items) == 1
    assert sp_items[0]["resource_name"] == "Board_Strategy.pptx"
    assert sp_items[0]["action"] == "PERMISSION_CHANGE"
    assert sp_items[0]["user_id"] is None
    assert sp_items[0]["metadata"]["identity_verified"] is False


@pytest.mark.asyncio
async def test_scheduler_startup_shutdown_and_overlap_guard(db):
    """Scheduler starts, runs a cycle, prevents overlap, and shuts down gracefully on stop_event."""
    svc = _configured_service()

    # Overlap guard check
    async with _sync_lock:
        skipped = await run_graph_delta_sync_cycle(db=db, service=svc)
    assert skipped["status"] == "skipped_in_progress"

    stop_event = asyncio.Event()
    calls = 0

    def fake_delta(delta_link=None):
        nonlocal calls
        calls += 1
        stop_event.set()
        return [], "https://graph.microsoft.com/delta?token=sched_1"

    with patch.object(svc, "get_delta_events", side_effect=fake_delta), \
         patch.object(svc, "sync_token_state_to_db"):
        task = asyncio.create_task(
            periodic_graph_delta_scheduler(interval_seconds=60, stop_event=stop_event, service=svc, db=db)
        )
        await asyncio.wait_for(task, timeout=5.0)

    assert calls == 1
    status = get_graph_delta_scheduler_status()
    assert status["running"] is False
    assert status["last_cycle_status"] == "ok"
