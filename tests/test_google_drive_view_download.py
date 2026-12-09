"""Regression tests for genuine Google Drive VIEW and DOWNLOAD monitoring."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agent.collectors.windows import FileCollector
from app.models.event import ActionEnum
from app.proxy.event_mapper import EventMapper
from app.services import cloud_activity, google_drive_collector as collector, monitoring
from app.services.provider_identity import account_namespace
from conftest import bearer, create_user, login


async def _enroll_device(db, user_id: str, raw_token: str, device_id: str = "dev-gdrive-01") -> None:
    await db.devices.insert_one({
        "device_id": device_id,
        "user_id": user_id,
        "hostname": "WIN-SEC-01",
        "os_version": "Windows 11",
        "agent_version": "1.2.0",
        "status": "ACTIVE",
        "token_hash": hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
        "enrolled_at": datetime.now(timezone.utc),
    })


def test_drive_changes_distinguishes_genuine_viewed_by_me_from_modify_and_never_fabricates_download():
    namespace = account_namespace("google_drive", "view-check-subject")

    # 1. Genuine view: viewedByMeTime matches change time while modifiedTime is much earlier
    viewed = collector._change_event({
        "changeType": "file",
        "fileId": "file-view-1",
        "time": "2026-12-09T11:00:00Z",
        "removed": False,
        "file": {
            "id": "file-view-1",
            "name": "Board_Deck.pdf",
            "mimeType": "application/pdf",
            "createdTime": "2026-12-01T08:00:00Z",
            "modifiedTime": "2026-12-08T15:00:00Z",
            "viewedByMeTime": "2026-12-09T11:00:00Z",
        },
    }, namespace)
    assert viewed is not None
    assert viewed.event_type == "google_drive.file_viewed"
    assert viewed.action == ActionEnum.VIEW
    assert viewed.actor_id is None  # Missing user identity never fabricated

    # 2. Genuine modification: modifiedTime also matches change time -> must remain MODIFY
    modified = collector._change_event({
        "changeType": "file",
        "fileId": "file-mod-1",
        "time": "2026-12-09T11:05:00Z",
        "removed": False,
        "file": {
            "id": "file-mod-1",
            "name": "Board_Deck.pdf",
            "mimeType": "application/pdf",
            "createdTime": "2026-12-01T08:00:00Z",
            "modifiedTime": "2026-12-09T11:05:00Z",
            "viewedByMeTime": "2026-12-09T11:05:00Z",
        },
    }, namespace)
    assert modified is not None
    assert modified.event_type == "google_drive.file_modified"
    assert modified.action == ActionEnum.MODIFY

    # 3. Ordinary metadata change without viewedByMeTime never fabricates VIEW or DOWNLOAD
    plain = collector._change_event({
        "changeType": "file",
        "fileId": "file-plain-1",
        "time": "2026-12-09T11:10:00Z",
        "removed": False,
        "file": {"id": "file-plain-1", "name": "Notes.txt", "mimeType": "text/plain"},
    }, namespace)
    assert plain is not None
    assert plain.action == ActionEnum.MODIFY
    assert plain.action not in {ActionEnum.VIEW, ActionEnum.DOWNLOAD}


def test_proxy_mapper_classifies_genuine_google_drive_view_and_download():
    # Genuine Drive download via drive.usercontent.google.com
    dl_event = EventMapper.create_event_from_request(
        method="GET",
        url="https://drive.usercontent.google.com/download?id=1AbCdEfGhIjKlMnOpQrStUvWxYz&export=download&authuser=0",
        headers={"User-Agent": "Mozilla/5.0"},
        client_ip="10.0.0.5",
        status_code=200,
    )
    assert dl_event.saas_app == "google_drive"
    assert dl_event.action == ActionEnum.DOWNLOAD
    assert dl_event.event_type == "google_drive.file_downloaded"
    assert dl_event.resource_id == "1AbCdEfGhIjKlMnOpQrStUvWxYz"
    assert dl_event.user_id is None  # Missing verified identity remains None

    # Genuine Drive file preview/open
    view_event = EventMapper.create_event_from_request(
        method="GET",
        url="https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/view?usp=sharing",
        headers={"User-Agent": "Mozilla/5.0"},
        client_ip="10.0.0.5",
        status_code=200,
    )
    assert view_event.saas_app == "google_drive"
    assert view_event.action == ActionEnum.VIEW
    assert view_event.event_type == "google_drive.file_viewed"
    assert view_event.resource_id == "1AbCdEfGhIjKlMnOpQrStUvWxYz"


def test_windows_agent_zone_identifier_detects_google_drive_download_without_reading_secrets():
    zone_text = (
        "[ZoneTransfer]\r\n"
        "ZoneId=3\r\n"
        "ReferrerUrl=https://drive.google.com/drive/my-drive\r\n"
        "HostUrl=https://drive.usercontent.google.com/download?id=1ZyXwVuTsRqPoNmLkJiHgFeDcBa&export=download&token=TOP_SECRET_TOKEN\r\n"
    )
    parsed = FileCollector._parse_google_drive_zone_text(zone_text)
    assert parsed == {
        "origin_host": "drive.google.com",
        "drive_file_id": "1ZyXwVuTsRqPoNmLkJiHgFeDcBa",
    }
    assert "TOP_SECRET_TOKEN" not in str(parsed)

    # Non-Google-Drive download must NOT be misclassified as Google Drive
    other_zone = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.org/archive.zip\r\n"
    assert FileCollector._parse_google_drive_zone_text(other_zone) is None

    # Verify FileCollector emits deduplicated google_drive.file_downloaded event
    fc = FileCollector([Path(".")])
    fc._read_google_drive_zone_origin = lambda _p: {
        "origin_host": "drive.usercontent.google.com",
        "drive_file_id": "1ZyXwVuTsRqPoNmLkJiHgFeDcBa",
    }
    fc._enqueue("file.created", Path("Q4_Financials.xlsx"), size=4096)
    fc._enqueue("file.created", Path("Q4_Financials.xlsx"), size=4096)
    events = fc.collect()
    assert len(events) == 2
    assert events[0]["event_type"] == "google_drive.file_downloaded"
    assert events[0]["action"] == "DOWNLOAD"
    assert events[0]["resource_name"] == "Q4_Financials.xlsx"
    assert events[0]["resource_id"] == "1ZyXwVuTsRqPoNmLkJiHgFeDcBa"
    # Deterministic event_id within same burst ensures backend deduplicates
    assert events[0]["event_id"] == events[1]["event_id"]


@pytest.mark.asyncio
async def test_endpoint_agent_and_provider_api_events_unify_with_auth_dedupe_and_identity_guards(client, db, monkeypatch):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    await create_user("gdrive-vd-admin", email="gdrive-vd-admin@example.com", role="ADMIN")
    await create_user("gdrive-vd-user", email="gdrive-vd-user@example.com", role="USER")
    await db.users.update_one({"user_id": "gdrive-vd-user"}, {"$set": {"monitoring_enabled": "ALLOWED"}})
    await _enroll_device(db, "gdrive-vd-user", "dev-token-gdrive-01", device_id="dev-gdrive-01")
    admin_login = await login(client, "gdrive-vd-admin")

    now_iso = datetime.now(timezone.utc).isoformat()

    # 1. Unauthenticated endpoint submission rejected (401)
    unauth = await client.post(
        "/api/agent/events",
        json=[{
            "event_id": "ep_gdrive_unauth_001",
            "event_type": "google_drive.file_downloaded",
            "timestamp": now_iso,
            "action": "DOWNLOAD",
            "resource_name": "Secret.pdf",
        }],
    )
    assert unauth.status_code == 401

    # 2. Action mismatch (e.g. trying to submit DOWNLOAD event_type with MODIFY action) rejected
    mismatch = await client.post(
        "/api/agent/events",
        headers={"X-Device-Token": "dev-token-gdrive-01"},
        json=[{
            "event_id": "ep_gdrive_mismatch_001",
            "event_type": "google_drive.file_downloaded",
            "timestamp": now_iso,
            "action": "MODIFY",
            "resource_name": "Secret.pdf",
        }],
    )
    assert mismatch.status_code == 200
    assert mismatch.json()["accepted"] == 0
    assert len(mismatch.json()["rejected"]) == 1

    # 3. Valid enrolled-device Google Drive DOWNLOAD + duplicate submission deduplicated
    dl_payload = [{
        "event_id": "ep_gdrive_dl_unique_001",
        "event_type": "google_drive.file_downloaded",
        "timestamp": now_iso,
        "action": "DOWNLOAD",
        "resource_id": "1ZyXwVuTsRqPoNmLkJiHgFeDcBa",
        "resource_name": "Q4_Financials.xlsx",
        "metadata": {"download_origin": "ntfs_zone_identifier", "origin_host": "drive.usercontent.google.com"},
    }]
    ok1 = await client.post("/api/agent/events", headers={"X-Device-Token": "dev-token-gdrive-01"}, json=dl_payload)
    assert ok1.status_code == 200, ok1.text
    assert ok1.json()["accepted"] == 1 and ok1.json()["duplicates"] == 0

    ok2 = await client.post("/api/agent/events", headers={"X-Device-Token": "dev-token-gdrive-01"}, json=dl_payload)
    assert ok2.status_code == 200
    assert ok2.json()["accepted"] == 0 and ok2.json()["duplicates"] == 1

    # 4. Provider API events: UPLOAD, MODIFY, DELETE, SHARE, VIEW (missing user & device stay None)
    namespace = account_namespace("google_drive", "unified-vd-subject")
    provider_events = [
        collector._activity_event({
            "timestamp": "2026-12-09T11:01:00Z",
            "actions": [{"detail": {"create": {"upload": {}}}}],
            "targets": [{"driveItem": {"name": "items/file-up-1", "title": "Upload.pdf"}}],
        }, namespace),
        collector._activity_event({
            "timestamp": "2026-12-09T11:02:00Z",
            "actions": [{"detail": {"edit": {}}}],
            "targets": [{"driveItem": {"name": "items/file-ed-1", "title": "Edited.docx"}}],
        }, namespace),
        collector._activity_event({
            "timestamp": "2026-12-09T11:03:00Z",
            "actions": [{"detail": {"delete": {}}}],
            "targets": [{"driveItem": {"name": "items/file-del-1", "title": "Old.csv"}}],
        }, namespace),
        collector._activity_event({
            "timestamp": "2026-12-09T11:04:00Z",
            "actions": [{"detail": {"permissionChange": {"addedPermissions": [{"role": "VIEWER"}]}}}],
            "targets": [{"driveItem": {"name": "items/file-sh-1", "title": "Shared.pptx"}}],
        }, namespace),
        collector._change_event({
            "changeType": "file",
            "fileId": "file-vw-1",
            "time": "2026-12-09T11:05:00Z",
            "removed": False,
            "file": {
                "id": "file-vw-1",
                "name": "Viewed.pdf",
                "mimeType": "application/pdf",
                "modifiedTime": "2026-12-08T10:00:00Z",
                "viewedByMeTime": "2026-12-09T11:05:00Z",
            },
        }, namespace),
    ]
    for ev in provider_events:
        assert ev is not None
        assert await cloud_activity.persist_cloud_activity(ev)

    # 5. Unified /api/events retrieval returns all 6 actions cleanly with truthful provenance
    resp = await client.get(
        "/api/events",
        params={"saas_app": "google_drive", "limit": 50},
        headers=bearer(admin_login["access_token"]),
    )
    assert resp.status_code == 200, resp.text
    rows = resp.json()
    by_action = {r["action"]: r for r in rows}
    assert set(by_action.keys()) >= {"DOWNLOAD", "VIEW", "UPLOAD", "MODIFY", "DELETE", "SHARE"}

    # Endpoint-agent DOWNLOAD has authenticated user & enrolled device
    dl_row = by_action["DOWNLOAD"]
    assert dl_row["source"] == "endpoint_agent"
    assert dl_row["saas_app"] == "google_drive"
    assert dl_row["user_id"] == "gdrive-vd-user"
    assert dl_row["device_id"] == "dev-gdrive-01"
    assert dl_row["resource_name"] == "Q4_Financials.xlsx"

    # Provider API VIEW has unverified user & no fabricated device
    vw_row = by_action["VIEW"]
    assert vw_row["source"] == "provider_api"
    assert vw_row["saas_app"] == "google_drive"
    assert vw_row["user_id"] is None
    assert vw_row["device_id"] is None
    assert vw_row["metadata"]["identity_status"] == "UNVERIFIED"
    assert vw_row["resource_name"] == "Viewed.pdf"


@pytest.mark.asyncio
async def test_chrome_extension_enrollment_download_attribution_and_unified_events(client, db, monkeypatch):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    await create_user("chrome-ext-admin", email="chrome-ext-admin@example.com", role="ADMIN")
    await db.users.update_one({"user_id": "chrome-ext-admin"}, {"$set": {"monitoring_enabled": "ALLOWED"}})
    admin_login = await login(client, "chrome-ext-admin")

    # 1. Issue one-time enrollment token and enroll Chrome MV3 sensor
    tok_resp = await client.post(
        "/api/agent/enrollment-token",
        headers=bearer(admin_login["access_token"]),
    )
    assert tok_resp.status_code == 200, tok_resp.text
    enrollment_token = tok_resp.json()["enrollment_token"]

    enroll_resp = await client.post(
        "/api/agent/enroll",
        json={
            "enrollment_token": enrollment_token,
            "device_id": "chrome-win-laptop-01",
            "hostname": "Vishal-Windows-Chrome",
            "os_version": "Windows Chrome MV3",
            "agent_version": "1.0.0",
        },
    )
    assert enroll_resp.status_code == 201, enroll_resp.text
    device_token = enroll_resp.json()["device_token"]
    assert enroll_resp.json()["device_id"] == "chrome-win-laptop-01"

    now_iso = datetime.now(timezone.utc).isoformat()

    # 2. Reject non-Google-Drive download attribution and missing resource_name
    bad_origin = await client.post(
        "/api/agent/events",
        headers={"X-Device-Token": device_token},
        json=[
            {
                "event_id": "chr_gdrive_dl_spoofed_01",
                "event_type": "google_drive.file_downloaded",
                "timestamp": now_iso,
                "action": "DOWNLOAD",
                "resource_name": "not-drive.zip",
                "metadata": {"download_origin": "chrome_downloads_api", "origin_host": "github.com"},
            },
            {
                "event_id": "chr_gdrive_dl_noname_02",
                "event_type": "google_drive.file_downloaded",
                "timestamp": now_iso,
                "action": "DOWNLOAD",
                "resource_name": "",
                "metadata": {"download_origin": "chrome_downloads_api", "origin_host": "drive.google.com"},
            },
        ],
    )
    assert bad_origin.status_code == 200
    assert bad_origin.json()["accepted"] == 0
    assert len(bad_origin.json()["rejected"]) == 2

    # 3. Accept verified Chrome Google Drive download and deduplicate replay
    chrome_payload = [{
        "event_id": "chr_gdrive_dl_a1b2c3d4e5f60001",
        "event_type": "google_drive.file_downloaded",
        "timestamp": now_iso,
        "action": "DOWNLOAD",
        "resource_id": "1AbCdEfGhIjKlMnOpQrStUvWxYz",
        "resource_name": "Confidential_Report.pdf",
        "application": {"name": "Google Chrome", "sensor": "chrome_mv3_extension"},
        "metadata": {
            "download_origin": "chrome_downloads_api",
            "origin_host": "drive.usercontent.google.com",
            "mime_type": "application/pdf",
            "size_bytes": 51200,
        },
    }]
    ok = await client.post("/api/agent/events", headers={"X-Device-Token": device_token}, json=chrome_payload)
    assert ok.status_code == 200, ok.text
    assert ok.json()["accepted"] == 1 and ok.json()["duplicates"] == 0

    replay = await client.post("/api/agent/events", headers={"X-Device-Token": device_token}, json=chrome_payload)
    assert replay.status_code == 200
    assert replay.json()["accepted"] == 0 and replay.json()["duplicates"] == 1

    # 4. Verify appearance in unified /api/events consumed by Live Activity
    events_resp = await client.get(
        "/api/events",
        params={"saas_app": "google_drive"},
        headers=bearer(admin_login["access_token"]),
    )
    assert events_resp.status_code == 200, events_resp.text
    matched = [r for r in events_resp.json() if r.get("event_id") == "chr_gdrive_dl_a1b2c3d4e5f60001"]
    assert len(matched) == 1
    ev = matched[0]
    assert ev["event_type"] == "google_drive.file_downloaded"
    assert ev["action"] == "DOWNLOAD"
    assert ev["source"] == "endpoint_agent"
    assert ev["saas_app"] == "google_drive"
    assert ev["user_id"] == "chrome-ext-admin"
    assert ev["device_id"] == "chrome-win-laptop-01"
    assert ev["device_info"]["hostname"] == "Vishal-Windows-Chrome"
    assert ev["resource_name"] == "Confidential_Report.pdf"
    assert ev["metadata"]["provider_label"] == "Google Drive"
    assert ev["metadata"]["source_label"] == "Endpoint Agent"
