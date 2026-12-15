"""Phase 4B regression tests for unified event provenance taxonomy (metadata.event_origin)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
from unittest.mock import patch

import pytest

from app.models.cloud_activity import (
    COLLECTION_EVENT_ORIGIN,
    COLLECTION_SOURCE,
    CloudActivityEvent,
    CollectionMethod,
    EventOrigin,
)
from app.models.event import ActionEnum
from app.proxy.event_mapper import EventMapper
from app.services.cloud_activity import to_event_model
from app.services.graph_delta_sync import sync_drive_delta
from app.services.onedrive import OneDriveService
from app.services.provider_identity import account_namespace
from app.services.slack_webhook import normalize_slack_event_callback


def test_event_origin_taxonomy_and_cloud_activity_mapping():
    expected = {
        "provider_audit",
        "provider_activity",
        "delta_metadata_state_change",
        "provider_webhook",
        "app_mediated_action",
        "proxy_observed_action",
    }
    assert {origin.value for origin in EventOrigin} == expected

    ns = account_namespace("google_drive", "user:sub-4b-1")
    now = datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc)
    for method, expected_origin in COLLECTION_EVENT_ORIGIN.items():
        ev = CloudActivityEvent(
            provider="google_drive",
            account_namespace=ns,
            provider_event_id=f"ev-{method.value}",
            event_type="google_drive.file_modified",
            action=ActionEnum.MODIFY,
            source=COLLECTION_SOURCE[method],
            resource_id="file-123",
            occurred_at=now,
            collection_method=method,
        )
        model = to_event_model(ev)
        assert model.source == COLLECTION_SOURCE[method]
        assert model.metadata["collection_method"] == method.value
        assert model.metadata["event_origin"] == expected_origin.value


@pytest.mark.asyncio
async def test_graph_delta_events_are_delta_metadata_and_never_provider_downloads(db):
    svc = OneDriveService(
        tenant_id="tenant-4b-graph",
        client_id="cid",
        client_secret="csec",
        drive_id="drv-4b",
        auth_mode="application",
    )
    svc._token = "tok"
    svc._token_expires_at = 9_999_999_999

    # Even if an upstream adapter passed action="DOWNLOAD", Graph delta must coerce to MODIFY
    # and always tag event_origin="delta_metadata_state_change".
    change = {
        "file_id": "onedrive_item_4b",
        "provider_file_id": "item_4b",
        "action": "DOWNLOAD",
        "actor_email": None,
        "timestamp": datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc),
        "deleted": False,
        "shared": False,
        "file_record": {
            "id": "onedrive_item_4b",
            "provider_file_id": "item_4b",
            "name": "Secrets.xlsx",
            "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "size": 512,
            "source": "onedrive",
            "drive_id": "drv-4b",
        },
    }

    with patch.object(svc, "get_delta_events", return_value=([change], "https://graph.microsoft.com/delta?token=T4B")), \
         patch.object(svc, "sync_token_state_to_db"):
        res = await sync_drive_delta(db, service=svc, worker_id="w-4b")

    assert res["events_ingested"] == 1
    ev = await db.events.find_one({"resource_id": "onedrive_item_4b"})
    assert ev is not None
    assert ev["source"] == "provider_api"
    assert ev["action"] == "MODIFY"
    assert ev["action"] != "DOWNLOAD"
    assert ev["metadata"]["event_origin"] == "delta_metadata_state_change"
    assert ev["metadata"]["collection_method"] == "delta_polling"


@pytest.mark.asyncio
async def test_slack_webhook_events_preserve_webhook_provenance_and_identity_rules(db):
    payload = {
        "team_id": "T4B001",
        "api_app_id": "A4B001",
        "event_id": "Ev4B001",
        "event_time": 1796637600,
        "event": {
            "type": "file_shared",
            "file_id": "F4B999",
            "user_id": "U_UNMAPPED_4B",
            "channel_id": "C4B001",
            "file": {"id": "F4B999", "name": "Roadmap.pdf", "filetype": "pdf", "mimetype": "application/pdf"},
        },
    }
    ev = await normalize_slack_event_callback(payload, db=db)
    assert ev is not None
    assert ev.source == "provider_webhook"
    assert ev.saas_app == "slack"
    assert ev.action == ActionEnum.SHARE
    assert ev.user_id is None
    assert ev.metadata["identity_verified"] is False
    assert ev.metadata["collection_method"] == "webhook_notification"
    assert ev.metadata["event_origin"] == "provider_webhook"


@pytest.mark.asyncio
async def test_app_mediated_download_emits_download_action_with_app_mediated_origin(client, db):
    from conftest import create_user, login

    await create_user("admin-4b-dl", role="ADMIN")
    token = (await login(client, "admin-4b-dl"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    await db.files.insert_one({
        "file_id": "gdrive_file_4b",
        "name": "Quarterly.pdf",
        "mime_type": "application/pdf",
        "source": "google_drive",
        "folder_id": "folder-4b",
        "available": True,
    })

    with patch("app.api.files.drive_service.download_file", return_value=(io.BytesIO(b"PDF-BYTES"), "application/pdf")):
        resp = await client.get("/api/files/gdrive_file_4b/download", headers=headers)

    assert resp.status_code == 200
    ev = await db.events.find_one({"resource_id": "gdrive_file_4b"})
    assert ev is not None
    assert ev["source"] == "sensitive_files"
    assert ev["action"] == "DOWNLOAD"
    assert ev["user_id"] == "admin-4b-dl"
    assert ev["metadata"]["event_origin"] == "app_mediated_action"
    assert ev["metadata"]["collection_method"] == "application_mediated_action"
    assert ev["metadata"]["identity_verified"] is True
    assert ev["metadata"]["identity_status"] == "VERIFIED"
    assert ev["metadata"]["identity_reason"] == "authenticated_app_session"

    # Existing /api/events source filter remains compatible
    api_resp = await client.get("/api/events", params={"source": "sensitive_files"}, headers=headers)
    assert api_resp.status_code == 200
    items = api_resp.json()
    assert any(item["resource_id"] == "gdrive_file_4b" and item["metadata"]["event_origin"] == "app_mediated_action" for item in items)


def test_proxy_observed_events_set_origin_and_redact_sensitive_headers_and_queries():
    ev = EventMapper.create_event_from_request(
        method="GET",
        url="https://www.googleapis.com/drive/v3/files/1AbCdEfGhIjKlMnOp?alt=media&access_token=SECRET_TOK_4B&sig=SECRET_SIG_4B",
        headers={
            "Authorization": "Bearer SUPER_SECRET_BEARER_4B",
            "Cookie": "session=SECRET_COOKIE_4B",
            "User-Agent": "TestBrowser/1.0",
        },
        client_ip="127.0.0.1",
        status_code=200,
        content_type="application/pdf",
        response_size=4096,
    )
    assert ev.source == "saas_proxy"
    assert ev.saas_app == "google_drive"
    assert ev.action == ActionEnum.DOWNLOAD
    assert ev.metadata["event_origin"] == "proxy_observed_action"
    assert ev.metadata["collection_method"] == "proxy_observed_action"

    serialized = json.dumps(ev.model_dump(), default=str)
    for secret in ("SUPER_SECRET_BEARER_4B", "SECRET_COOKIE_4B", "SECRET_TOK_4B", "SECRET_SIG_4B"):
        assert secret not in serialized
    assert ev.metadata["headers"]["Authorization"] == "[REDACTED]"
    assert ev.metadata["headers"]["Cookie"] == "[REDACTED]"

    # Background/excluded browser paths are not classified as SaaS file activity
    assert EventMapper.identify_saas("www.googleapis.com", "/chrome-sync/command") == "unknown_saas"
