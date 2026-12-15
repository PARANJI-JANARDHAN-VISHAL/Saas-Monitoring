"""Tests for Phase 6 Microsoft OneDrive integration, metadata discovery, content retrieval, and offline analysis."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.models.user import UserModel
from app.services.monitoring import persist_files
from app.services.onedrive import OneDriveService, onedrive_service


@pytest.fixture
def mock_db():
    db = MagicMock()
    db.files = MagicMock()
    db.users = MagicMock()
    db.events = MagicMock()
    db.audit_logs = MagicMock()
    db.analysis_jobs = MagicMock()
    db.pii_findings = MagicMock()
    db.command = AsyncMock(return_value={"ok": 1})
    return db


def test_unconfigured_onedrive_service():
    service = OneDriveService(tenant_id="", client_id="", client_secret="", drive_id="")
    assert not service.is_configured()
    status = service.get_status()
    assert status["configured"] is False
    assert status["state"] == "NOT CONFIGURED"
    assert status["status"] == "not_configured"

    with pytest.raises(RuntimeError, match="not configured"):
        service.get_access_token()

    with pytest.raises(RuntimeError, match="not configured"):
        service.list_files()

    with pytest.raises(RuntimeError, match="not configured"):
        service.download_file("onedrive_123")


def test_token_acquisition_and_caching():
    service = OneDriveService(
        tenant_id="test-tenant",
        client_id="test-client",
        client_secret="test-secret",
        drive_id="test-drive",
    )
    assert service.is_configured()

    with patch("requests.post") as mock_post:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "access_token": "mock-access-token-12345",
            "expires_in": 3600,
        }
        mock_post.return_value = mock_response

        # First call retrieves token via HTTP POST
        token1 = service.get_access_token()
        assert token1 == "mock-access-token-12345"
        assert mock_post.call_count == 1
        assert "login.microsoftonline.com/test-tenant/oauth2/v2.0/token" in mock_post.call_args[0][0]
        assert mock_post.call_args[1]["data"]["client_id"] == "test-client"
        assert mock_post.call_args[1]["data"]["grant_type"] == "client_credentials"

        # Second call reuses cached token
        token2 = service.get_access_token()
        assert token2 == "mock-access-token-12345"
        assert mock_post.call_count == 1  # No second HTTP call


def test_token_acquisition_auth_errors():
    service = OneDriveService(
        tenant_id="test-tenant",
        client_id="bad-client",
        client_secret="bad-secret",
        drive_id="test-drive",
    )

    # 401 Unauthorized
    with patch("requests.post") as mock_post:
        mock_resp_401 = MagicMock()
        mock_resp_401.status_code = 401
        mock_post.return_value = mock_resp_401

        with pytest.raises(RuntimeError, match="Invalid client credentials"):
            service.get_access_token()
        assert service.get_status()["state"] == "ERROR"

    # 403 Forbidden (Consent required)
    with patch("requests.post") as mock_post:
        mock_resp_403 = MagicMock()
        mock_resp_403.status_code = 403
        mock_post.return_value = mock_resp_403

        with pytest.raises(RuntimeError, match="admin consent required"):
            service.get_access_token()
        assert service.get_status()["state"] == "ERROR"


def test_metadata_discovery_with_pagination_and_namespace():
    service = OneDriveService(
        tenant_id="test-tenant",
        client_id="test-client",
        client_secret="test-secret",
        drive_id="drive-abc-123",
    )
    service._token = "valid-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600

    page_1_data = {
        "value": [
            {
                "id": "item001",
                "name": "Customer_List.xlsx",
                "file": {"mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
                "size": 45000,
                "createdDateTime": "2026-03-01T10:00:00Z",
                "lastModifiedDateTime": "2026-03-02T12:00:00Z",
                "webUrl": "https://company.sharepoint.com/Customer_List.xlsx",
                "createdBy": {
                    "user": {"email": "alice@company.com", "displayName": "Alice Admin"}
                },
            },
            {
                # Subfolder should be filtered out
                "id": "folder001",
                "name": "Archive",
                "folder": {"childCount": 5},
            },
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/drives/drive-abc-123/root/children?$top=100&$skiptoken=xyz",
    }

    page_2_data = {
        "value": [
            {
                "id": "item002",
                "name": "Secrets.pdf",
                "file": {"mimeType": "application/pdf"},
                "size": 89000,
                "createdDateTime": "2026-03-03T10:00:00Z",
                "lastModifiedDateTime": "2026-03-04T12:00:00Z",
                "webUrl": "https://company.sharepoint.com/Secrets.pdf",
                "createdBy": {
                    "user": {"email": "bob@company.com", "displayName": "Bob Builder"}
                },
            }
        ]
    }

    with patch("requests.get") as mock_get:
        resp_1 = MagicMock()
        resp_1.status_code = 200
        resp_1.json.return_value = page_1_data

        resp_2 = MagicMock()
        resp_2.status_code = 200
        resp_2.json.return_value = page_2_data

        mock_get.side_effect = [resp_1, resp_2]

        items = service.list_files()
        assert len(items) == 2
        assert mock_get.call_count == 2

        # Verify provider-aware identity prefix
        assert items[0]["id"] == "onedrive_item001"
        assert items[0]["provider_file_id"] == "item001"
        assert items[0]["name"] == "Customer_List.xlsx"
        assert items[0]["source"] == "onedrive"
        assert items[0]["drive_id"] == "drive-abc-123"
        assert items[0]["owners"][0]["emailAddress"] == "alice@company.com"

        assert items[1]["id"] == "onedrive_item002"
        assert items[1]["provider_file_id"] == "item002"
        assert items[1]["name"] == "Secrets.pdf"
        assert items[1]["source"] == "onedrive"


def test_download_file_stream_and_bounds():
    service = OneDriveService(
        tenant_id="test-tenant",
        client_id="test-client",
        client_secret="test-secret",
        drive_id="drive-abc-123",
    )
    service._token = "valid-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600

    content_bytes = b"Hello from OneDrive file content!"

    with patch("requests.get") as mock_get:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {
            "Content-Type": "text/plain",
            "Content-Length": str(len(content_bytes)),
        }
        mock_response.iter_content.return_value = [content_bytes]
        mock_get.return_value = mock_response

        # Both onedrive_item001 and item001 should resolve properly
        stream, mime = service.download_file("onedrive_item001")
        assert mime == "text/plain"
        assert stream.read() == content_bytes
        stream.close()

        # Check URL queried strips prefix
        called_url = mock_get.call_args[0][0]
        assert "/drives/drive-abc-123/items/item001/content" in called_url


def test_download_file_oversized_rejected():
    service = OneDriveService(
        tenant_id="test-tenant",
        client_id="test-client",
        client_secret="test-secret",
        drive_id="drive-abc-123",
    )
    service._token = "valid-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600

    with patch("requests.get") as mock_get:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {
            "Content-Type": "application/octet-stream",
            "Content-Length": str(150 * 1024 * 1024),
        }
        mock_get.return_value = mock_response

        with pytest.raises(ValueError, match="exceeds the 10 MiB download limit"):
            service.download_file("onedrive_large_file")


@pytest.mark.asyncio
async def test_persist_files_provider_aware_upsert():
    mock_db = MagicMock()
    mock_db.files = MagicMock()
    mock_db.files.update_one = AsyncMock(return_value=MagicMock())

    with patch("app.services.monitoring.get_database", return_value=mock_db):
        onedrive_items = [
            {
                "id": "onedrive_abc123",
                "provider_file_id": "abc123",
                "name": "Report.docx",
                "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "size": 12000,
                "createdTime": datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc),
                "modifiedTime": datetime(2026, 3, 2, 10, 0, 0, tzinfo=timezone.utc),
                "source": "onedrive",
                "drive_id": "shared-drive-99",
                "webUrl": "https://company.sharepoint.com/Report.docx",
                "owners": [{"emailAddress": "auditor@company.com", "displayName": "Auditor"}],
            }
        ]

        count = await persist_files(onedrive_items)
        assert count == 1
        assert mock_db.files.update_one.call_count == 1

        call_filter, call_update = mock_db.files.update_one.call_args[0]
        assert call_filter == {"file_id": "onedrive_abc123", "source": "onedrive"}
        assert call_update["$set"]["source"] == "onedrive"
        assert call_update["$set"]["provider_file_id"] == "abc123"
        assert call_update["$set"]["drive_id"] == "shared-drive-99"
        assert call_update["$set"]["web_url"] == "https://company.sharepoint.com/Report.docx"


@pytest.mark.asyncio
async def test_offline_analysis_routes_by_provider():
    from app.services.offline_analysis import run_offline_analysis

    mock_db = MagicMock()
    mock_db.files = MagicMock()
    mock_db.analysis_jobs = MagicMock()
    mock_db.pii_findings = MagicMock()

    # Create one Google Drive doc and one OneDrive doc
    gdrive_doc = {
        "file_id": "gdrive_doc_1",
        "name": "gdrive_file.txt",
        "mime_type": "text/plain",
        "source": "google_drive",
        "folder_id": "folder-123",
        "available": True,
        "modified_time": datetime.now(timezone.utc),
    }

    onedrive_doc = {
        "file_id": "onedrive_item_2",
        "provider_file_id": "item_2",
        "name": "onedrive_file.txt",
        "mime_type": "text/plain",
        "source": "onedrive",
        "drive_id": "drive-456",
        "available": True,
        "modified_time": datetime.now(timezone.utc),
    }

    mock_cursor = MagicMock()
    mock_cursor.batch_size.return_value = mock_cursor
    mock_cursor.__aiter__.return_value = [gdrive_doc, onedrive_doc]
    mock_db.files.find.return_value = mock_cursor
    mock_db.files.count_documents = AsyncMock(return_value=2)
    mock_db.files.find_one = AsyncMock(side_effect=lambda q: gdrive_doc if q.get("file_id") == "gdrive_doc_1" else onedrive_doc)
    mock_db.files.update_one = AsyncMock()
    mock_db.analysis_jobs.update_one = AsyncMock()

    with patch("app.services.offline_analysis.get_database", return_value=mock_db), \
         patch("app.services.offline_analysis.drive_service.download_file") as mock_gdrive_dl, \
         patch("app.services.offline_analysis.onedrive_service.download_file") as mock_onedrive_dl, \
         patch("app.services.offline_analysis.analyze_text") as mock_analyze:

        mock_gdrive_dl.return_value = (io.BytesIO(b"Google Drive document text"), "text/plain")
        mock_onedrive_dl.return_value = (io.BytesIO(b"OneDrive document text"), "text/plain")
        mock_analyze.return_value = MagicMock(
            findings=[],
            sensitivity_score=10,
            sensitivity_tier="LOW",
            model_dump=lambda: {"findings": [], "sensitivity_score": 10, "sensitivity_tier": "LOW"},
        )

        summary = await run_offline_analysis(user_id="admin-1")

        assert summary["total"] == 2
        assert summary["processed"] == 2

        # Check that drive_service was called for gdrive_doc_1
        mock_gdrive_dl.assert_called_once_with("gdrive_doc_1")
        # Check that onedrive_service was called with raw provider_file_id "item_2"
        mock_onedrive_dl.assert_called_once_with("item_2")


def test_system_health_integration_status():
    from app.api.system import system_health

    mock_db = MagicMock()
    mock_db.command = AsyncMock(return_value={"ok": 1})
    mock_db.__getitem__ = MagicMock(return_value=MagicMock(count_documents=AsyncMock(return_value=5)))

    admin_user = UserModel(
        user_id="admin_01",
        email="admin@example.com",
        display_name="Admin",
        role="ADMIN",
    )

    with patch("app.api.system.get_database", return_value=mock_db), \
         patch("app.api.system.onedrive_service.is_configured", return_value=True), \
         patch("app.api.system.onedrive_service.get_status", return_value={"configured": True, "state": "CONFIGURED", "status": "configured"}):

        import asyncio
        health = asyncio.run(system_health(current_user=admin_user))

        integrations = health["integrations"]
        assert integrations["onedrive_configured"] is True
        assert integrations["onedrive"]["state"] == "CONFIGURED"


@pytest.mark.asyncio
async def test_onedrive_api_status_and_sync_endpoints():
    from app.api.files import get_onedrive_status, sync_onedrive_files

    admin_user = UserModel(
        user_id="admin_01",
        email="admin@example.com",
        display_name="Admin",
        role="ADMIN",
    )
    regular_user = UserModel(
        user_id="user_01",
        email="user@example.com",
        display_name="User",
        role="USER",
    )

    # 1. Status endpoint
    with patch("app.api.files.onedrive_service.get_status", return_value={"configured": False, "state": "NOT CONFIGURED"}):
        res = await get_onedrive_status(current_user=regular_user)
        assert res["state"] == "NOT CONFIGURED"

    # 2. Sync endpoint forbids non-admin
    from fastapi import HTTPException
    mock_request = MagicMock()
    with pytest.raises(HTTPException) as exc_info:
        await sync_onedrive_files(request=mock_request, current_user=regular_user)
    assert exc_info.value.status_code == 403

    # 3. Sync endpoint succeeds for admin
    mock_db = MagicMock()
    mock_db.files = MagicMock()
    mock_db.files.update_one = AsyncMock()
    mock_db.files.update_many = AsyncMock()
    mock_db.audit_logs = MagicMock()
    mock_db.audit_logs.insert_one = AsyncMock()

    sync_items = [
        {
            "id": "onedrive_101",
            "provider_file_id": "101",
            "name": "Financial_Report.pdf",
            "mimeType": "application/pdf",
            "size": 50000,
            "createdTime": datetime.now(timezone.utc),
            "modifiedTime": datetime.now(timezone.utc),
            "source": "onedrive",
            "drive_id": "test-drive-id",
        }
    ]

    with patch("app.api.files.get_database", return_value=mock_db), \
         patch("app.api.files.onedrive_service.list_files", return_value=sync_items), \
         patch.object(onedrive_service, "_drive_id", "test-drive-id"), \
         patch("app.api.files.persist_files", AsyncMock(return_value=1)), \
         patch("app.api.files.record_audit", AsyncMock()) as mock_audit:

        sync_res = await sync_onedrive_files(request=mock_request, current_user=admin_user)
        assert sync_res == {"synchronized": 1}
        assert mock_db.files.update_many.call_count == 2
        mock_audit.assert_called_once()


@pytest.mark.asyncio
async def test_onedrive_download_endpoint_and_telemetry():
    from app.api.files import download_cloud_file
    from fastapi import HTTPException

    admin_user = UserModel(
        user_id="admin_01",
        email="admin@example.com",
        display_name="Admin",
        role="ADMIN",
    )
    unauthorized_user = UserModel(
        user_id="user_stranger",
        email="stranger@other.com",
        display_name="Stranger",
        role="USER",
    )

    mock_db = MagicMock()
    mock_db.files = MagicMock()
    mock_db.users = MagicMock()
    mock_db.events = MagicMock()
    mock_db.events.find_one = AsyncMock(return_value={"event_id": "download-event"})
    mock_db.audit_logs = MagicMock()

    private_onedrive_doc = {
        "file_id": "onedrive_priv_1",
        "provider_file_id": "priv_1",
        "name": "Confidential.docx",
        "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "source": "onedrive",
        "drive_id": None,  # Not in shared drive
        "owner_email": "owner@company.com",
        "available": True,
    }

    shared_onedrive_doc = {
        "file_id": "onedrive_shared_1",
        "provider_file_id": "shared_1",
        "name": "Policy.pdf",
        "mime_type": "application/pdf",
        "source": "onedrive",
        "drive_id": "shared-corp-drive",
        "owner_email": "corp@company.com",
        "available": True,
    }

    mock_request = MagicMock()
    mock_request.client.host = "127.0.0.1"

    # Non-admin trying to download unshared file not owned by them -> 404
    mock_db.files.find_one = AsyncMock(return_value=private_onedrive_doc)
    with patch("app.api.files.get_database", return_value=mock_db), \
         patch("app.api.files.record_audit", AsyncMock()):
        with pytest.raises(HTTPException) as exc_info:
            await download_cloud_file("onedrive_priv_1", request=mock_request, current_user=unauthorized_user)
        assert exc_info.value.status_code == 404

    # Non-admin downloading file from shared OneDrive library -> Allowed, streamed, event logged with saas_app="onedrive"
    mock_db.files.find_one = AsyncMock(return_value=shared_onedrive_doc)
    mock_db.users.find_one = AsyncMock(return_value={"user_id": unauthorized_user.user_id, "business_role": "GENERAL"})

    with patch("app.api.files.get_database", return_value=mock_db), \
         patch("app.api.files.onedrive_service.download_file", return_value=(io.BytesIO(b"Shared file stream"), "application/pdf")), \
         patch("app.api.files.log_event", AsyncMock(return_value=True)) as mock_log_event, \
         patch("app.api.files.record_audit", AsyncMock()), \
         patch("app.services.risk_pipeline.evaluate_persisted_endpoint_event", AsyncMock()) as mock_risk_pipeline:

        response = await download_cloud_file("onedrive_shared_1", request=mock_request, current_user=unauthorized_user)
        assert response.status_code == 200
        assert response.headers["content-disposition"] == 'attachment; filename="Policy.pdf"'

        # Verify telemetry logged saas_app="onedrive"
        mock_log_event.assert_called_once()
        logged_event = mock_log_event.call_args[0][0]
        assert logged_event.saas_app == "onedrive"
        assert logged_event.resource_id == "onedrive_shared_1"
        mock_risk_pipeline.assert_awaited_once_with(mock_db, {"event_id": "download-event"})


def test_onedrive_get_file_permissions_extracts_external_recipients():
    from app.services.onedrive import OneDriveService

    svc = OneDriveService()
    with patch.object(svc, "is_configured", return_value=True), \
         patch.object(svc, "get_access_token", return_value="tok-123"), \
         patch.object(svc, "_drive_id", "drive-99"), \
         patch("app.services.onedrive.requests.get") as mock_get:
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status = MagicMock()
        resp.json.return_value = {
            "value": [
                {
                    "id": "perm-1",
                    "roles": ["read"],
                    "grantedToV2": {"user": {"email": "ext.contractor@vendor.org", "displayName": "Vendor"}},
                    "link": {"scope": "organization"},
                },
                {
                    "id": "perm-2",
                    "roles": ["write"],
                    "grantedToV2": {"user": {"email": "alice@corp.com", "displayName": "Alice"}},
                },
            ]
        }
        mock_get.return_value = resp

        perms = svc.get_file_permissions("onedrive_item_abc", internal_domain="corp.com")
        assert perms["file_id"] == "onedrive_item_abc"
        assert perms["permission_count"] == 2
        assert perms["external_recipients"] == ["ext.contractor@vendor.org"]
        assert len(perms["collaborators"]) == 2


def test_onedrive_recursive_folders_lineage_throttling_and_token_refresh():
    """Verify 401 token refresh, 429 Retry-After backoff, 403 permissions, recursive folders, and SharePoint lineage."""
    service = OneDriveService(
        tenant_id="tenant-org-1",
        client_id="client-app-1",
        client_secret="super-secret-value-99",
        drive_id="drv-sp-01",
        site_id="site-corp-01",
    )
    service._token = "expired-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600

    # Mock OAuth token refresh on 401
    token_resp = MagicMock()
    token_resp.status_code = 200
    token_resp.raise_for_status = MagicMock()
    token_resp.json.return_value = {"access_token": "fresh-token-abc", "expires_in": 3600}

    # Simulate: 401 (expired) -> 429 (throttled) -> 200 root -> 200 subfolder
    resp_401 = MagicMock(status_code=401)
    resp_429 = MagicMock(status_code=429, headers={"Retry-After": "0.01"})

    resp_root = MagicMock(status_code=200)
    resp_root.raise_for_status = MagicMock()
    resp_root.json.return_value = {
        "value": [
            {"id": "subfld-1", "name": "Finance", "folder": {"childCount": 1}},
            {
                "id": "root-doc-1",
                "name": "Company_Overview.docx",
                "file": {"mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
                "size": 1024,
                "parentReference": {
                    "driveId": "drv-sp-01",
                    "siteId": "site-corp-01",
                    "id": "root-id",
                    "path": "/drive/root:",
                },
            },
        ]
    }

    resp_sub = MagicMock(status_code=200)
    resp_sub.raise_for_status = MagicMock()
    resp_sub.json.return_value = {
        "value": [
            {
                "id": "nested-doc-2",
                "name": "Q4_Payroll.xlsx",
                "file": {"mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
                "size": 2048,
                "parentReference": {
                    "driveId": "drv-sp-01",
                    "siteId": "site-corp-01",
                    "id": "subfld-1",
                    "path": "/drive/root:/Finance",
                },
                "createdBy": {"user": {"email": "cfo@corp.com", "displayName": "CFO"}},
            }
        ]
    }

    with patch("app.services.onedrive.requests.post", return_value=token_resp), \
         patch("app.services.onedrive.requests.get", side_effect=[resp_401, resp_429, resp_root, resp_sub]), \
         patch("app.services.onedrive.time.sleep"):
        records = service.list_files(recursive=True)

    assert len(records) == 2
    nested = next(r for r in records if r["provider_file_id"] == "nested-doc-2")
    assert nested["id"] == "onedrive_nested-doc-2"
    assert nested["tenant_id"] == "tenant-org-1"
    assert nested["site_id"] == "site-corp-01"
    assert nested["drive_id"] == "drv-sp-01"
    assert nested["parent_id"] == "subfld-1"
    assert nested["parent_path"] == "/drive/root:/Finance"
    assert nested["container_id"] == "subfld-1"
    assert service.get_status()["state"] == "CONNECTED"
    assert "super-secret-value-99" not in str(service.get_status())
    assert "fresh-token-abc" not in str(service.get_status())

    # Verify explicit 403 permission failure handling
    resp_403 = MagicMock(status_code=403)
    with patch("app.services.onedrive.requests.get", return_value=resp_403):
        with pytest.raises(RuntimeError, match="Files.Read.All"):
            service.get_file_permissions("nested-doc-2")
    assert service.get_status()["state"] == "ERROR"


def test_sharepoint_site_drives_and_proxy_url_extraction():
    from app.proxy.event_mapper import EventMapper

    service = OneDriveService(
        tenant_id="t1",
        client_id="c1",
        client_secret="s1",
        drive_id="d1",
        site_id="contoso.sharepoint.com,site-guid-1,web-guid-1",
    )
    service._token = "tok"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600

    drives_resp = MagicMock(status_code=200)
    drives_resp.raise_for_status = MagicMock()
    drives_resp.json.return_value = {
        "value": [
            {"id": "d1", "name": "Documents", "driveType": "documentLibrary"},
            {"id": "d2", "name": "HR Confidential", "driveType": "documentLibrary"},
        ]
    }
    with patch("app.services.onedrive.requests.get", return_value=drives_resp):
        drives = service.list_site_drives()
    assert len(drives) == 2
    assert drives[1]["site_id"] == "contoso.sharepoint.com,site-guid-1,web-guid-1"
    assert drives[1]["tenant_id"] == "t1"

    # SharePoint sourcedoc/UniqueId and path extraction
    ev_sp = EventMapper.create_event_from_request(
        method="GET",
        url="https://contoso.sharepoint.com/_layouts/15/Doc.aspx?sourcedoc=%7B12345678-ABCD-1234-ABCD-1234567890AB%7D&action=download",
        headers={},
    )
    assert ev_sp.saas_app == "sharepoint"
    assert ev_sp.resource_id == "12345678-ABCD-1234-ABCD-1234567890AB"


@pytest.mark.asyncio
async def test_onedrive_delta_ingestion_vector_and_risk_pipeline(client, db, monkeypatch):
    """Verify Graph delta ingestion updates files, vectors, events, delta cursor, and risk assessments."""
    from conftest import create_user, login
    from app.metadata.vector import vector_service
    from app.risk.schemas import RiskAssessmentRequest
    from app.risk.service import analyze_risk

    await create_user("od-admin", role="ADMIN")
    await create_user("alice-ms", email="alice@corp.com", role="USER")
    token = (await login(client, "od-admin"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    now = datetime.now(timezone.utc)
    delta_changes = [
        {
            "file_id": "onedrive_delta_item_1",
            "provider_file_id": "delta_item_1",
            "action": "PERMISSION_CHANGE",
            "actor_email": "alice@corp.com",
            "timestamp": now,
            "deleted": False,
            "shared": True,
            "file_record": {
                "id": "onedrive_delta_item_1",
                "provider_file_id": "delta_item_1",
                "name": "Board_Payroll_Secrets.xlsx",
                "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "size": 8192,
                "createdTime": now,
                "modifiedTime": now,
                "source": "onedrive",
                "tenant_id": "t-1",
                "site_id": "site-1",
                "drive_id": "drv-1",
                "parent_id": "folder-exec",
                "parent_path": "/drive/root:/Exec",
                "container_id": "folder-exec",
                "webUrl": "https://corp.sharepoint.com/Exec/Board_Payroll_Secrets.xlsx",
                "owners": [{"emailAddress": "alice@corp.com", "displayName": "Alice"}],
            },
        }
    ]

    from app.services.provider_identity import account_namespace as make_ns

    monkeypatch.setattr(
        "app.api.files.onedrive_service._account_namespace",
        make_ns("microsoft_graph", "tenant:t-1"),
    )
    monkeypatch.setattr("app.api.files.onedrive_service._account_namespace_version", 2)
    monkeypatch.setattr(
        "app.api.files.onedrive_service.get_delta_events",
        lambda delta_link=None: (delta_changes, "https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=next123"),
    )

    resp = await client.post("/api/files/onedrive/ingest-events", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["changes"] == 1
    assert body["events_ingested"] == 1
    assert body["delta_cursor_saved"] is True

    stored_file = await db.files.find_one({"file_id": "onedrive_delta_item_1"})
    assert stored_file is not None
    assert stored_file["tenant_id"] == "t-1"
    assert stored_file["site_id"] == "site-1"
    assert stored_file["container_id"] == "folder-exec"
    assert "onedrive_delta_item_1" in vector_service.local.index
    assert vector_service.local.metadata["onedrive_delta_item_1"]["site_id"] == "site-1"

    # Simulate offline PII score already completed on onedrive_delta_item_1, then proxy event using raw provider ID
    await db.files.update_one(
        {"file_id": "onedrive_delta_item_1"},
        {"$set": {"sensitivity_score": 85, "sensitivity_tier": "HIGH_RISK", "analysis_status": "COMPLETED"}},
    )
    proxy_ev_id = "proxy-od-raw-id-test"
    await db.events.insert_one({
        "event_id": proxy_ev_id,
        "user_id": "alice-ms",
        "saas_app": "onedrive",
        "action": "DOWNLOAD",
        "resource_id": "delta_item_1",  # Raw Graph ID extracted by EventMapper
        "source": "saas_proxy",
        "timestamp": now,
    })
    assessment = await analyze_risk(RiskAssessmentRequest(user_id="alice-ms", event_id=proxy_ev_id))
    assert assessment.privacy_score == 85.0
    assert "privacy" in assessment.signals_used
    vector_service.delete_file("onedrive_delta_item_1")


def test_delegated_oauth_pkce_url_and_token_encryption():
    import base64
    import hashlib
    from urllib.parse import parse_qs, urlparse
    from app.core.security import decrypt_oauth_secret, encrypt_oauth_secret

    service = OneDriveService(client_id="entra-client-id", client_secret="entra-client-secret")
    assert service.is_delegated_mode()
    assert service.authority == "common"
    assert service.is_oauth_app_configured()
    assert not service.is_oauth_connected()

    status = service.get_status()
    assert status["auth_mode"] == "delegated"
    assert status["status"] == "configured"
    assert status["oauth_app_configured"] is True
    assert status["oauth_connected"] is False
    assert "entra-client-secret" not in str(status)

    auth_data = service.build_authorization_url()
    parsed = urlparse(auth_data["authorization_url"])
    qs = parse_qs(parsed.query)
    assert parsed.netloc == "login.microsoftonline.com"
    assert parsed.path == "/common/oauth2/v2.0/authorize"
    assert qs["client_id"] == ["entra-client-id"]
    assert qs["redirect_uri"] == ["http://localhost:5173/api/files/onedrive/oauth/callback"]
    assert qs["scope"] == ["Files.Read offline_access User.Read"]
    assert qs["code_challenge_method"] == ["S256"]

    expected_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(auth_data["code_verifier"].encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    assert qs["code_challenge"] == [expected_challenge]

    enc = encrypt_oauth_secret("refresh-secret-token-xyz")
    assert "refresh-secret-token-xyz" not in enc
    assert decrypt_oauth_secret(enc) == "refresh-secret-token-xyz"
    assert decrypt_oauth_secret("corrupted-fernet") is None


def test_delegated_oauth_token_refresh_rotation_and_revocation():
    from app.services.provider_identity import account_namespace
    service = OneDriveService(
        client_id="entra-client-id",
        client_secret="entra-client-secret",
        auth_mode="delegated",
        authority="consumers",
    )
    service._token = "expired-access"
    service._refresh_token = "old-refresh-token"
    service._token_expires_at = 0.0

    rotate_resp = MagicMock(status_code=200)
    rotate_resp.raise_for_status = MagicMock()
    rotate_resp.json.return_value = {
        "access_token": "new-access-token",
        "refresh_token": "rotated-refresh-token",
        "expires_in": 3600,
    }
    me_resp = MagicMock(status_code=200)
    me_resp.raise_for_status = MagicMock()
    me_resp.json.return_value = {"id": "graph-user-unchanged"}
    with patch("app.services.onedrive.requests.post", return_value=rotate_resp) as post_mock, \
         patch("app.services.onedrive.requests.get", return_value=me_resp):
        token = service.get_access_token()
    assert token == "new-access-token"
    assert service._refresh_token == "rotated-refresh-token"
    assert service.account_namespace == account_namespace("microsoft_graph", "user:graph-user-unchanged")
    assert service._account_namespace_version == 2
    assert service.has_dirty_tokens() is True
    assert "login.microsoftonline.com/consumers/oauth2/v2.0/token" in post_mock.call_args[0][0]
    assert post_mock.call_args[1]["data"]["grant_type"] == "refresh_token"

    # Simulate revoked/expired refresh token (400 invalid_grant)
    service._token = None
    service._token_expires_at = 0.0
    revoked_resp = MagicMock(status_code=400)
    revoked_resp.json.return_value = {"error": "invalid_grant"}
    with patch("app.services.onedrive.requests.post", return_value=revoked_resp):
        with pytest.raises(RuntimeError, match="expired or revoked"):
            service.get_access_token()
    assert service._refresh_token is None
    assert service.get_status()["state"] == "ERROR"
    assert service.get_status()["needs_reconnect"] is True


def test_disconnect_clears_account_a_before_account_b_connects_and_discovery_failure():
    import requests
    from app.services.provider_identity import account_namespace

    service = OneDriveService(client_id="cid", client_secret="csec", auth_mode="delegated", authority="consumers")
    scope_a = account_namespace("microsoft_graph", "user:graph-user-a")
    service._token = "account-a-access"
    service._refresh_token = "account-a-refresh"
    service._discovered_drive_id = "drive-a"
    service._drive_type = "personal"
    service._account_label = "a***@example.test"
    service._account_namespace = scope_a
    service._account_namespace_version = 2

    service.disconnect()
    assert service._token is None and service._refresh_token is None
    assert service._discovered_drive_id is None and service._account_label is None
    assert service._account_namespace is None

    token_resp = MagicMock(status_code=200)
    token_resp.raise_for_status = MagicMock()
    token_resp.json.return_value = {"access_token": "account-b-access", "refresh_token": "account-b-refresh", "expires_in": 3600}
    drive_resp = MagicMock(status_code=200)
    drive_resp.raise_for_status = MagicMock()
    drive_resp.json.return_value = {"id": "drive-b", "driveType": "personal", "owner": {"user": {"id": "graph-user-b", "email": "b@example.test"}}}
    with patch("app.services.onedrive.requests.post", return_value=token_resp), \
         patch("app.services.onedrive.requests.get", return_value=drive_resp):
        service.exchange_code_for_tokens("fake-auth-code", "fake-verifier")
    assert service.account_namespace == account_namespace("microsoft_graph", "user:graph-user-b")
    assert service.account_namespace != scope_a
    assert service.drive_id == "drive-b"

    service.disconnect()
    failed_token_resp = MagicMock(status_code=200)
    failed_token_resp.raise_for_status = MagicMock()
    failed_token_resp.json.return_value = {"access_token": "temporary-access", "refresh_token": "temporary-refresh"}
    with patch("app.services.onedrive.requests.post", return_value=failed_token_resp), \
         patch("app.services.onedrive.requests.get", side_effect=requests.ConnectionError("discovery failed")):
        with pytest.raises(RuntimeError):
            service.exchange_code_for_tokens("fake-auth-code", "fake-verifier")
    assert service._account_namespace is None
    assert service._token is None and service._refresh_token is None
    assert service._discovered_drive_id is None


@pytest.mark.parametrize("returned_id", ["graph-user-same", "graph-user-other", None])
def test_refresh_requires_verified_immutable_me_identity(returned_id):
    from app.services.provider_identity import account_namespace

    service = OneDriveService(client_id="cid", client_secret="csec", auth_mode="delegated", authority="consumers")
    scope_a = account_namespace("microsoft_graph", "user:graph-user-same")
    service._token = "expired-access"
    service._refresh_token = "refresh-before"
    service._token_expires_at = 0
    service._account_namespace = scope_a
    service._account_namespace_version = 2
    token_resp = MagicMock(status_code=200)
    token_resp.raise_for_status = MagicMock()
    token_resp.json.return_value = {"access_token": "rotated-access", "refresh_token": "rotated-refresh", "expires_in": 3600}
    me_resp = MagicMock(status_code=200)
    me_resp.raise_for_status = MagicMock()
    me_resp.json.return_value = {"id": returned_id} if returned_id else {"mail": "mutable@example.test"}

    with patch("app.services.onedrive.requests.post", return_value=token_resp), \
         patch("app.services.onedrive.requests.get", return_value=me_resp):
        if returned_id == "graph-user-same":
            assert service.get_access_token() == "rotated-access"
            assert service.account_namespace == scope_a
            assert service._refresh_token == "rotated-refresh"
        else:
            with pytest.raises(RuntimeError):
                service.get_access_token()
            assert service._token is None and service._refresh_token is None
            assert service._account_namespace is None
            assert service._tokens_revoked is True


def test_refresh_upgrades_legacy_email_namespace_only_after_me_id_verification():
    from app.services.provider_identity import account_namespace

    service = OneDriveService(client_id="cid", client_secret="csec", auth_mode="delegated", authority="consumers")
    service._token = "expired"
    service._refresh_token = "legacy-refresh"
    service._token_expires_at = 0
    service._account_namespace = account_namespace("microsoft_graph", "alice@example.test")
    service._account_namespace_version = 1
    service._discovered_drive_id = "possibly-stale-drive"
    service._drive_type = "personal"
    token_resp = MagicMock(status_code=200)
    token_resp.raise_for_status = MagicMock()
    token_resp.json.return_value = {"access_token": "new-access", "refresh_token": "new-refresh", "expires_in": 3600}
    me_resp = MagicMock(status_code=200)
    me_resp.raise_for_status = MagicMock()
    me_resp.json.return_value = {"id": "immutable-user-7"}

    with patch("app.services.onedrive.requests.post", return_value=token_resp), \
         patch("app.services.onedrive.requests.get", return_value=me_resp):
        assert service.get_access_token() == "new-access"
    assert service.account_namespace == account_namespace("microsoft_graph", "user:immutable-user-7")
    assert service._account_namespace_version == 2
    assert service._discovered_drive_id is None
    assert service._drive_type is None


def test_delegated_personal_onedrive_me_drive_sync_and_download():
    service = OneDriveService(
        client_id="entra-client-id",
        client_secret="entra-client-secret",
        auth_mode="delegated",
        authority="consumers",
    )
    service._token = "delegated-access-token"
    service._refresh_token = "delegated-refresh-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600
    service._discovered_drive_id = "personal-drv-123"
    service._drive_type = "personal"

    children_resp = MagicMock(status_code=200)
    children_resp.raise_for_status = MagicMock()
    children_resp.json.return_value = {
        "value": [
            {
                "id": "pers-item-1",
                "name": "Personal_Budget.xlsx",
                "file": {"mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
                "size": 10240,
                "parentReference": {"driveId": "personal-drv-123", "id": "root", "path": "/drive/root:"},
                "createdBy": {"user": {"displayName": "Personal Owner"}},  # consumer items may omit email
            }
        ]
    }
    dl_resp = MagicMock(status_code=200)
    dl_resp.raise_for_status = MagicMock()
    dl_resp.headers = {"Content-Type": "application/octet-stream", "Content-Length": "4"}
    dl_resp.iter_content.return_value = [b"data"]

    with patch("app.services.onedrive.requests.get", side_effect=[children_resp, dl_resp]) as get_mock:
        files = service.list_files()
        stream, _ = service.download_file("onedrive_pers-item-1")
        assert stream.read() == b"data"
        stream.close()

    assert get_mock.call_args_list[0][0][0].startswith("https://graph.microsoft.com/v1.0/me/drive/root/children")
    assert get_mock.call_args_list[1][0][0] == "https://graph.microsoft.com/v1.0/me/drive/items/pers-item-1/content"
    assert len(files) == 1
    assert files[0]["tenant_id"] is None
    assert files[0]["drive_id"] == "personal-drv-123"
    assert files[0]["source"] == "onedrive"


@pytest.mark.asyncio
async def test_onedrive_oauth_api_start_callback_state_sync_and_disconnect(client, db, monkeypatch):
    from datetime import timedelta
    from urllib.parse import parse_qs, urlparse
    from conftest import create_user, login
    from app.services.onedrive import ONEDRIVE_TOKEN_CONFIG_KEY

    monkeypatch.setenv("ONEDRIVE_CLIENT_ID", "entra-app-id")
    monkeypatch.setenv("ONEDRIVE_CLIENT_SECRET", "entra-app-secret-xyz")
    monkeypatch.setenv("ONEDRIVE_AUTH_MODE", "delegated")
    monkeypatch.setenv("ONEDRIVE_AUTHORITY", "common")
    monkeypatch.setenv("ONEDRIVE_REDIRECT_URI", "http://localhost:5173/api/files/onedrive/oauth/callback")
    onedrive_service.disconnect()

    await create_user("od-admin-1", role="ADMIN")
    await create_user("od-admin-2", role="ADMIN")
    await create_user("od-user-1", role="USER")
    tok_admin1 = (await login(client, "od-admin-1"))["access_token"]
    tok_admin2 = (await login(client, "od-admin-2"))["access_token"]
    tok_user = (await login(client, "od-user-1"))["access_token"]

    # Non-admin denied
    r_denied = await client.post("/api/files/onedrive/oauth/start", headers={"Authorization": f"Bearer {tok_user}"})
    assert r_denied.status_code == 403

    # Start OAuth as admin-1
    r_start = await client.post("/api/files/onedrive/oauth/start", headers={"Authorization": f"Bearer {tok_admin1}"})
    assert r_start.status_code == 200
    auth_url = r_start.json()["authorization_url"]
    state_val = parse_qs(urlparse(auth_url).query)["state"][0]

    # Stored state uses encrypted PKCE verifier
    stored_state = await db.oauth_states.find_one({"state": state_val})
    assert stored_state is not None
    assert stored_state["user_id"] == "od-admin-1"
    assert stored_state.get("code_verifier_enc")

    # Cross-admin user mismatch rejected
    await db.oauth_states.insert_one({
        "state": "other-admin-state",
        "provider": "onedrive",
        "user_id": "od-admin-2",
        "code_verifier_enc": stored_state["code_verifier_enc"],
        "redirect_uri": "http://localhost:5173/api/files/onedrive/oauth/callback",
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=5),
    })
    r_mismatch = await client.get(
        "/api/files/onedrive/oauth/callback?code=abc&state=other-admin-state",
        headers={"Authorization": f"Bearer {tok_admin1}"},
    )
    assert r_mismatch.status_code == 403

    # Invalid/unknown state rejected
    r_bad_state = await client.get(
        "/api/files/onedrive/oauth/callback?code=abc&state=nonexistent",
        headers={"Authorization": f"Bearer {tok_admin1}"},
    )
    assert r_bad_state.status_code == 400

    # Valid callback exchanges code, discovers /me/drive, stores Fernet-encrypted tokens, and redirects
    token_resp = MagicMock(status_code=200)
    token_resp.raise_for_status = MagicMock()
    token_resp.json.return_value = {
        "access_token": "live-access-token-secret",
        "refresh_token": "live-refresh-token-secret",
        "expires_in": 3600,
        "scope": "Files.Read offline_access User.Read",
    }
    drive_resp = MagicMock(status_code=200)
    drive_resp.raise_for_status = MagicMock()
    drive_resp.json.return_value = {
        "id": "personal-drive-777",
        "driveType": "personal",
        "owner": {"user": {"displayName": "Personal User", "email": "owner@outlook.com"}},
    }
    with patch("app.services.onedrive.requests.post", return_value=token_resp), \
         patch("app.services.onedrive.requests.get", return_value=drive_resp):
        r_cb = await client.get(
            f"/api/files/onedrive/oauth/callback?code=auth-code-123&state={state_val}",
            headers={"Authorization": f"Bearer {tok_admin1}"},
            follow_redirects=False,
        )
    assert r_cb.status_code == 302
    assert r_cb.headers["location"] == "/system-health?onedrive=connected"

    # Tokens persisted encrypted at rest; no plaintext tokens in DB or status response
    stored_cfg = await db.system_config.find_one({"key": ONEDRIVE_TOKEN_CONFIG_KEY})
    assert stored_cfg is not None
    assert "live-access-token-secret" not in str(stored_cfg)
    assert "live-refresh-token-secret" not in str(stored_cfg)
    assert stored_cfg["drive_id"] == "personal-drive-777"

    r_status = await client.get("/api/files/onedrive/status", headers={"Authorization": f"Bearer {tok_admin1}"})
    assert r_status.status_code == 200
    st = r_status.json()
    assert st["status"] == "connected"
    assert st["oauth_connected"] is True
    assert st["drive_type"] == "personal"
    assert "live-access-token-secret" not in str(st)
    assert "live-refresh-token-secret" not in str(st)
    assert "entra-app-secret-xyz" not in str(st)

    # Fresh service instance hydrates encrypted tokens from MongoDB cleanly
    hydrated = OneDriveService(client_id="entra-app-id", client_secret="entra-app-secret-xyz")
    assert await hydrated.hydrate_from_mongodb(db) is True
    assert hydrated.is_oauth_connected() is True
    assert hydrated.drive_id == "personal-drive-777"

    # Disconnect clears DB tokens and in-memory state
    r_disc = await client.post("/api/files/onedrive/oauth/disconnect", headers={"Authorization": f"Bearer {tok_admin1}"})
    assert r_disc.status_code == 200
    assert r_disc.json()["oauth_connected"] is False
    assert await db.system_config.find_one({"key": ONEDRIVE_TOKEN_CONFIG_KEY}) is None


def test_list_files_skips_remote_folder_shortcuts_and_packages():
    """Regression test: remoteItem folder shortcuts and OneNote packages must not be synced as 0-byte files."""
    service = OneDriveService(
        client_id="client-app-1",
        client_secret="secret-val",
        auth_mode="delegated",
    )
    service._token = "valid-access-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600
    service._discovered_drive_id = "personal-drive-1"
    service._drive_type = "personal"

    resp = MagicMock(status_code=200)
    resp.raise_for_status = MagicMock()
    resp.json.return_value = {
        "value": [
            {
                "id": "shortcut-remote-folder-1",
                "name": "SharedFolderShortcut",
                "size": 0,
                "remoteItem": {"id": "rem-1", "folder": {"childCount": 3}, "size": 0},
            },
            {
                "id": "onenote-pkg-1",
                "name": "Notebook",
                "size": 0,
                "package": {"type": "oneNote"},
            },
            {
                "id": "real-pdf-1",
                "name": "Quarterly_Report.pdf",
                "size": 20480,
                "file": {"mimeType": "application/pdf"},
            },
        ]
    }

    with patch("app.services.onedrive.requests.get", return_value=resp):
        records = service.list_files(recursive=True)

    assert len(records) == 1
    assert records[0]["id"] == "onedrive_real-pdf-1"
    assert records[0]["mimeType"] == "application/pdf"
    assert records[0]["size"] == 20480


def test_delta_events_skips_non_file_shortcuts_but_preserves_deletes():
    """Delta sync must skip non-file remoteItem shortcuts while still propagating deletions."""
    service = OneDriveService(
        client_id="client-app-1",
        client_secret="secret-val",
        auth_mode="delegated",
    )
    service._token = "valid-access-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600
    service._discovered_drive_id = "personal-drive-1"
    service._drive_type = "personal"

    resp = MagicMock(status_code=200)
    resp.raise_for_status = MagicMock()
    resp.json.return_value = {
        "value": [
            {
                "id": "shortcut-1",
                "name": "Shortcut",
                "size": 0,
                "remoteItem": {"id": "rem-1", "folder": {}},
            },
            {
                "id": "deleted-file-1",
                "name": "Old.pdf",
                "deleted": {"state": "deleted"},
            },
            {
                "id": "real-doc-1",
                "name": "Policy.docx",
                "size": 4096,
                "file": {"mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
            },
        ],
        "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=next",
    }

    with patch("app.services.onedrive.requests.get", return_value=resp):
        changes, next_link = service.get_delta_events()

    ids = [c["file_id"] for c in changes]
    assert "onedrive_shortcut-1" not in ids
    assert "onedrive_deleted-file-1" in ids
    assert "onedrive_real-doc-1" in ids
    assert next_link.endswith("token=next")


def test_download_file_non_downloadable_returns_clear_sanitized_error():
    """HTTP 404/406 on /content must raise a clear ValueError without leaking secrets or URLs."""
    service = OneDriveService(
        client_id="client-app-1",
        client_secret="secret-val",
        auth_mode="delegated",
    )
    service._token = "valid-access-token"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600
    service._discovered_drive_id = "personal-drive-1"
    service._drive_type = "personal"

    resp_404 = MagicMock(status_code=404)
    with patch("app.services.onedrive.requests.get", return_value=resp_404):
        with pytest.raises(ValueError, match="not downloadable or was not found"):
            service.download_file("onedrive_shortcut-1")

    resp_406 = MagicMock(status_code=406)
    with patch("app.services.onedrive.requests.get", return_value=resp_406):
        with pytest.raises(ValueError, match="does not support content download"):
            service.download_file("onedrive_pkg-1")



