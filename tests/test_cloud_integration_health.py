"""Truthful health reporting for OneDrive/SharePoint and Pinecone.

No external network calls are made; provider clients are exercised through
their public status/probe methods with patched HTTP or index objects.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import requests

from app.core.config import settings
from app.metadata.vector import LocalVectorDatabase, VectorMetadataService
from app.services.onedrive import OneDriveService


def _onedrive() -> OneDriveService:
    return OneDriveService(
        tenant_id="tenant",
        client_id="client",
        client_secret="secret",
        drive_id="drive-123",
    )


def test_onedrive_configured_without_probe_is_not_connected():
    service = _onedrive()
    status = service.get_status()
    assert status["status"] == "configured"
    assert status["state"] == "CONFIGURED"
    assert status["verified"] is False


def test_onedrive_probe_success_marks_connected():
    service = _onedrive()
    service._token = "token-value"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600

    response = MagicMock()
    response.status_code = 200
    response.raise_for_status = MagicMock()
    response.json.return_value = {"id": "drive-123", "name": "Documents"}

    import app.services.onedrive as onedrive_module

    original_get = onedrive_module.requests.get
    onedrive_module.requests.get = MagicMock(return_value=response)
    try:
        status = service.probe_connection()
    finally:
        onedrive_module.requests.get = original_get

    assert status["status"] == "connected"
    assert status["state"] == "CONNECTED"
    assert status["verified"] is True
    assert "drive-123" not in str(status)


def test_onedrive_probe_failure_marks_error_without_secrets():
    service = _onedrive()
    service._token = "token-value"
    service._token_expires_at = datetime.now(timezone.utc).timestamp() + 3600

    import app.services.onedrive as onedrive_module

    original_get = onedrive_module.requests.get
    onedrive_module.requests.get = MagicMock(side_effect=requests.RequestException("boom"))
    try:
        status = service.probe_connection()
    finally:
        onedrive_module.requests.get = original_get

    assert status["status"] == "error"
    assert status["state"] == "ERROR"
    assert "tenant" not in str(status)
    assert "secret" not in str(status)


def test_pinecone_not_configured(monkeypatch):
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "")
    service = VectorMetadataService(LocalVectorDatabase())
    status = service.get_status()
    assert status["status"] == "not_configured"
    assert status["state"] == "NOT CONFIGURED"
    assert status["configured"] is False


def test_pinecone_init_failure_reports_error(monkeypatch):
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "test-key")
    monkeypatch.setattr(VectorMetadataService, "_init_pinecone", lambda self: None)
    service = VectorMetadataService(LocalVectorDatabase())
    service._last_pinecone_error = "init: credentials rejected"
    status = service.get_status()
    assert status["status"] == "error"
    assert status["state"] == "ERROR"
    assert status["configured"] is True
    assert status["connected"] is False


def test_pinecone_probe_success_marks_connected(monkeypatch):
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "test-key")
    monkeypatch.setattr(VectorMetadataService, "_init_pinecone", lambda self: None)
    service = VectorMetadataService(LocalVectorDatabase())
    service._pinecone_index = MagicMock()
    service._pinecone_index.describe_index_stats.return_value = {"total_vector_count": 7}

    status = service.probe_connection()
    assert status["status"] == "connected"
    assert status["state"] == "CONNECTED"
    assert status["verified"] is True
    assert "test-key" not in str(status)


def test_pinecone_probe_failure_reports_error(monkeypatch):
    monkeypatch.setattr(settings, "PINECONE_API_KEY", "test-key")
    monkeypatch.setattr(VectorMetadataService, "_init_pinecone", lambda self: None)
    service = VectorMetadataService(LocalVectorDatabase())
    service._pinecone_index = MagicMock()
    service._call_pinecone_with_retry = MagicMock(return_value=(False, None))
    service._last_pinecone_error = "describe_index_stats: unavailable"

    status = service.probe_connection()
    assert status["status"] == "error"
    assert status["state"] == "ERROR"
    assert status["verified"] is False


@pytest.mark.asyncio
async def test_system_health_exposes_cloud_status(client):
    from conftest import create_user, login

    await create_user("cloud-health-admin", role="ADMIN")
    token = (await login(client, "cloud-health-admin"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = await client.get("/api/system/health", headers=headers)
    assert response.status_code == 200
    integrations = response.json()["integrations"]
    assert "onedrive" in integrations
    assert "pinecone" in integrations
    assert "status" in integrations["onedrive"]
    assert "status" in integrations["pinecone"]


@pytest.mark.asyncio
async def test_cloud_probe_endpoints_require_admin(client):
    from conftest import create_user, login

    await create_user("cloud-health-user", role="USER")
    token = (await login(client, "cloud-health-user"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    for path in (
        "/api/system/integrations/onedrive/test",
        "/api/system/integrations/pinecone/test",
    ):
        response = await client.post(path, headers=headers)
        assert response.status_code == 403
