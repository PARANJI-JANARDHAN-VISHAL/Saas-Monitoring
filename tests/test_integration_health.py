"""Google Drive health reporting tests.

The provider client (``app.services.google_drive``) is protected and is only
exercised through its public surface. These tests never make network calls.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from app.services import integration_health
from app.services.google_drive import drive_service


def _reset_probe(monkeypatch):
    monkeypatch.setattr(integration_health, "_drive_probe_status", "not_configured")
    monkeypatch.setattr(integration_health, "_drive_probe_error", None)
    monkeypatch.setattr(integration_health, "_drive_probe_at", None)


def _status(configured=True, file_present=True, folder=True):
    return {
        "configured": configured,
        "credentials_file_present": file_present,
        "folder_configured": folder,
    }


@pytest.mark.asyncio
async def test_not_configured_drive_reports_truthfully(monkeypatch):
    _reset_probe(monkeypatch)
    monkeypatch.setattr(drive_service, "get_status", lambda: _status(False, False, False))

    status = await integration_health.get_google_drive_health(None)
    assert status["status"] == "not_configured"
    assert status["state"] == "NOT CONFIGURED"
    assert status["configured"] is False
    assert status["verified"] is False


@pytest.mark.asyncio
async def test_configured_without_verified_operation_is_not_connected(monkeypatch):
    _reset_probe(monkeypatch)
    monkeypatch.setattr(drive_service, "get_status", lambda: _status())

    status = await integration_health.get_google_drive_health(None)
    assert status["status"] == "configured"
    assert status["state"] == "CONFIGURED"
    assert status["configured"] is True
    assert status["verified"] is False


def test_probe_success_marks_drive_connected(monkeypatch):
    _reset_probe(monkeypatch)
    monkeypatch.setattr(drive_service, "get_status", lambda: _status())
    monkeypatch.setattr(drive_service, "_folder_id", "folder-123")
    client = MagicMock()
    client.files.return_value.get.return_value.execute.return_value = {
        "id": "folder-123",
        "mimeType": "application/vnd.google-apps.folder",
    }
    monkeypatch.setattr(drive_service, "authenticate", lambda: client)

    integration_health.probe_google_drive()

    assert integration_health._drive_probe_status == "connected"
    assert integration_health._drive_probe_at is not None
    client.files.return_value.get.assert_called_once_with(
        fileId="folder-123",
        fields="id,name,mimeType",
        supportsAllDrives=True,
    )


def test_probe_failure_marks_drive_error_without_leaking_secrets(monkeypatch):
    _reset_probe(monkeypatch)
    monkeypatch.setattr(drive_service, "get_status", lambda: _status())
    monkeypatch.setattr(drive_service, "_folder_id", "folder-123")
    monkeypatch.setattr(drive_service, "authenticate", lambda: None)

    integration_health.probe_google_drive()

    assert integration_health._drive_probe_status == "error"
    assert "RuntimeError" in integration_health._drive_probe_error
    assert "folder-123" not in integration_health._drive_probe_error


@pytest.mark.asyncio
async def test_successful_audited_sync_is_reported_as_connected(monkeypatch, db):
    _reset_probe(monkeypatch)
    monkeypatch.setattr(drive_service, "get_status", lambda: _status())
    await db.audit_logs.insert_one(
        {
            "action": integration_health.DRIVE_SYNC_ACTION,
            "result": "success",
            "timestamp": datetime.now(timezone.utc),
            "metadata": {"file_count": 4},
        }
    )

    status = await integration_health.get_google_drive_health(db)
    assert status["status"] == "connected"
    assert status["verified"] is True
    assert status["last_sync_result"] == "success"
    assert status["last_sync_file_count"] == 4


@pytest.mark.asyncio
async def test_failed_audited_sync_stays_configured(monkeypatch, db):
    _reset_probe(monkeypatch)
    monkeypatch.setattr(drive_service, "get_status", lambda: _status())
    await db.audit_logs.insert_one(
        {
            "action": integration_health.DRIVE_SYNC_ACTION,
            "result": "failure",
            "timestamp": datetime.now(timezone.utc),
            "metadata": {},
        }
    )

    status = await integration_health.get_google_drive_health(db)
    assert status["status"] == "configured"
    assert status["verified"] is False
    assert status["last_sync_result"] == "failure"


@pytest.mark.asyncio
async def test_system_health_exposes_drive_status(client, monkeypatch):
    from conftest import create_user, login

    await create_user("drive-health-admin", role="ADMIN")
    token = (await login(client, "drive-health-admin"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = await client.get("/api/system/health", headers=headers)
    assert response.status_code == 200
    drive = response.json()["integrations"]["google_drive"]
    assert "status" in drive
    assert "verified" in drive
    assert "credentials_file_present" in drive
    assert "folder_configured" in drive


@pytest.mark.asyncio
async def test_drive_probe_endpoint_requires_admin(client, monkeypatch):
    from conftest import create_user, login

    await create_user("drive-health-user", role="USER")
    token = (await login(client, "drive-health-user"))["access_token"]
    response = await client.post(
        "/api/system/integrations/google-drive/test",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 403
