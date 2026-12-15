from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services import drive_snapshot_monitor as monitor


@pytest.mark.asyncio
async def test_baseline_does_not_fabricate_activity(monkeypatch):
    db = MagicMock()
    db.system_config.find_one = AsyncMock(return_value=None)
    log = AsyncMock()
    monkeypatch.setattr(monitor, "log_event", log)
    assert await monitor.observe_folder_changes(db, "folder", [{"id": "a"}]) == 0
    log.assert_not_awaited()


@pytest.mark.asyncio
async def test_changes_are_observations_without_invented_identity(monkeypatch):
    db = MagicMock()
    db.system_config.find_one = AsyncMock(return_value={"last_successful_collection": datetime(2026, 1, 1, tzinfo=timezone.utc)})
    db.files.find.return_value.to_list = AsyncMock(return_value=[
        {"file_id": "a", "name": "old", "mime_type": "text/plain", "modified_time": datetime(2026, 1, 1, tzinfo=timezone.utc)},
        {"file_id": "b", "name": "removed", "mime_type": "text/plain"},
    ])
    log = AsyncMock(return_value=True)
    monkeypatch.setattr(monitor, "log_event", log)
    assert await monitor.observe_folder_changes(db, "folder", [
        {"id": "a", "name": "new", "mimeType": "text/plain", "modifiedTime": "2026-01-01T00:00:00Z"},
        {"id": "c", "name": "added", "mimeType": "text/plain"},
    ]) == 3
    events = [call.args[0] for call in log.await_args_list]
    assert {e.event_type for e in events} == {"google_drive.metadata_changed", "google_drive.left_scope", "google_drive.entered_scope"}
    assert all(e.user_id is None and not e.metadata["identity_verified"] for e in events)
    assert all(e.source == "provider_api" for e in events)


@pytest.mark.asyncio
async def test_unchanged_metadata_produces_no_event(monkeypatch):
    db = MagicMock()
    db.system_config.find_one = AsyncMock(return_value={"last_successful_collection": datetime(2026, 1, 1, tzinfo=timezone.utc)})
    db.files.find.return_value.to_list = AsyncMock(return_value=[{
        "file_id": "a", "name": "same", "mime_type": "text/plain", "size": 12,
        "modified_time": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }])
    log = AsyncMock()
    monkeypatch.setattr(monitor, "log_event", log)
    assert await monitor.observe_folder_changes(db, "folder", [{
        "id": "a", "name": "same", "mimeType": "text/plain", "size": "12", "modifiedTime": "2026-01-01T00:00:00Z",
    }]) == 0
    log.assert_not_awaited()
