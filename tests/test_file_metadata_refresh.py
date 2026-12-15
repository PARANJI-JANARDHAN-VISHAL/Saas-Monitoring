from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services import monitoring


@pytest.mark.asyncio
async def test_metadata_refresh_preserves_existing_analysis(monkeypatch):
    database = MagicMock()
    database.files.update_one = AsyncMock()
    monkeypatch.setattr(monitoring, "get_database", lambda: database)

    count = await monitoring.persist_files([
        {"id": "file-1", "name": "sample.txt", "mimeType": "text/plain"}
    ])

    assert count == 1
    update = database.files.update_one.await_args.args[1]
    assert update["$set"]["name"] == "sample.txt"
    for field in ("analysis_status", "last_analyzed_at", "sensitivity_score",
                  "sensitivity_tier", "finding_id", "vector_indexed", "sharing_scope"):
        assert field not in update["$set"]
    assert update["$setOnInsert"]["analysis_status"] == "PENDING"
    assert update["$setOnInsert"]["vector_indexed"] is False
