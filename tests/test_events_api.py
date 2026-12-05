"""SaaS proxy ingestion and event read API tests."""

from datetime import datetime, timedelta, timezone

import pytest

from conftest import create_user, login


def _proxy_event(event_id: str = "proxy-event-0001", **overrides) -> dict:
    payload = {
        "event_id": event_id,
        "event_type": "saas.activity",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "DOWNLOAD",
        "saas_app": "google_drive",
        "resource_id": "drive-file-1",
        "resource_name": "budget.xlsx",
        "metadata": {"bytes": 1024},
    }
    payload.update(overrides)
    return payload


@pytest.mark.asyncio
async def test_proxy_ingestion_requires_key(client, db):
    missing = await client.post("/api/events", json=_proxy_event())
    assert missing.status_code == 401
    wrong = await client.post(
        "/api/events", json=_proxy_event(), headers={"X-Ingestion-Key": "wrong"}
    )
    assert wrong.status_code == 401


@pytest.mark.asyncio
async def test_proxy_ingestion_clears_untrusted_identity(client, db):
    payload = _proxy_event(user_id="victim-user", device_id="victim-device", source="endpoint_agent")
    response = await client.post(
        "/api/events", json=payload, headers={"X-Ingestion-Key": "test-ingestion-key"}
    )
    assert response.status_code == 201, response.text
    assert response.json()["identity_verified"] is False

    stored = await db.events.find_one({"event_id": "proxy-event-0001"})
    assert stored["user_id"] is None
    assert stored["device_id"] is None
    assert stored["source"] == "saas_proxy"
    assert stored["metadata"]["identity_verified"] is False


@pytest.mark.asyncio
async def test_proxy_ingestion_is_idempotent(client, db):
    headers = {"X-Ingestion-Key": "test-ingestion-key"}
    first = await client.post("/api/events", json=_proxy_event(), headers=headers)
    second = await client.post("/api/events", json=_proxy_event(), headers=headers)
    assert first.status_code == 201
    assert second.json()["duplicate"] is True
    assert await db.events.count_documents({"event_id": "proxy-event-0001"}) == 1


@pytest.mark.asyncio
async def test_proxy_ingestion_rejects_bad_timestamps(client, db):
    headers = {"X-Ingestion-Key": "test-ingestion-key"}
    future = _proxy_event(
        timestamp=(datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    )
    assert (await client.post("/api/events", json=future, headers=headers)).status_code == 400

    old = _proxy_event(
        timestamp=(datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    )
    assert (await client.post("/api/events", json=old, headers=headers)).status_code == 400


@pytest.mark.asyncio
async def test_event_read_requires_authentication(client, db):
    assert (await client.get("/api/events")).status_code == 401


@pytest.mark.asyncio
async def test_event_filters_and_search(client, db):
    await create_user("filter-user")
    await create_user("filter-admin", role="ADMIN")
    headers = {"X-Ingestion-Key": "test-ingestion-key"}
    await client.post("/api/events", json=_proxy_event("filter-event-0001"), headers=headers)
    await client.post(
        "/api/events",
        json=_proxy_event("filter-event-0002", action="UPLOAD", resource_name="secret.docx"),
        headers=headers,
    )

    admin = {"Authorization": f"Bearer {(await login(client, 'filter-admin'))['access_token']}"}
    by_action = await client.get("/api/events?action=UPLOAD", headers=admin)
    assert [e["event_id"] for e in by_action.json()] == ["filter-event-0002"]

    by_query = await client.get("/api/events?q=budget", headers=admin)
    assert [e["event_id"] for e in by_query.json()] == ["filter-event-0001"]

    bad_range = await client.get(
        "/api/events?start=2026-02-01T00:00:00Z&end=2026-01-01T00:00:00Z", headers=admin
    )
    assert bad_range.status_code == 400


@pytest.mark.asyncio
async def test_event_resource_correlation_unique_duplicate_ambiguous_unsynced_and_cookie_unverified(client, db):
    """Deterministic db.files correlation binds only unambiguous matches and preserves unverified cookie identity."""
    headers = {"X-Ingestion-Key": "test-ingestion-key"}
    await db.files.insert_many([
        {"file_id": "onedrive_unique_1", "source": "onedrive", "name": "unique_report.pdf", "size": 4200, "available": True},
        {"file_id": "onedrive_dup_small", "source": "onedrive", "name": "budget.pdf", "size": 1000, "available": True},
        {"file_id": "onedrive_dup_large", "source": "onedrive", "name": "budget.pdf", "size": 1151898, "available": True},
        {"file_id": "onedrive_ambig_1", "source": "onedrive", "name": "same.pdf", "size": 5000, "available": True},
        {"file_id": "onedrive_ambig_2", "source": "onedrive", "name": "same.pdf", "size": 5000, "available": True},
        {"file_id": "gdrive_id_1234567890", "source": "google_drive", "name": "Board_Deck.pdf", "size": 99000, "available": True},
    ])

    # 1. Unique filename match on OneDrive + cookie-only identity remains unverified
    ev_unique = _proxy_event(
        "corr-unique-1",
        saas_app="onedrive",
        action="DOWNLOAD",
        resource_id=None,
        resource_name="unique_report.pdf",
        metadata={"identity_status": "MISSING", "response_size": 4200, "query": "SourceUrl=/personal/u1/Documents/unique_report.pdf&authkey=sec1"},
    )
    r1 = await client.post("/api/events", json=ev_unique, headers=headers)
    assert r1.status_code == 201
    doc1 = await db.events.find_one({"event_id": "corr-unique-1"})
    assert doc1["resource_id"] == "onedrive_unique_1"
    assert doc1["resource_name"] == "unique_report.pdf"
    assert doc1["user_id"] is None
    assert doc1["metadata"]["identity_verified"] is False
    assert doc1["metadata"]["correlation_method"] == "exact_source_and_name"
    assert "sec1" not in doc1["metadata"]["query"]
    assert "/personal/u1/" not in doc1["metadata"]["query"]

    # 2. Duplicate filename disambiguated by exact response_size
    ev_dup = _proxy_event(
        "corr-dup-size-2",
        saas_app="onedrive",
        action="DOWNLOAD",
        resource_id=None,
        resource_name="budget.pdf",
        metadata={"identity_status": "MISSING", "response_size": 1151898},
    )
    assert (await client.post("/api/events", json=ev_dup, headers=headers)).status_code == 201
    doc2 = await db.events.find_one({"event_id": "corr-dup-size-2"})
    assert doc2["resource_id"] == "onedrive_dup_large"
    assert doc2["metadata"]["correlation_method"] == "exact_name_and_size"

    # 3. Ambiguous duplicate filename + identical size -> never guess, keep resource_id=None
    ev_ambig = _proxy_event(
        "corr-ambig-3",
        saas_app="onedrive",
        action="DOWNLOAD",
        resource_id=None,
        resource_name="same.pdf",
        metadata={"identity_status": "MISSING", "response_size": 5000},
    )
    assert (await client.post("/api/events", json=ev_ambig, headers=headers)).status_code == 201
    doc3 = await db.events.find_one({"event_id": "corr-ambig-3"})
    assert doc3["resource_id"] is None
    assert doc3["resource_name"] == "same.pdf"
    assert doc3["metadata"]["correlation_method"] == "ambiguous_not_bound"

    # 4. Unsynced filename -> keep resource_name, resource_id=None
    ev_unsynced = _proxy_event(
        "corr-unsynced-4",
        saas_app="onedrive",
        action="DOWNLOAD",
        resource_id=None,
        resource_name="never_synced.pdf",
        metadata={"identity_status": "MISSING", "response_size": 2048},
    )
    assert (await client.post("/api/events", json=ev_unsynced, headers=headers)).status_code == 201
    doc4 = await db.events.find_one({"event_id": "corr-unsynced-4"})
    assert doc4["resource_id"] is None
    assert doc4["resource_name"] == "never_synced.pdf"
    assert doc4["metadata"]["correlation_method"] == "unsynced_filename_only"

    # 5. Google Drive resource_id enriches resource_name from db.files
    ev_gd = _proxy_event(
        "corr-gdrive-5",
        saas_app="google_drive",
        action="DOWNLOAD",
        resource_id="gdrive_id_1234567890",
        resource_name=None,
        metadata={"identity_status": "MISSING"},
    )
    assert (await client.post("/api/events", json=ev_gd, headers=headers)).status_code == 201
    doc5 = await db.events.find_one({"event_id": "corr-gdrive-5"})
    assert doc5["resource_id"] == "gdrive_id_1234567890"
    assert doc5["resource_name"] == "Board_Deck.pdf"
    assert doc5["metadata"]["correlation_method"] == "file_id_lookup"

