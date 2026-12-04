"""Public health endpoint tests."""

import pytest

from conftest import create_user, login


@pytest.mark.asyncio
async def test_health_is_public_and_does_not_leak_configuration(client):
    response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert set(body) == {"status", "database", "version", "timestamp", "privacy", "ocr"}
    assert body["privacy"]["engine"] in {"presidio", "regex", "unavailable"}
    assert body["privacy"]["status"] in {"presidio", "regex", "regex_fallback", "unavailable"}
    assert isinstance(body["privacy"]["available"], bool)
    assert isinstance(body["privacy"]["presidio_installed"], bool)
    assert isinstance(body["privacy"]["spacy_installed"], bool)
    assert isinstance(body["privacy"]["spacy_model_installed"], bool)
    assert body["privacy"]["configured"] in {"auto", "presidio", "regex"}
    assert body["ocr"]["engine"] == "tesseract"
    assert isinstance(body["ocr"]["available"], bool)
    text = response.text.lower()
    for secret_name in ("jwt_secret", "ingestion", "mongodb_uri", "password"):
        assert secret_name not in text


@pytest.mark.asyncio
async def test_health_reports_unhealthy_when_database_unreachable(client, monkeypatch):
    async def _down():
        return False

    monkeypatch.setattr("app.api.health.ping_database", _down)
    response = await client.get("/health")
    assert response.status_code == 503
    assert response.json()["status"] == "unhealthy"


@pytest.mark.asyncio
async def test_root_endpoint(client, monkeypatch):
    monkeypatch.setenv("RENDER_GIT_COMMIT", "abc1234def5678")
    response = await client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert "version" in body
    assert body["commit"] == "abc1234def5678"


@pytest.mark.asyncio
async def test_root_head_returns_200_without_body(client):
    response = await client.head("/")
    assert response.status_code == 200
    assert response.content == b""


@pytest.mark.asyncio
async def test_health_head_returns_200_and_503_when_db_down(client, monkeypatch):
    ok_response = await client.head("/health")
    assert ok_response.status_code == 200
    assert ok_response.content == b""

    async def _down():
        return False

    monkeypatch.setattr("app.api.health.ping_database", _down)
    down_response = await client.head("/health")
    assert down_response.status_code == 503
    assert down_response.content == b""


@pytest.mark.asyncio
async def test_system_health_reports_real_privacy_probe(client, db):
    await create_user("health-admin", role="ADMIN")
    token = (await login(client, "health-admin"))["access_token"]
    response = await client.get(
        "/api/system/health", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    privacy = body["privacy_engine"]
    assert privacy["available"] is True
    assert privacy["initialized"] is True
    assert privacy["active"] in {"regex", "presidio"}
    assert privacy["status"] in {"regex", "presidio"}
    assert "checked_at" in privacy
    assert "ocr_engine" in body
    assert "available" in body["ocr_engine"]
