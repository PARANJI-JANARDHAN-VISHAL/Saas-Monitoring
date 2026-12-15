import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.api import graph_webhooks as api
from app.services import graph_webhooks as svc
from app.services.memory_monitor import memory_snapshot, sample_memory, memory_health


@pytest.mark.asyncio
async def test_validation_and_notification_authentication(monkeypatch):
    monkeypatch.setattr(svc.settings, "GRAPH_WEBHOOK_ENABLED", True)
    monkeypatch.setattr(svc.settings, "GRAPH_WEBHOOK_URL", "https://example.com/api/graph/notifications")
    collection = SimpleNamespace(
        find_one=AsyncMock(return_value={"_id": "record", "account_namespace": "scope"}),
        update_one=AsyncMock(),
    )
    monkeypatch.setattr(api, "get_database", lambda: SimpleNamespace(system_config=collection))
    app = FastAPI()
    app.include_router(api.router, prefix="/api/graph")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://example.com") as client:
        response = await client.post("/api/graph/notifications?validationToken=abc%2B123")
        assert response.status_code == 200
        assert response.text == "abc+123"
        assert response.headers["content-type"].startswith("text/plain")
        bad = await client.post("/api/graph/notifications", json={"value": [
            {"subscriptionId": "sub", "clientState": "é" * 64}
        ]})
        assert bad.status_code == 403
        collection.update_one.assert_not_awaited()
        good = await client.post("/api/graph/notifications", json={"value": [
            {"subscriptionId": "sub", "clientState": svc.client_state("scope")}
        ]})
        assert good.status_code == 202
        collection.update_one.assert_awaited_once()


@pytest.mark.asyncio
async def test_subscription_creation_and_pending_sync(monkeypatch):
    monkeypatch.setattr(svc.settings, "GRAPH_WEBHOOK_ENABLED", True)
    monkeypatch.setattr(svc.settings, "GRAPH_WEBHOOK_URL", "https://example.com/api/graph/notifications")
    from app.services.provider_identity import account_namespace
    namespace = account_namespace("microsoft_graph", "user:alice")
    record = {"account_namespace": namespace, "pending_version": 2, "handled_version": 1}
    collection = SimpleNamespace(update_one=AsyncMock(return_value=SimpleNamespace(modified_count=1)),
                                 find_one=AsyncMock(return_value=record))
    service = SimpleNamespace(account_namespace=namespace, is_delegated_mode=lambda: True,
        is_oauth_connected=lambda: True, get_access_token=lambda: "token",
        sync_token_state_to_db=AsyncMock(), _verify_delegated_graph_user_id=lambda token: "alice")
    expires = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    with patch.object(svc, "graph_request", return_value=(201, {"id": "sub", "expirationDateTime": expires})) as graph, \
         patch.object(svc, "sync_drive_delta", new_callable=AsyncMock) as sync:
        await svc.maintain_subscription(SimpleNamespace(system_config=collection), service)
    assert graph.call_args.args[0:2] == ("POST", "/subscriptions")
    assert graph.call_args.args[3]["changeType"] == "updated"
    assert collection.update_one.call_args_list[0].args[1]["$setOnInsert"]["key"] == svc.record_id(namespace)
    sync.assert_awaited_once()


@pytest.mark.asyncio
async def test_memory_samples_are_bounded():
    collection = SimpleNamespace(update_one=AsyncMock(), find_one=AsyncMock(return_value={"samples": []}))
    db = SimpleNamespace(system_config=collection)
    await sample_memory(db)
    update = collection.update_one.call_args.args[1]
    assert update["$push"]["samples"]["$slice"] == -288
    assert update["$set"]["key"]
    assert (await memory_health(db))["sample_count"] == 0
    assert "container_bytes" in memory_snapshot()
