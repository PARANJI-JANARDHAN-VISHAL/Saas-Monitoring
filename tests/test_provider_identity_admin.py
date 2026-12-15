from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from pymongo.errors import DuplicateKeyError

from app.api import provider_identities as api

NAMESPACE = "sha256:" + "a" * 64


def test_attestation_is_required():
    with pytest.raises(ValidationError):
        api.MappingInput(provider="slack", account_namespace=NAMESPACE, provider_actor_id="U123", user_id="user")


@pytest.mark.asyncio
async def test_mapping_requires_active_user_and_records_audit(monkeypatch):
    db = MagicMock()
    db.users.find_one = AsyncMock(return_value={"user_id": "user"})
    db.provider_identities.update_one = AsyncMock()
    audit = AsyncMock()
    monkeypatch.setattr(api, "get_database", lambda: db)
    monkeypatch.setattr(api, "record_audit", audit)
    body = api.MappingInput(provider="slack", account_namespace=NAMESPACE, provider_actor_id="U123", user_id="user", attested=True)
    result = await api.create_mapping(body, SimpleNamespace(client=None), SimpleNamespace(user_id="admin", role="ADMIN"))
    assert result["status"] == "active"
    assert db.provider_identities.update_one.await_args.args[1]["$set"]["attested_by"] == "admin"
    audit.assert_awaited_once()


@pytest.mark.asyncio
async def test_conflicting_mapping_fails_closed(monkeypatch):
    db = MagicMock()
    db.users.find_one = AsyncMock(return_value={"user_id": "user"})
    db.provider_identities.update_one = AsyncMock(side_effect=DuplicateKeyError("conflict"))
    monkeypatch.setattr(api, "get_database", lambda: db)
    body = api.MappingInput(provider="slack", account_namespace=NAMESPACE, provider_actor_id="U123", user_id="user", attested=True)
    with pytest.raises(HTTPException) as exc:
        await api.create_mapping(body, SimpleNamespace(client=None), SimpleNamespace(user_id="admin", role="ADMIN"))
    assert exc.value.status_code == 409
