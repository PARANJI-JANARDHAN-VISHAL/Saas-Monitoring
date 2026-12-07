"""Regression coverage for untrusted event metadata ingestion boundaries."""

from datetime import datetime, timezone
import re
import unicodedata
from urllib.parse import unquote

import pytest

from conftest import create_device, create_user, device_headers


def _proxy_payload(event_id: str, metadata: dict) -> dict:
    return {
        "event_id": event_id,
        "event_type": "saas.activity",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "DOWNLOAD",
        "saas_app": "google_drive",
        "resource_id": "drive-file-safe",
        "source": "endpoint_agent",
        "metadata": metadata,
    }


def _normalized_key(value) -> str:
    normalized = str(value)
    for _ in range(2):
        decoded = unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded
    normalized = unicodedata.normalize("NFKC", normalized).casefold()
    return re.sub(r"[^a-z0-9]", "", normalized)


def _has_overencoded_key(value) -> bool:
    normalized = str(value)
    for _ in range(2):
        decoded = unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded
    return bool(re.search(r"%[0-9a-fA-F]{2}", normalized))


def _contains_provenance(value) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            normalized_key = _normalized_key(key)
            if _has_overencoded_key(key) or normalized_key in {"eventorigin", "collectionmethod"}:
                return True
            if normalized_key == "name" and _normalized_key(item) in {
                "eventorigin", "collectionmethod"
            }:
                return True
            if normalized_key == "name" and _has_overencoded_key(item):
                return True
            if _contains_provenance(item):
                return True
    if isinstance(value, (list, tuple)):
        if len(value) == 2 and (
            _has_overencoded_key(value[0])
            or _normalized_key(value[0]) in {"eventorigin", "collectionmethod"}
        ):
            return True
        return any(_contains_provenance(item) for item in value)
    return False


def test_provenance_assertion_normalizes_percent_encoded_keys():
    assert _contains_provenance({"%2565vent_origin": "forged"})
    assert _contains_provenance({"%2563ollection%255fmethod": "forged"})
    assert _contains_provenance({"%252565vent_origin": "over-encoded forged"})


@pytest.mark.asyncio
async def test_proxy_ingestion_sanitizes_url_header_and_nested_aliases(client, db):
    sentinels = [
        "PATH_CREDENTIAL_SENTINEL", "URL_CREDENTIAL_SENTINEL",
        "REQUEST_URL_CREDENTIAL_SENTINEL", "HEADER_TOKEN_SENTINEL",
        "AUTH_HEADER_SENTINEL", "AWS_SESSION_SENTINEL", "NESTED_SECRET_SENTINEL",
        "QUERY_SIGNATURE_SENTINEL", "URL_USERINFO_SENTINEL", "URL_FRAGMENT_SENTINEL",
    ]
    metadata = {
        "path": "/download/report?access_token=PATH_CREDENTIAL_SENTINEL&view=summary",
        "url": "https://URL_USERINFO_SENTINEL:pw@files.example.test/docs/report?signature=URL_CREDENTIAL_SENTINEL&view=full#URL_FRAGMENT_SENTINEL",
        "request_url": "https://files.example.test/item?X-Amz-Credential=REQUEST_URL_CREDENTIAL_SENTINEL",
        "request_headers": {
            "X-Auth-Token": "HEADER_TOKEN_SENTINEL",
            "Authorization": "Bearer AUTH_HEADER_SENTINEL",
            "X-Amz-Security-Token": "AWS_SESSION_SENTINEL",
            "X-Request-Id": "safe-request-id",
        },
        "HTTP-Headers": {"x_amz_signature": "QUERY_SIGNATURE_SENTINEL", "Accept": "application/json"},
        "query": "view=compact&X-Amz-Signature=QUERY_SIGNATURE_SENTINEL",
        "nested": [{"credentials": {"client_secret": "NESTED_SECRET_SENTINEL"}}],
    }
    response = await client.post(
        "/api/events",
        json=_proxy_payload("phase4b3-proxy-sanitize-0001", metadata),
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 201, response.text
    stored = await db.events.find_one({"event_id": "phase4b3-proxy-sanitize-0001"})
    assert stored is not None
    serialized = str(stored)
    for sentinel in sentinels:
        assert sentinel not in serialized

    saved = stored["metadata"]
    assert saved["path"].startswith("/download/report?")
    assert "view=summary" in saved["path"]
    assert saved["url"].startswith("https://files.example.test/docs/report?")
    assert "view=full" in saved["url"]
    assert "files.example.test" in saved["request_url"]
    assert saved["request_headers"]["X-Request-Id"] == "safe-request-id"
    assert saved["HTTP-Headers"]["Accept"] == "application/json"
    assert stored["source"] == "saas_proxy"
    assert stored["action"] == "DOWNLOAD"
    assert saved["event_origin"] == "proxy_observed_action"
    assert saved["collection_method"] == "proxy_observed_action"


@pytest.mark.asyncio
async def test_endpoint_agent_cannot_persist_forged_provenance_and_requires_auth(client, db):
    await create_user("phase4b3-agent-user", consent="ALLOWED")
    await create_device(
        "phase4b3-agent-user", device_id="phase4b3-agent-device", token="dev_phase4b3_token"
    )
    payload = [{
        "event_id": "phase4b3-agent-event-0001",
        "event_type": "process.started",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "EXECUTE",
        "metadata": {
            "ordinary": "retained",
            "event_origin": "proxy_observed_action",
            "collection_method": "provider_audit",
            "nested": [{
                "Event-Origin": "app_mediated_action",
                "Collection_Method": "forged",
                "%2565vent_origin": "encoded forged",
                "%2563ollection%255fmethod": "encoded forged",
            }],
            "headers": {
                "event-origin": "provider_webhook",
                "%2565vent_origin": "encoded forged",
            },
        },
    }]
    denied = await client.post("/api/agent/events", json=payload)
    assert denied.status_code == 401

    response = await client.post(
        "/api/agent/events", json=payload, headers=device_headers("dev_phase4b3_token")
    )
    assert response.status_code == 200, response.text
    stored = await db.events.find_one({"event_id": "phase4b3-agent-event-0001"})
    assert stored is not None
    assert stored["source"] == "endpoint_agent"
    assert stored["user_id"] == "phase4b3-agent-user"
    assert stored["metadata"]["ordinary"] == "retained"
    assert not _contains_provenance(stored["metadata"])
