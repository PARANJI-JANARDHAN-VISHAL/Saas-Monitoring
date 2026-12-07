"""Authenticated persistence tests for Phase 4B.5 event input hardening."""

from datetime import datetime, timezone
import json
import re
import unicodedata
from urllib.parse import quote
from urllib.parse import unquote

import pytest

from conftest import create_device, create_user, device_headers


def _normalize(value) -> str:
    normalized = str(value)
    for _ in range(2):
        decoded = unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded
    normalized = unicodedata.normalize("NFKC", normalized).casefold()
    return re.sub(r"[^a-z0-9]", "", normalized)


def _has_overencoded(value) -> bool:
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
            normalized = _normalize(key)
            if _has_overencoded(key) or normalized in {"eventorigin", "collectionmethod"}:
                return True
            if normalized == "name" and _normalize(item) in {"eventorigin", "collectionmethod"}:
                return True
            if normalized == "name" and _has_overencoded(item):
                return True
            if _contains_provenance(item):
                return True
    elif isinstance(value, list):
        if len(value) == 2 and (
            _has_overencoded(value[0])
            or _normalize(value[0]) in {"eventorigin", "collectionmethod"}
        ):
            return True
        return any(_contains_provenance(item) for item in value)
    return False


def _proxy_payload(event_id: str, **overrides) -> dict:
    payload = {
        "event_id": event_id,
        "event_type": "saas.activity",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "DOWNLOAD",
        "saas_app": "google_drive",
        "source": "endpoint_agent",
        "resource_id": "safe-resource-id",
        "metadata": {},
    }
    payload.update(overrides)
    return payload


@pytest.mark.asyncio
async def test_proxy_ingestion_sanitizes_all_structured_fields_and_embedded_urls(client, db, caplog):
    sentinels = [
        "META_PATH_SENTINEL", "META_URL_SENTINEL", "META_REQUEST_URL_SENTINEL",
        "META_HEADER_SENTINEL", "META_HEADER_LIST_SENTINEL", "EMBEDDED_URL_SENTINEL",
        "NESTED_URL_SENTINEL", "DOUBLE_ENCODED_KEY_SENTINEL", "MALFORMED_URL_SENTINEL",
        "ENCODED_URL_SENTINEL", "UNICODE_KEY_SENTINEL", "MIXED_CASE_KEY_SENTINEL",
        "URL_USERINFO_SENTINEL", "URL_FRAGMENT_SENTINEL",
        "OVERDEPTH_URL_SENTINEL",
        "APPLICATION_URL_SENTINEL", "APPLICATION_HEADER_SENTINEL",
        "DEVICE_URL_SENTINEL", "DEVICE_HEADER_SENTINEL",
    ]
    overdepth_url = "https://deep.example.test/cb?access_token=OVERDEPTH_URL_SENTINEL"
    for _ in range(5):
        overdepth_url = quote(overdepth_url, safe="")
    metadata = {
        "event_origin": "provider_audit",
        "collection_method": "webhook_notification",
        "path": "/download/report?access_token=META_PATH_SENTINEL&view=summary",
        "url": "https://files.example.test/doc?X-Amz-Signature=META_URL_SENTINEL&view=full",
        "userinfo_url": "https://URL_USERINFO_SENTINEL:pw@files.example.test/doc#URL_FRAGMENT_SENTINEL",
        "request_url": "https://files.example.test/item?token=META_REQUEST_URL_SENTINEL",
        "headers": {"Authorization": "Bearer META_HEADER_SENTINEL", "Accept": "application/json"},
        "requestHeaderFields": [
            {"name": "X-Auth-Token", "value": "META_HEADER_LIST_SENTINEL"},
            {"name": "X-Request-Id", "value": "safe-request-id"},
        ],
        "description": "Request failed for https://errors.example.test/cb?access_token=EMBEDDED_URL_SENTINEL; retrying",
        "nested": [{"redirect": "https://outer.example.test/?next=https%3A%2F%2Finner.example.test%2Fcb%3Faccess_token%3DNESTED_URL_SENTINEL"}],
        "double_encoded": "https://files.example.test/?authori%257aation=DOUBLE_ENCODED_KEY_SENTINEL",
        "encoded_url": "Redirect target: https%253A%252F%252Fencoded.example.test%252Fcb%253Faccess_token%253DENCODED_URL_SENTINEL",
        "overdepth_url": overdepth_url,
        "query": "%EF%BC%A1uthorization=UNICODE_KEY_SENTINEL&X-AmZ-SiGnAtUrE=MIXED_CASE_KEY_SENTINEL",
        "malformed_url": "http://[::1/?token=MALFORMED_URL_SENTINEL",
        "relative_path": "../reports/monthly%20summary?view=compact",
        "note": "The report is ready for review.",
        "nested_provenance": [{"Event-Origin": "provider_audit"}],
        "%2565vent_origin": "encoded forged origin",
        "%2563ollection%255fmethod": "encoded forged method",
    }
    application = {
        "name": "Calendar",
        "version": "2.4",
        "request_url": "https://app.example.test/open?client_secret=APPLICATION_URL_SENTINEL",
        "header_fields": [{"name": "Authorization", "value": "APPLICATION_HEADER_SENTINEL"}],
        "event_origin": "provider_webhook",
            "%2563ollection%255fmethod": "encoded forged method",
        "details": [{"label": "Redirect", "value": "See https://app.example.test/?token=APPLICATION_URL_SENTINEL"}],
    }
    device_info = {
        "device_type": "desktop",
        "request_url": "https://device.example.test/?access_token=DEVICE_URL_SENTINEL",
        "http_header_fields": [{"name": "Cookie", "value": "DEVICE_HEADER_SENTINEL"}],
        "collection-method": "provider_audit_record",
    }
    response = await client.post(
        "/api/events",
        json=_proxy_payload(
            "phase4b5-proxy-all-fields-0001",
            metadata=metadata,
            application=application,
            device_info=device_info,
        ),
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 201, response.text
    stored = await db.events.find_one({"event_id": "phase4b5-proxy-all-fields-0001"})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    for sentinel in sentinels:
        assert sentinel not in serialized
        assert sentinel not in caplog.text

    assert stored["source"] == "saas_proxy"
    assert stored["action"] == "DOWNLOAD"
    assert stored["metadata"]["event_origin"] == "proxy_observed_action"
    assert stored["metadata"]["collection_method"] == "proxy_observed_action"
    assert stored["metadata"]["path"].startswith("/download/report?")
    assert "view=summary" in stored["metadata"]["path"]
    assert stored["metadata"]["note"] == "The report is ready for review."
    assert stored["metadata"]["relative_path"] == "../reports/monthly%20summary?view=compact"
    assert stored["metadata"]["nested_provenance"] == [{}]
    assert stored["application"]["name"] == "Calendar"
    assert stored["application"]["version"] == "2.4"
    assert stored["application"]["details"][0]["label"] == "Redirect"
    assert not _contains_provenance(stored["application"])
    assert stored["device_info"]["device_type"] == "desktop"
    assert not _contains_provenance(stored["device_info"])


@pytest.mark.asyncio
async def test_endpoint_agent_sanitizes_application_metadata_and_header_provenance(client, db):
    await create_user("phase4b5-agent-user", consent="ALLOWED")
    await create_device(
        "phase4b5-agent-user", device_id="phase4b5-agent-device", token="dev_phase4b5_token"
    )
    payload = [{
        "event_id": "phase4b5-agent-event-0001",
        "event_type": "process.started",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "EXECUTE",
        "application": {
            "name": "Editor",
            "headers": {"event-origin": "proxy_observed_action", "Accept": "text/plain"},
            "request_header_fields": [
                {"name": "collection-method", "value": "provider_audit_record"},
                {"name": "X-Auth-Token", "value": "AGENT_APP_TOKEN_SENTINEL"},
                {"name": "X-Trace-Id", "value": "safe-agent-trace"},
            ],
            "header_list": [
                ["event_origin", "proxy_observed_action"],
                ["Authorization", "AGENT_LIST_TOKEN_SENTINEL"],
                ["X-Request-Id", "safe-list-id"],
            ],
            "list": [{"Collection_Method": "proxy_observed_action", "note": "kept"}],
        },
        "metadata": {
            "ordinary": "retained",
            "nested": [{"Event-Origin": "provider_webhook", "safe": True}],
            "header_fields": [{"name": "event_origin", "value": "provider_audit"}],
        },
    }]
    unauthorized = await client.post("/api/agent/events", json=payload)
    assert unauthorized.status_code == 401

    response = await client.post(
        "/api/agent/events", json=payload, headers=device_headers("dev_phase4b5_token")
    )
    assert response.status_code == 200, response.text
    stored = await db.events.find_one({"event_id": "phase4b5-agent-event-0001"})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    assert "AGENT_APP_TOKEN_SENTINEL" not in serialized
    assert "AGENT_LIST_TOKEN_SENTINEL" not in serialized
    assert stored["source"] == "endpoint_agent"
    assert stored["user_id"] == "phase4b5-agent-user"
    assert stored["metadata"]["ordinary"] == "retained"
    assert stored["metadata"]["nested"][0]["safe"] is True
    assert stored["application"]["name"] == "Editor"
    assert stored["application"]["headers"]["Accept"] == "text/plain"
    assert stored["application"]["request_header_fields"][1]["value"] == "safe-agent-trace"
    assert stored["application"]["header_list"] == [
        ["Authorization", "[REDACTED]"], ["X-Request-Id", "safe-list-id"]
    ]
    assert not _contains_provenance(stored["metadata"])
    assert not _contains_provenance(stored["application"])

    # Endpoint payloads cannot supply the server-derived device_info field.
    forged_device_info = [dict(payload[0], event_id="phase4b5-agent-event-0002", device_info={"name": "forged"})]
    rejected = await client.post(
        "/api/agent/events", json=forged_device_info,
        headers=device_headers("dev_phase4b5_token"),
    )
    assert rejected.status_code == 422
