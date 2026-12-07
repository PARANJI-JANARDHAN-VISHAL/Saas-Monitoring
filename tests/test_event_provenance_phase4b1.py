"""Phase 4B.1 provenance integrity and credential-redaction regressions."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from urllib.parse import parse_qs, urlencode, urlparse

import pytest
from mitmproxy.test import tflow

from app.models.cloud_activity import (
    COLLECTION_EVENT_ORIGIN,
    COLLECTION_SOURCE,
    CloudActivityEvent,
    CollectionMethod,
    EventOrigin,
)
from app.models.event import ActionEnum
from app.proxy.event_mapper import EventMapper
from app.proxy.monitor import APIMonitorProxy
from app.services.inline_enforcement import InlineEnforcementEngine
from app.services.jira_webhook import normalize_jira_webhook_payload
from app.services.token_validator import SaaSTokenValidator


def test_canonical_collection_methods_cover_all_origins_and_graph_polling_compatibility():
    assert {origin.value for origin in EventOrigin} == {
        "provider_audit",
        "provider_activity",
        "delta_metadata_state_change",
        "provider_webhook",
        "app_mediated_action",
        "proxy_observed_action",
    }
    assert set(COLLECTION_EVENT_ORIGIN) == set(CollectionMethod)
    assert set(COLLECTION_SOURCE) == set(CollectionMethod)
    assert COLLECTION_EVENT_ORIGIN[CollectionMethod.DELTA_POLLING] is EventOrigin.DELTA_METADATA_STATE_CHANGE
    assert COLLECTION_EVENT_ORIGIN[CollectionMethod.DELTA_STATE_CHANGE] is EventOrigin.DELTA_METADATA_STATE_CHANGE
    assert CollectionMethod.DELTA_STATE_CHANGE.value == "delta_state_change"
    assert CollectionMethod.DELTA_POLLING.value == "delta_polling"


def test_cloud_activity_caller_cannot_override_event_provenance():
    now = datetime.now(timezone.utc)
    event = CloudActivityEvent(
        provider="google_drive",
        account_namespace="sha256:" + "a" * 64,
        provider_event_id="phase4b1-provenance-override",
        event_type="google_drive.file_modified",
        action=ActionEnum.MODIFY,
        source="provider_api",
        resource_id="file-123",
        occurred_at=now,
        collection_method=CollectionMethod.DELTA_POLLING,
        metadata={
            "event_origin": "provider_audit",
            "collection_method": "webhook_notification",
        },
    )
    from app.services.cloud_activity import to_event_model

    mapped = to_event_model(event)
    assert mapped.metadata["event_origin"] == "delta_metadata_state_change"
    assert mapped.metadata["collection_method"] == "delta_polling"


def _proxy_payload(event_id: str, **overrides) -> dict:
    payload = {
        "event_id": event_id,
        "event_type": "saas.activity",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "DOWNLOAD",
        "saas_app": "google_drive",
        "resource_id": "phase4b1-file-123",
        "metadata": {"bytes": 128},
    }
    payload.update(overrides)
    return payload


@pytest.mark.asyncio
async def test_authenticated_proxy_ingestion_overwrites_forged_provenance_and_preserves_source_action(client, db):
    payload = _proxy_payload(
        "phase4b1-proxy-forged-origin",
        source="provider_audit",
        metadata={
            "event_origin": "provider_audit",
            "collection_method": "webhook_notification",
            "headers": {"X-Amz-Signature": "CALLER_HEADER_SENTINEL"},
            "bytes": 128,
        },
    )
    response = await client.post(
        "/api/events",
        json=payload,
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 201, response.text

    stored = await db.events.find_one({"event_id": payload["event_id"]})
    assert stored["source"] == "saas_proxy"
    assert stored["action"] == "DOWNLOAD"
    assert stored["metadata"]["event_origin"] == "proxy_observed_action"
    assert stored["metadata"]["collection_method"] == "proxy_observed_action"
    assert stored["metadata"]["headers"]["X-Amz-Signature"] == "[REDACTED]"
    assert "CALLER_HEADER_SENTINEL" not in json.dumps(stored, default=str)


@pytest.mark.asyncio
async def test_proxy_ingestion_rejects_invalid_authentication(client, db):
    payload = _proxy_payload("phase4b1-proxy-invalid-auth")
    response = await client.post(
        "/api/events",
        json=payload,
        headers={"X-Ingestion-Key": "invalid-phase4b1-key"},
    )
    assert response.status_code == 401
    assert await db.events.find_one({"event_id": payload["event_id"]}) is None


@pytest.mark.asyncio
async def test_blocked_proxy_request_persists_proxy_provenance_and_redacts_query_secrets(client, db, caplog):
    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()
    SaaSTokenValidator.clear_trusted_keys()

    flow = tflow.tflow()
    flow.request.method = "DELETE"
    flow.request.url = (
        "https://graph.microsoft.com/v1.0/me/drive/items/phase4b1-blocked"
        "?X-Amz-Signature=BLOCK_SIG_SENTINEL&access_token=BLOCK_TOKEN_SENTINEL&view=metadata"
    )
    parsed = urlparse(flow.request.url)
    flow.request.host = parsed.hostname or ""
    flow.request.path = parsed.path + "?" + parsed.query
    flow.request.scheme = parsed.scheme
    flow.request.port = parsed.port or 443
    flow.request.headers.clear()
    flow.request.headers["Authorization"] = "Bearer invalid.phase4b1.token"
    flow.request.headers["Host"] = flow.request.host
    flow.client_conn.peername = ("127.0.0.1", 54321)
    flow.response = None

    sent = []
    proxy = APIMonitorProxy()

    async def persist_through_ingestion_api(event_data):
        sent.append(event_data)
        response = await client.post(
            "/api/events",
            json=event_data,
            headers={"X-Ingestion-Key": "test-ingestion-key"},
        )
        assert response.status_code == 201, response.text

    proxy.send_event = persist_through_ingestion_api
    await proxy.request(flow)
    await proxy.response(flow)

    assert flow.response is not None and flow.response.status_code == 403
    assert len(sent) == 1
    stored = await db.events.find_one({"event_id": sent[0]["event_id"]})
    assert stored is not None
    assert stored["source"] == "saas_proxy"
    assert stored["action"] == "DELETE"
    assert stored["metadata"]["blocked_before_upstream"] is True
    assert stored["metadata"]["event_origin"] == "proxy_observed_action"
    assert stored["metadata"]["collection_method"] == "proxy_observed_action"
    assert stored["metadata"]["path"] == parsed.path
    serialized = json.dumps(stored, default=str)
    assert "BLOCK_SIG_SENTINEL" not in serialized
    assert "BLOCK_TOKEN_SENTINEL" not in serialized
    assert "invalid.phase4b1.token" not in serialized
    assert "BLOCK_SIG_SENTINEL" not in caplog.text
    assert "BLOCK_TOKEN_SENTINEL" not in caplog.text
    assert "invalid.phase4b1.token" not in caplog.text
    assert stored["metadata"]["query"] == (
        "X-Amz-Signature=%5BREDACTED%5D&access_token=%5BREDACTED%5D&view=metadata"
    )


def test_proxy_credential_redaction_normalizes_header_and_query_names():
    headers = {
        "Authorization": "Bearer AUTH_SENTINEL",
        "X-Auth": "AUTH_ONLY_SENTINEL",
        "X_AUTH_Token": "AUTH_TOKEN_SENTINEL",
        "X-Amz-Security-Token": "AWS_SESSION_SENTINEL",
        "X-Amz-Credential": "AWS_CREDENTIAL_SENTINEL",
        "X-Trace-Id": "trace-123",
    }
    sanitized_headers = EventMapper.sanitize_headers(headers)
    for key in ("Authorization", "X-Auth", "X_AUTH_Token", "X-Amz-Security-Token", "X-Amz-Credential"):
        assert sanitized_headers[key] == "[REDACTED]"
    assert sanitized_headers["X-Trace-Id"] == "trace-123"

    url = (
        "https://www.googleapis.com/drive/v3/files/file-123?"
        "access_token=ACCESS_SENTINEL&refresh_token=REFRESH_SENTINEL&"
        "api_key=API_SENTINEL&X-Amz-Signature=SIGNATURE_SENTINEL&"
        "X-Amz-Credential=CREDENTIAL_SENTINEL&X-Amz-Security-Token=QUERY_AWS_TOKEN&view=metadata"
    )
    event = EventMapper.create_event_from_request(
        method="GET",
        url=url,
        headers=headers,
        status_code=200,
        response_size=32,
    )
    serialized = json.dumps(event.model_dump(), default=str)
    for sentinel in (
        "AUTH_SENTINEL",
        "AUTH_ONLY_SENTINEL",
        "AUTH_TOKEN_SENTINEL",
        "AWS_SESSION_SENTINEL",
        "AWS_CREDENTIAL_SENTINEL",
        "ACCESS_SENTINEL",
        "REFRESH_SENTINEL",
        "API_SENTINEL",
        "SIGNATURE_SENTINEL",
        "CREDENTIAL_SENTINEL",
        "QUERY_AWS_TOKEN",
    ):
        assert sentinel not in serialized
    safe_query = parse_qs(event.metadata["query"])
    assert safe_query["X-Amz-Signature"] == ["[REDACTED]"]
    assert safe_query["X-Amz-Credential"] == ["[REDACTED]"]
    assert safe_query["X-Amz-Security-Token"] == ["[REDACTED]"]
    assert safe_query["view"] == ["metadata"]

    nested = EventMapper.sanitize_query(urlencode({
        "SourceUrl": "https://tenant.sharepoint.com/personal/alice/Documents/file.xlsx"
        "?X-Amz-Signature=NESTED_SIGNATURE_SENTINEL"
    }))
    assert "NESTED_SIGNATURE_SENTINEL" not in nested
    assert "/personal/alice/" not in nested


@pytest.mark.asyncio
async def test_jira_webhook_normalizer_assigns_server_provenance_and_ignores_payload_metadata(db):
    now = datetime.now(timezone.utc)
    payload = {
        "webhookEvent": "jira:issue_updated",
        "timestamp": int(now.timestamp() * 1000),
        "metadata": {
            "event_origin": "proxy_observed_action",
            "collection_method": "proxy_observed_action",
        },
        "issue": {"id": "phase4b1-issue", "key": "SEC-41", "fields": {"project": {"key": "SEC"}}},
    }
    event = await normalize_jira_webhook_payload(payload, event_timestamp=now, db=db)
    assert event is not None
    assert event.source == "provider_webhook"
    assert event.action.value == "MODIFY"
    assert event.user_id is None
    assert event.metadata["identity_status"] == "UNVERIFIED"
    assert event.metadata["event_origin"] == "provider_webhook"
    assert event.metadata["collection_method"] == "webhook_notification"
