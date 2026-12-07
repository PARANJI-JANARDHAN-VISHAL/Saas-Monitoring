"""Phase 4B.9 top-level field and over-encoding security regressions."""

from datetime import datetime, timezone
import json
from urllib.parse import quote
from uuid import uuid4

import pytest

from app.api import agent as agent_api
from app.api import events as events_api
from app.services.event_metadata_sanitizer import (
    is_safe_event_id,
    sanitize_event_field,
    sanitize_event_metadata,
)
from app.services.jira_webhook import normalize_jira_webhook_payload
from app.services.slack_webhook import normalize_slack_event_callback
from conftest import create_device, create_user, device_headers


def _proxy_payload(event_id: str, **overrides) -> dict:
    payload = {
        "event_id": event_id,
        "event_type": "saas.activity",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "DOWNLOAD",
        "saas_app": "google_drive",
        "metadata": {"identity_status": "UNVERIFIED"},
    }
    payload.update(overrides)
    return payload


def _overencode(seed: str, layers: int = 3) -> str:
    value = seed
    for _ in range(layers):
        value = quote(value, safe="")
    return value


@pytest.mark.parametrize(
    "key",
    [
        "%252561uthorization",
        "%252561pi%25255Fkey",
        "%252561ccess%255Ftoken",
        "%252563lient%255Fsecret",
        "%252563redential",
        "%252573ignature",
        "%252573ecurity%255Ftoken",
    ],
)
def test_overencoded_sensitive_metadata_keys_are_dropped(key):
    result = sanitize_event_metadata({key: "OVERENCODED_SECRET_SENTINEL"})
    assert result == {}
    assert "OVERENCODED_SECRET_SENTINEL" not in json.dumps(result)


def test_overencoded_provenance_keys_are_dropped_in_metadata_and_header_forms():
    event_origin = _overencode("%65vent%5Forigin")
    collection_method = _overencode("%63ollection%5Fmethod")
    result = sanitize_event_metadata(
        {
            event_origin: "FORGED_ORIGIN_SENTINEL",
            "headers": {
                event_origin: "HEADER_ORIGIN_SENTINEL",
                "Authorization": "Bearer SAFE_HEADER_SENTINEL",
            },
            "header_fields": [
                {"name": collection_method, "value": "HEADER_RECORD_SENTINEL"},
                [event_origin, "HEADER_PAIR_SENTINEL"],
                {"name": "X-Request-Id", "value": "safe-request-id"},
            ],
            "progress%value": "ordinary-percent-preserved",
            "%ZZ_malformed": "malformed-percent-preserved",
        },
        strip_provenance=True,
    )
    serialized = json.dumps(result)
    for sentinel in (
        "FORGED_ORIGIN_SENTINEL",
        "HEADER_ORIGIN_SENTINEL",
        "HEADER_RECORD_SENTINEL",
        "HEADER_PAIR_SENTINEL",
    ):
        assert sentinel not in serialized
    assert result["progress%value"] == "ordinary-percent-preserved"
    assert result["%ZZ_malformed"] == "malformed-percent-preserved"
    assert result["header_fields"] == [{"name": "X-Request-Id", "value": "safe-request-id"}]


def test_field_sanitizer_preserves_benign_values_and_hashes_opaque_inputs():
    assert sanitize_event_field("budget.xlsx", "resource_name") == "budget.xlsx"
    inline = sanitize_event_field(
        "report Authorization: Bearer INLINE_RESOURCE_SECRET", "resource_name"
    )
    assert "INLINE_RESOURCE_SECRET" not in inline
    assert "report" in inline
    path_value = sanitize_event_field(
        "/exports/access_token/PATH_RESOURCE_SECRET", "resource_name"
    )
    assert "PATH_RESOURCE_SECRET" not in path_value
    assert sanitize_event_field("session_012345abcdef", "session_id") == "session_012345abcdef"
    corr_id = str(uuid4())
    assert sanitize_event_field(corr_id, "correlation_id") == corr_id
    assert sanitize_event_field("raw-correlation-secret", "correlation_id").startswith("corr_")
    assert sanitize_event_field("raw-session-secret", "session_id").startswith("session_")
    assert sanitize_event_field("x" * 513, "session_id") is None
    assert sanitize_event_field("x" * 513, "correlation_id") is None


@pytest.mark.asyncio
async def test_proxy_ingestion_sanitizes_top_level_fields_before_persistence(client, db):
    event_id = f"phase4b9-proxy-{uuid4()}"
    sentinels = [
        "RESOURCE_ACCESS_TOKEN_SENTINEL",
        "RESOURCE_PATH_TOKEN_SENTINEL",
        "RESOURCE_ID_API_KEY_SENTINEL",
        "SESSION_ID_SECRET_SENTINEL",
        "CORRELATION_SIGNATURE_SENTINEL",
        "NESTED_APP_TOKEN_SENTINEL",
    ]
    payload = _proxy_payload(
        event_id,
        resource_name=(
            "/exports/access_token/RESOURCE_PATH_TOKEN_SENTINEL"
            "?access_token=RESOURCE_ACCESS_TOKEN_SENTINEL"
        ),
        resource_id="https://files.example.test/item?api_key=RESOURCE_ID_API_KEY_SENTINEL",
        session_id="SESSION_ID_SECRET_SENTINEL",
        correlation_id="CORRELATION_SIGNATURE_SENTINEL",
        application={
            "details": [
                {"redirect_path": "/next?client_secret=NESTED_APP_TOKEN_SENTINEL"}
            ]
        },
    )
    response = await client.post(
        "/api/events", json=payload, headers={"X-Ingestion-Key": "test-ingestion-key"}
    )
    assert response.status_code == 201, response.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    assert not any(sentinel in serialized for sentinel in sentinels)
    assert stored["resource_name"].startswith("/exports/access_token/[REDACTED]?")
    assert stored["resource_id"].startswith("https://files.example.test/item?")
    assert stored["session_id"].startswith("session_")
    assert stored["correlation_id"].startswith("corr_")
    assert stored["source"] == "saas_proxy"
    assert stored["action"] == "DOWNLOAD"
    assert stored["user_id"] is None
    assert stored["metadata"]["identity_status"] == "UNVERIFIED"


@pytest.mark.asyncio
async def test_proxy_persistence_drops_overencoded_credentials_and_provenance(client, db, caplog):
    event_id = f"phase4b9-overencoded-{uuid4()}"
    encoded_names = {
        "authorization": _overencode("%61uthorization"),
        "api_key": _overencode("%61pi%5Fkey"),
        "access_token": _overencode("%61ccess%5Ftoken"),
        "event_origin": _overencode("%65vent%5Forigin"),
        "collection_method": _overencode("%63ollection%5Fmethod"),
    }
    sentinels = {
        name: f"{name.upper()}_OVERENCODED_SENTINEL" for name in encoded_names
    }
    response = await client.post(
        "/api/events",
        json=_proxy_payload(
            event_id,
            metadata={
                encoded_names["authorization"]: sentinels["authorization"],
                encoded_names["api_key"]: sentinels["api_key"],
                encoded_names["access_token"]: sentinels["access_token"],
                encoded_names["event_origin"]: sentinels["event_origin"],
                encoded_names["collection_method"]: sentinels["collection_method"],
                "headers": {
                    encoded_names["authorization"]: sentinels["authorization"],
                    "X-Request-Id": "safe-header-id",
                },
                "header_fields": [
                    {"name": encoded_names["event_origin"], "value": sentinels["event_origin"]},
                    [encoded_names["collection_method"], sentinels["collection_method"]],
                    {"name": "X-Request-Id", "value": "safe-list-id"},
                ],
                "progress%value": "ordinary-percent-preserved",
                "%ZZ_malformed": "malformed-percent-preserved",
            },
        ),
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 201, response.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    for sentinel in sentinels.values():
        assert sentinel not in serialized
        assert sentinel not in caplog.text
    assert stored["metadata"]["event_origin"] == "proxy_observed_action"
    assert stored["metadata"]["collection_method"] == "proxy_observed_action"
    assert stored["metadata"]["progress%value"] == "ordinary-percent-preserved"
    assert stored["metadata"]["%ZZ_malformed"] == "malformed-percent-preserved"
    assert stored["metadata"]["headers"]["X-Request-Id"] == "safe-header-id"
    assert stored["metadata"]["header_fields"] == [
        {"name": "X-Request-Id", "value": "safe-list-id"}
    ]


@pytest.mark.asyncio
async def test_endpoint_agent_sanitizes_top_level_fields_and_preserves_safe_ids(client, db, caplog):
    user_id = "phase4b9-agent-user"
    device_id = "phase4b9-agent-device"
    token = "dev_phase4b9_token"
    await create_user(user_id, consent="ALLOWED")
    await create_device(user_id, device_id=device_id, token=token)
    event_id = f"phase4b9-agent-{uuid4()}"
    correlation_id = str(uuid4())
    response = await client.post(
        "/api/agent/events",
        json=[{
            "event_id": event_id,
            "event_type": "file.download_observed",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": "DOWNLOAD",
            "resource_name": "https://files.example.test/doc?signature=AGENT_SIGNATURE_SENTINEL",
            "resource_id": "/provider/item?token=AGENT_RESOURCE_SENTINEL",
            "correlation_id": correlation_id,
            "metadata": {
                "benign": "retained",
                _overencode("%65vent%5Forigin"): "AGENT_FORGED_ORIGIN_SENTINEL",
                "headers": {
                    _overencode("%63ollection%5Fmethod"): "AGENT_HEADER_METHOD_SENTINEL"
                },
            },
        }],
        headers=device_headers(token),
    )
    assert response.status_code == 200, response.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    assert "AGENT_SIGNATURE_SENTINEL" not in serialized
    assert "AGENT_RESOURCE_SENTINEL" not in serialized
    assert "AGENT_FORGED_ORIGIN_SENTINEL" not in serialized
    assert "AGENT_HEADER_METHOD_SENTINEL" not in serialized
    assert stored["resource_name"].startswith("https://files.example.test/doc?")
    assert stored["correlation_id"] == correlation_id
    assert stored["source"] == "endpoint_agent"
    assert stored["user_id"] == user_id
    assert stored["metadata"]["benign"] == "retained"

    caplog.clear()
    unsafe_id = "phase4b9-refresh-token-AGENT_ID_SENTINEL"
    rejected = await client.post(
        "/api/agent/events",
        json=[{
            "event_id": unsafe_id,
            "event_type": "file.modified",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": "MODIFY",
        }],
        headers=device_headers(token),
    )
    assert rejected.status_code == 200
    assert rejected.json()["rejected"] == [{"index": 0, "reason": "unsafe event identifier"}]
    assert unsafe_id not in caplog.text


@pytest.mark.asyncio
async def test_proxy_exception_and_authentication_logs_exclude_payload_secrets(
    client, monkeypatch, caplog
):
    event_id = f"phase4b9-exception-{uuid4()}"
    secret = "EXCEPTION_CREDENTIAL_SENTINEL"

    async def fail_persistence(_event):
        raise RuntimeError(f"database failure containing {secret}")

    monkeypatch.setattr(events_api, "log_event", fail_persistence)
    response = await client.post(
        "/api/events",
        json=_proxy_payload(event_id, resource_name=f"/path?token={secret}"),
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 500
    assert secret not in response.text
    assert secret not in caplog.text

    caplog.clear()
    auth_secret = "AUTH_HEADER_SENTINEL"
    denied = await client.post(
        "/api/events",
        json=_proxy_payload(f"phase4b9-auth-{uuid4()}"),
        headers={"X-Ingestion-Key": auth_secret},
    )
    assert denied.status_code == 401
    assert auth_secret not in denied.text
    assert auth_secret not in caplog.text

    caplog.clear()
    unsafe_id = "phase4b9-access-token-ID_SENTINEL"
    invalid_id = await client.post(
        "/api/events",
        json=_proxy_payload(unsafe_id),
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert invalid_id.status_code == 400
    assert unsafe_id not in invalid_id.text
    assert unsafe_id not in caplog.text


@pytest.mark.asyncio
async def test_duplicate_event_log_uses_stable_digest_not_raw_event_id(client, caplog):
    event_id = f"phase4b9-duplicate-{uuid4()}"
    headers = {"X-Ingestion-Key": "test-ingestion-key"}
    first = await client.post("/api/events", json=_proxy_payload(event_id), headers=headers)
    second = await client.post("/api/events", json=_proxy_payload(event_id), headers=headers)
    assert first.status_code == 201
    assert second.status_code == 201
    assert second.json()["duplicate"] is True
    assert event_id not in caplog.text
    assert "event-digest:" in caplog.text


@pytest.mark.asyncio
async def test_agent_persistence_exception_log_excludes_exception_and_event_secrets(
    client, db, monkeypatch, caplog
):
    user_id = "phase4b9-error-user"
    device_id = "phase4b9-error-device"
    token = "dev_phase4b9_error_token"
    await create_user(user_id, consent="ALLOWED")
    await create_device(user_id, device_id=device_id, token=token)
    secret = "AGENT_EXCEPTION_TOKEN_SENTINEL"

    async def fail_persistence(_event):
        raise RuntimeError(f"write failed with {secret}")

    monkeypatch.setattr(agent_api, "log_event", fail_persistence)
    response = await client.post(
        "/api/agent/events",
        json=[{
            "event_id": f"phase4b9-agent-error-{uuid4()}",
            "event_type": "file.modified",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": "MODIFY",
            "resource_name": f"/exports?access_token={secret}",
            "correlation_id": secret,
        }],
        headers=device_headers(token),
    )
    assert response.status_code == 200
    assert response.json()["rejected"] == [{"index": 0, "reason": "persistence failure"}]
    assert secret not in response.text
    assert secret not in caplog.text


@pytest.mark.parametrize(
    "event_id",
    [
        "phase4b9-access-token-SENTINEL",
        "https://example.test/?token=SENTINEL",
        "phase%252561uthorization",
        "Bearer SECRET_VALUE",
    ],
)
def test_event_ids_that_are_unsafe_to_log_are_rejected(event_id):
    assert not is_safe_event_id(event_id)


@pytest.mark.asyncio
async def test_signed_provider_webhook_normalizers_sanitize_provider_resource_names():
    slack = await normalize_slack_event_callback({
        "type": "event_callback",
        "event_id": "EvPhase4B9Resource",
        "event_time": 1_765_000_123,
        "team_id": "T_PHASE4B9",
        "event": {
            "type": "file_shared",
            "event_ts": "1765000123.000100",
            "file": {
                "id": "F_PHASE4B9",
                "name": "https://files.example.test/report?access_token=SLACK_FILE_SENTINEL",
            },
        },
    })
    jira = await normalize_jira_webhook_payload(
        {
            "webhookEvent": "attachment_created",
            "timestamp": 1_765_000_123_000,
            "attachment": {
                "id": "ATT_PHASE4B9",
                "filename": "/exports/report?signature=JIRA_FILE_SENTINEL",
            },
            "issue": {"key": "SEC-49"},
        },
        event_timestamp=datetime.now(timezone.utc),
    )
    assert slack is not None and jira is not None
    assert "SLACK_FILE_SENTINEL" not in (slack.resource_name or "")
    assert "JIRA_FILE_SENTINEL" not in (jira.resource_name or "")
    assert slack.resource_name.startswith("https://files.example.test/report?")
    assert jira.resource_name.startswith("/exports/report?")
    assert slack.event_id == "slack_EvPhase4B9Resource"
