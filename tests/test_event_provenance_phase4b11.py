"""Phase 4B.11 regression tests:
- H-1: Cloud activity metadata sanitization through persist_cloud_activity -> db.events.
- M-1: Over-encoded header-record structural keys & raw header strings in sanitize_event_metadata.
- M-2: Auto-risk exception logging redaction (events.py, webhooks.py, risk_pipeline.py).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import time
from unittest.mock import AsyncMock, patch

import pytest

from app.models.cloud_activity import CloudActivityEvent, CollectionMethod
from app.models.event import ActionEnum
from app.services.cloud_activity import persist_cloud_activity, provider_event_identifier
from app.services.event_metadata_sanitizer import sanitize_event_metadata
from app.services.provider_identity import account_namespace
from app.services.risk_pipeline import evaluate_persisted_endpoint_event
from app.services.token_validator import IdentityValidationStatus, generate_identity_proof


# ---------------------------------------------------------------------------
# H-1: Cloud activity metadata sanitization through real persistence
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h1_persist_cloud_activity_sanitizes_metadata_and_preserves_provenance_and_id(db):
    ns = account_namespace("google_drive", "user:phase4b11-h1")
    now = datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc)
    ev = CloudActivityEvent(
        provider="google_drive",
        account_namespace=ns,
        provider_event_id="gdrive-ev-4b11-1",
        event_type="google_drive.file_modified",
        action=ActionEnum.MODIFY,
        source="provider_api",
        resource_id="file-4b11-1",
        occurred_at=now,
        collection_method=CollectionMethod.PROVIDER_ACTIVITY,
        metadata={
            "%61uthorization": "Bearer SENTINEL_CLOUD_1LAYER",
            "%252561uthorization": "Bearer SENTINEL_CLOUD_3LAYER",
            "file_url": "https://alice:SENTINEL_URL_PASS@drive.example.com/a?access_token=SENTINEL_TOK#frag=SENTINEL_FRAG",
            "%252565vent_origin": "provider_audit",
            "event_origin": "provider_audit",
            "collection_method": "provider_audit_record",
            "folder_name": "Finance_Q4",
            "item_count": 3,
        },
    )
    expected_id = provider_event_identifier(ev)

    ok = await persist_cloud_activity(ev)
    assert ok is True

    stored = await db.events.find_one({"event_id": expected_id})
    assert stored is not None
    assert stored["event_id"] == expected_id
    assert stored["source"] == "provider_api"

    meta = stored["metadata"]
    serialized = json.dumps(stored, default=str)
    for sentinel in (
        "SENTINEL_CLOUD_1LAYER",
        "SENTINEL_CLOUD_3LAYER",
        "SENTINEL_URL_PASS",
        "SENTINEL_TOK",
        "SENTINEL_FRAG",
    ):
        assert sentinel not in serialized

    assert "%252561uthorization" not in meta
    assert "%252565vent_origin" not in meta
    assert meta.get("%61uthorization") == "[REDACTED]"
    assert "drive.example.com/a" in meta["file_url"]
    assert meta["folder_name"] == "Finance_Q4"
    assert meta["item_count"] == 3
    # Trusted server provenance cannot be overwritten by caller metadata
    assert meta["event_origin"] == "provider_activity"
    assert meta["collection_method"] == "provider_activity"
    assert meta["identity_verified"] is False
    assert meta["identity_status"] == "UNVERIFIED"


# ---------------------------------------------------------------------------
# M-1: Over-encoded header-record structural keys & raw header strings
# ---------------------------------------------------------------------------


def test_m1_header_records_and_raw_header_strings_fail_closed():
    payload = {
        "headers": [
            {"%25256eame": "Authorization", "value": "Bearer SENTINEL_3X_NAME_KEY"},
            {"name": "%252561uthorization", "value": "Bearer SENTINEL_3X_AUTH_VAL"},
            {"name": "%2561pi_key", "value": "SENTINEL_2X_APIKEY"},
            {"name": "Accept", "value": "application/json"},
            "Authorization: Bearer SENTINEL_RAW_BEARER",
            "Cookie: session=SENTINEL_RAW_COOKIE",
            "X-Api-Key: SENTINEL_RAW_APIKEY",
            "%252561uthorization: Bearer SENTINEL_RAW_3X_HDR",
            "%252565vent_origin: provider_audit",
            "Bearer SENTINEL_BARE_BEARER_TOKEN",
            "Content-Type: application/json",
            "X-Custom-%ZZ: benign-malformed",
        ],
        "request_headers": {
            "%25256eame": "X-Auth-Token",
            "value": "Bearer SENTINEL_DIRECT_ORPHAN_VALUE",
        },
        "nested": {
            "upstream_headers": "Authorization: Bearer SENTINEL_NESTED_RAW_HDR",
        },
    }

    sanitized = sanitize_event_metadata(payload, strip_provenance=True)
    serialized = json.dumps(sanitized, default=str)

    for sentinel in (
        "SENTINEL_3X_NAME_KEY",
        "SENTINEL_3X_AUTH_VAL",
        "SENTINEL_2X_APIKEY",
        "SENTINEL_RAW_BEARER",
        "SENTINEL_RAW_COOKIE",
        "SENTINEL_RAW_APIKEY",
        "SENTINEL_RAW_3X_HDR",
        "SENTINEL_BARE_BEARER_TOKEN",
        "SENTINEL_DIRECT_ORPHAN_VALUE",
        "SENTINEL_NESTED_RAW_HDR",
    ):
        assert sentinel not in serialized

    # Direct mapping with over-encoded structural key must fail closed without orphan value
    assert sanitized["request_headers"] == {}
    # Harmless headers and benign malformed percent sequences remain usable
    assert {"name": "Accept", "value": "application/json"} in sanitized["headers"]
    assert "Content-Type: application/json" in sanitized["headers"]
    assert "X-Custom-%ZZ: benign-malformed" in sanitized["headers"]
    assert "Authorization: [REDACTED]" in sanitized["headers"]
    assert "Cookie: [REDACTED]" in sanitized["headers"]
    assert "X-Api-Key: [REDACTED]" in sanitized["headers"]
    assert sanitized["nested"]["upstream_headers"] == "Authorization: [REDACTED]"


@pytest.mark.asyncio
async def test_m1_header_bypasses_blocked_end_to_end_via_events_api(client, db):
    event_id = "evt-4b11-hdr-e2e-001"
    resp = await client.post(
        "/api/events",
        headers={"X-Ingestion-Key": "test-ingestion-key"},
        json={
            "event_id": event_id,
            "event_type": "saas.activity",
            "saas_app": "google_drive",
            "action": "ACCESS",
            "resource_id": "file-hdr-e2e",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {
                "headers": [
                    {"%25256eame": "Authorization", "value": "Bearer SENTINEL_E2E_OVERENC"},
                    "Authorization: Bearer SENTINEL_E2E_RAWSTR",
                    "User-Agent: TestAgent/2.0",
                ]
            },
        },
    )
    assert resp.status_code == 201, resp.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    assert "SENTINEL_E2E_OVERENC" not in serialized
    assert "SENTINEL_E2E_RAWSTR" not in serialized
    assert "User-Agent: TestAgent/2.0" in stored["metadata"]["headers"]


# ---------------------------------------------------------------------------
# M-2: Auto-risk exception logging redaction (captured logs)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m2_proxy_auto_risk_exception_logs_digest_and_class_without_secrets(client, db, caplog):
    from conftest import create_user

    await create_user("risk-proxy-user", role="USER")
    raw_event_id = "evt-4b11-proxy-risk-case-99"
    expected_digest = hashlib.sha256(raw_event_id.encode("utf-8")).hexdigest()[:12]
    proof = generate_identity_proof(
        status=IdentityValidationStatus.VERIFIED.value,
        user_id="risk-proxy-user",
        session_id="session_0123456789ab",
        provider="google_drive",
        event_id=raw_event_id,
    )

    sentinel_exc = RuntimeError(
        "mongodb+srv://admin:SENTINEL_PROXY_MONGO_PASS@cluster.internal/db failed for " + raw_event_id
    )
    with caplog.at_level(logging.WARNING), \
         patch("app.services.risk_pipeline.evaluate_persisted_endpoint_event", new_callable=AsyncMock, side_effect=sentinel_exc):
        resp = await client.post(
            "/api/events",
            headers={"X-Ingestion-Key": "test-ingestion-key"},
            json={
                "event_id": raw_event_id,
                "event_type": "saas.activity",
                "user_id": "risk-proxy-user",
                "session_id": "session_0123456789ab",
                "saas_app": "google_drive",
                "action": "DOWNLOAD",
                "resource_id": "file-risk-1",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "metadata": {
                    "identity_status": "VERIFIED",
                    "identity_verified": True,
                    "identity_proof": proof,
                },
            },
        )

    assert resp.status_code == 201, resp.text
    log_text = caplog.text
    assert "SENTINEL_PROXY_MONGO_PASS" not in log_text
    assert raw_event_id not in log_text
    assert expected_digest in log_text
    assert "RuntimeError" in log_text
    assert "proxy event digest" in log_text


@pytest.mark.asyncio
async def test_m2_jira_webhook_auto_risk_exception_logs_digest_and_class_without_secrets(client, db, monkeypatch, caplog):
    from conftest import create_user

    await create_user("jira-risk-user", role="USER")
    await db.users.update_one({"user_id": "jira-risk-user"}, {"$set": {"jira_account_id": "jira-acct-4b11"}})
    secret = "jira-test-webhook-secret-4b11"
    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", secret)

    payload_obj = {
        "webhookEvent": "jira:issue_updated",
        "timestamp": int(time.time() * 1000),
        "user": {"accountId": "jira-acct-4b11"},
        "issue": {
            "id": "99411",
            "key": "SEC-411",
            "fields": {"summary": "Test issue", "project": {"key": "SEC"}},
        },
    }
    raw_body = json.dumps(payload_obj).encode("utf-8")
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()

    sentinel_exc = RuntimeError("mongodb+srv://jira:SENTINEL_JIRA_MONGO_PASS@db.local/prod")
    with caplog.at_level(logging.WARNING), \
         patch("app.services.risk_pipeline.evaluate_persisted_endpoint_event", new_callable=AsyncMock, side_effect=sentinel_exc):
        resp = await client.post(
            "/api/webhooks/jira",
            content=raw_body,
            headers={
                "Content-Type": "application/json",
                "X-Hub-Signature": sig,
                "X-Forwarded-Proto": "https",
            },
        )

    assert resp.status_code == 200, resp.text
    raw_event_id = resp.json()["event_id"]
    expected_digest = hashlib.sha256(raw_event_id.encode("utf-8")).hexdigest()[:12]

    log_text = caplog.text
    assert "SENTINEL_JIRA_MONGO_PASS" not in log_text
    assert raw_event_id not in log_text
    assert expected_digest in log_text
    assert "RuntimeError" in log_text
    assert "Jira webhook event digest" in log_text


@pytest.mark.asyncio
async def test_m2_risk_pipeline_internal_exception_logs_digest_and_class_without_secrets(db, caplog):
    raw_event_id = "evt-4b11-internal-risk-rawid-77"
    expected_digest = hashlib.sha256(raw_event_id.encode("utf-8")).hexdigest()[:12]
    sentinel_exc = RuntimeError("mongodb://root:SENTINEL_PIPELINE_SECRET@host:27017/saas")

    with caplog.at_level(logging.ERROR), \
         patch("app.services.risk_pipeline.analyze_behavior", new_callable=AsyncMock, side_effect=sentinel_exc):
        await evaluate_persisted_endpoint_event(
            db,
            {
                "event_id": raw_event_id,
                "user_id": "u-risk-1",
                "source": "endpoint_agent",
                "timestamp": datetime.now(timezone.utc),
            },
        )

    log_text = caplog.text
    assert "SENTINEL_PIPELINE_SECRET" not in log_text
    assert raw_event_id not in log_text
    assert expected_digest in log_text
    assert "RuntimeError" in log_text
    assert "source=endpoint_agent" in log_text
