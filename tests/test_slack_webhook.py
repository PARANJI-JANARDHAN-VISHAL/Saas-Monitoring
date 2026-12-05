"""Focused tests for inbound Slack Events API webhook verification, normalization, and Live Activity retrieval."""

from __future__ import annotations

import json
import logging
import time
import uuid

import pytest

from app.services.slack_webhook import (
    compute_slack_signature,
    verify_slack_signature,
)

TEST_SIGNING_SECRET = "test_slack_signing_secret_0123456789abcdef"
DIAGNOSTIC_PREFIX = "slack_webhook_diagnostic "


def _diagnostic_entries(caplog) -> list[dict]:
    entries = []
    for record in caplog.records:
        message = record.getMessage()
        if record.name == "app.api.webhooks" and message.startswith(DIAGNOSTIC_PREFIX):
            entries.append(json.loads(message[len(DIAGNOSTIC_PREFIX):]))
    return entries


def test_slack_diagnostic_fields_are_allowlisted_sanitized_and_bounded(caplog):
    """Structured diagnostics omit unknown fields and sanitize bounded values."""
    from app.api import webhooks

    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    value = "A\nB☃/C " + ("Z" * 180)
    webhooks._log_slack_diagnostic(
        logging.INFO,
        stage="test_stage",
        correlation_id="a" * 32,
        event_id=value,
        raw_payload="raw_payload_sentinel",
        filename="private_filename_sentinel",
        signature="signature_sentinel",
        token="token_sentinel",
        cookie="cookie_sentinel",
        authorization="authorization_sentinel",
        unexpected_field="unexpected_sentinel",
    )

    entries = _diagnostic_entries(caplog)
    assert len(entries) == 1
    entry = entries[0]
    assert set(entry) == {"component", "stage", "correlation_id", "event_id"}
    assert entry["event_id"] == "ABC" + ("Z" * 125)
    assert len(entry["event_id"]) == 128
    assert entry["event_id"].isascii()
    assert all(char.isalnum() or char in "._:-" for char in entry["event_id"])
    assert webhooks._safe_slack_diagnostic_value("X" * 200, max_length=96) == "X" * 96
    assert webhooks._safe_slack_diagnostic_value("X" * 200, max_length=64) == "X" * 64

    diagnostic_text = "\n".join(record.getMessage() for record in caplog.records)
    for forbidden in (
        "raw_payload_sentinel",
        "private_filename_sentinel",
        "signature_sentinel",
        "token_sentinel",
        "cookie_sentinel",
        "authorization_sentinel",
        "unexpected_sentinel",
    ):
        assert forbidden not in diagnostic_text


@pytest.mark.asyncio
async def test_slack_webhook_correlation_ids_are_request_scoped(client, monkeypatch, caplog):
    """Each request gets one UUID shared by its diagnostics, distinct from other requests."""
    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)
    request_ids = []

    for challenge in ("first_challenge", "second_challenge"):
        caplog.clear()
        payload = {"type": "url_verification", "challenge": challenge}
        raw, headers = _signed_headers(payload)
        response = await client.post("/api/webhooks/slack", content=raw, headers=headers)

        assert response.status_code == 200
        assert response.json() == {"challenge": challenge}
        entries = _diagnostic_entries(caplog)
        assert {entry["stage"] for entry in entries} >= {
            "request_received",
            "signature_verification_passed",
            "url_verification_handled",
        }
        correlation_ids = {entry["correlation_id"] for entry in entries}
        assert len(correlation_ids) == 1
        correlation_id = correlation_ids.pop()
        assert uuid.UUID(hex=correlation_id).version == 4
        request_ids.append(correlation_id)

    assert request_ids[0] != request_ids[1]


@pytest.mark.asyncio
async def test_slack_webhook_bounds_event_diagnostic_values(client, monkeypatch, caplog):
    """Event identifiers and type names use their route-specific diagnostic limits."""
    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)
    payload = {
        "type": "event_callback",
        "event_id": "E" * 200,
        "event": {"type": "x" * 100},
    }
    raw, headers = _signed_headers(payload)

    response = await client.post("/api/webhooks/slack", content=raw, headers=headers)

    assert response.status_code == 200
    assert response.json() == {"status": "ignored", "reason": "unsupported_event_type"}
    entries = _diagnostic_entries(caplog)
    callback_entry = next(entry for entry in entries if entry["stage"] == "event_callback_received")
    type_entry = next(entry for entry in entries if entry["stage"] == "event_type_identified")
    assert callback_entry["slack_event_id"] == "E" * 96
    assert len(type_entry["event_type"]) == 64
    assert type_entry["event_type"] == "x" * 64


def _signed_headers(payload: dict, secret: str = TEST_SIGNING_SECRET, ts: int | None = None) -> tuple[bytes, dict]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    timestamp = str(int(time.time()) if ts is None else ts)
    sig = compute_slack_signature(secret, timestamp, raw)
    return raw, {
        "Content-Type": "application/json",
        "X-Slack-Request-Timestamp": timestamp,
        "X-Slack-Signature": sig,
    }


def test_verify_slack_signature_valid_invalid_and_stale():
    """Unit test Slack HMAC-SHA256 v0 signature and replay window enforcement."""
    now = 1_765_000_000
    body = b'{"type":"event_callback","event_id":"EvUNIT1"}'
    ts = str(now - 10)
    valid_sig = compute_slack_signature(TEST_SIGNING_SECRET, ts, body)

    ok, reason = verify_slack_signature(
        raw_body=body,
        timestamp_header=ts,
        signature_header=valid_sig,
        signing_secret=TEST_SIGNING_SECRET,
        now_epoch=now,
    )
    assert ok is True
    assert reason == "ok"

    # Invalid signature
    ok_bad, reason_bad = verify_slack_signature(
        raw_body=body,
        timestamp_header=ts,
        signature_header="v0=deadbeef",
        signing_secret=TEST_SIGNING_SECRET,
        now_epoch=now,
    )
    assert ok_bad is False
    assert reason_bad == "invalid_signature"

    # Stale timestamp (>300s old)
    stale_ts = str(now - 360)
    stale_sig = compute_slack_signature(TEST_SIGNING_SECRET, stale_ts, body)
    ok_stale, reason_stale = verify_slack_signature(
        raw_body=body,
        timestamp_header=stale_ts,
        signature_header=stale_sig,
        signing_secret=TEST_SIGNING_SECRET,
        now_epoch=now,
    )
    assert ok_stale is False
    assert reason_stale == "stale_timestamp"

    # Missing secret
    ok_unconf, reason_unconf = verify_slack_signature(
        raw_body=body,
        timestamp_header=ts,
        signature_header=valid_sig,
        signing_secret="",
        now_epoch=now,
    )
    assert ok_unconf is False
    assert reason_unconf == "signing_secret_not_configured"


@pytest.mark.asyncio
async def test_slack_webhook_url_verification_challenge(client, monkeypatch, caplog):
    """Valid signed url_verification returns challenge; invalid signature is rejected with 401."""
    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)

    payload = {
        "token": "deprecated-verification-token",
        "challenge": "3eZbrw1aBm2rZgRNFdxV2595E9CY3gmdALWMmHkvFXO7tYXAYM8P",
        "type": "url_verification",
    }
    raw, headers = _signed_headers(payload)
    resp = await client.post("/api/webhooks/slack", content=raw, headers=headers)
    assert resp.status_code == 200
    assert resp.json() == {"challenge": payload["challenge"]}
    assert any(entry["stage"] == "request_received" for entry in _diagnostic_entries(caplog))
    assert any(entry["stage"] == "signature_verification_passed" for entry in _diagnostic_entries(caplog))
    assert any(entry["stage"] == "url_verification_handled" for entry in _diagnostic_entries(caplog))

    # Tampered signature must be rejected with HTTP 401 and logged at WARNING
    caplog.clear()
    bad_headers = {**headers, "X-Slack-Signature": "v0=0000000000000000"}
    bad_resp = await client.post("/api/webhooks/slack", content=raw, headers=bad_headers)
    assert bad_resp.status_code == 401
    bad_records = [
        r for r in caplog.records
        if r.name == "app.api.webhooks" and "signature_verification_failed" in r.getMessage()
    ]
    assert len(bad_records) == 1
    assert bad_records[0].levelno == logging.WARNING
    assert json.loads(bad_records[0].getMessage()[len(DIAGNOSTIC_PREFIX):])["reason_code"] == "invalid_signature"

    # Missing signature headers must still be rejected with HTTP 401, classified at INFO
    caplog.clear()
    unsigned_resp = await client.post("/api/webhooks/slack", content=raw)
    assert unsigned_resp.status_code == 401
    unsigned_records = [
        r for r in caplog.records
        if r.name == "app.api.webhooks" and "unsigned_request_rejected" in r.getMessage()
    ]
    assert len(unsigned_records) == 1
    assert unsigned_records[0].levelno == logging.INFO
    unsigned_entry = json.loads(unsigned_records[0].getMessage()[len(DIAGNOSTIC_PREFIX):])
    assert unsigned_entry["outcome"] == "rejected"
    assert unsigned_entry["reason_code"] == "missing_signature_headers"
    assert not any(r.levelno >= logging.WARNING for r in caplog.records if r.name == "app.api.webhooks")
    diagnostic_text = "\n".join(record.getMessage() for record in caplog.records)
    assert payload["challenge"] not in diagnostic_text
    assert headers["X-Slack-Signature"] not in diagnostic_text


@pytest.mark.asyncio
async def test_slack_webhook_rejects_missing_config_and_stale_timestamp(client, monkeypatch, caplog):
    """Unconfigured secret returns 503; stale replay timestamp returns 401."""
    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    payload = {"type": "event_callback", "event_id": "EvSTALE1", "event": {"type": "file_shared"}}

    monkeypatch.setenv("SLACK_SIGNING_SECRET", "")
    raw, headers = _signed_headers(payload)
    unconf = await client.post("/api/webhooks/slack", content=raw, headers=headers)
    assert unconf.status_code == 503

    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)
    stale_ts = int(time.time()) - 600
    raw_stale, headers_stale = _signed_headers(payload, ts=stale_ts)
    stale = await client.post("/api/webhooks/slack", content=raw_stale, headers=headers_stale)
    assert stale.status_code == 401
    assert any(
        entry["stage"] == "signature_verification_failed"
        and entry["reason_code"] == "stale_timestamp"
        for entry in _diagnostic_entries(caplog)
    )


@pytest.mark.asyncio
async def test_slack_webhook_event_callback_dedupe_sanitization_and_live_activity(client, db, monkeypatch, caplog):
    """Valid Slack file_shared callback normalizes cleanly, sanitizes secrets, deduplicates, and appears in Live Activity."""
    from conftest import create_user, login

    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)
    await create_user("slack-soc-admin", role="ADMIN")
    # Create an unrelated user with matching email/display_name to prove we NEVER infer identity from them
    await create_user("alice-unmapped", email="alice@example.com", role="USER")

    event_epoch = 1_765_000_123
    payload = {
        "token": "xoxb-never-persist-this-token",
        "team_id": "T01TEAM123",
        "api_app_id": "A01APP456",
        "type": "event_callback",
        "event_id": "Ev01SHARE999",
        "event_time": event_epoch,
        "authorizations": [{"enterprise_id": None, "team_id": "T01TEAM123", "user_id": "U99BOT"}],
        "event": {
            "type": "file_shared",
            "file_id": "F09PAYROLL",
            "user_id": "U01ALICE",
            "channel_id": "C01FINANCE",
            "event_ts": f"{event_epoch}.000100",
            "text": "Confidential salary spreadsheet body that must NEVER be stored",
            "email": "alice@example.com",
            "display_name": "alice-unmapped",
            "file": {
                "id": "F09PAYROLL",
                "name": "Q4_Payroll_Summary.xlsx",
                "filetype": "xlsx",
                "mimetype": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "is_public": True,
                "is_external": False,
            },
        },
    }

    raw, headers = _signed_headers(payload)
    privacy_headers = {
        **headers,
        "Cookie": "session_cookie_sentinel_must_not_be_logged",
        "Authorization": "Bearer authorization_sentinel_must_not_be_logged",
    }
    first = await client.post("/api/webhooks/slack", content=raw, headers=privacy_headers)
    assert first.status_code == 200
    assert first.json()["status"] == "ingested"
    assert first.json()["duplicate"] is False
    assert first.json()["event_id"] == "slack_Ev01SHARE999"

    # Duplicate delivery must not insert a second event
    second = await client.post("/api/webhooks/slack", content=raw, headers=privacy_headers)
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"
    assert second.json()["duplicate"] is True

    entries = _diagnostic_entries(caplog)
    assert any(entry["stage"] == "event_callback_received" and entry.get("slack_event_id") == "Ev01SHARE999" for entry in entries)
    assert any(entry["stage"] == "event_type_identified" and entry.get("event_type") == "file_shared" for entry in entries)
    assert any(
        entry["stage"] == "event_normalized"
        and entry.get("saas_app") == "slack"
        and entry.get("action") == "SHARE"
        and entry.get("source") == "provider_webhook"
        for entry in entries
    )
    assert any(entry["stage"] == "event_persisted" and entry.get("outcome") == "ingested" for entry in entries)
    assert any(entry["stage"] == "event_duplicate" and entry.get("outcome") == "duplicate" for entry in entries)

    # Verify stored event document & sanitization
    count = await db.events.count_documents({"event_id": "slack_Ev01SHARE999"})
    assert count == 1
    stored = await db.events.find_one({"event_id": "slack_Ev01SHARE999"})
    assert stored["saas_app"] == "slack"
    assert stored["source"] == "provider_webhook"
    assert stored["event_type"] == "slack.file_shared"
    assert stored["action"] == "SHARE"
    assert stored["resource_id"] == "F09PAYROLL"
    assert stored["resource_name"] == "Q4_Payroll_Summary.xlsx"
    assert int(stored["timestamp"].timestamp()) == event_epoch
    # Identity must NOT be inferred from email or display_name
    assert stored["user_id"] is None
    assert stored["metadata"]["identity_verified"] is False
    assert stored["metadata"]["identity_status"] == "UNVERIFIED"
    assert stored["metadata"]["provider_label"] == "Slack"
    assert stored["metadata"]["source_label"] == "Provider Webhook"
    assert stored["metadata"]["slack_actor_id"] == "U01ALICE"
    # Message content and token must never be stored
    serialized = json.dumps(stored, default=str)
    assert "Confidential salary spreadsheet body" not in serialized
    assert "xoxb-never-persist-this-token" not in serialized

    diagnostic_text = "\n".join(record.getMessage() for record in caplog.records)
    assert "Confidential salary spreadsheet body" not in diagnostic_text
    assert "xoxb-never-persist-this-token" not in diagnostic_text
    assert "Q4_Payroll_Summary.xlsx" not in diagnostic_text
    assert headers["X-Slack-Signature"] not in diagnostic_text
    assert "session_cookie_sentinel_must_not_be_logged" not in diagnostic_text
    assert "authorization_sentinel_must_not_be_logged" not in diagnostic_text
    assert raw.decode("utf-8") not in diagnostic_text

    # Verify Live Activity API retrieval with provider, source, action, and search filters
    admin_token = (await login(client, "slack-soc-admin"))["access_token"]
    auth_headers = {"Authorization": f"Bearer {admin_token}"}
    live_resp = await client.get(
        "/api/events",
        params={"saas_app": "slack", "source": "provider_webhook", "action": "SHARE", "q": "Payroll"},
        headers=auth_headers,
    )
    assert live_resp.status_code == 200
    items = live_resp.json()
    assert len(items) == 1
    assert items[0]["event_id"] == "slack_Ev01SHARE999"
    assert items[0]["saas_app"] == "slack"
    assert items[0]["source"] == "provider_webhook"


@pytest.mark.asyncio
async def test_slack_webhook_ignores_message_content_events_and_binds_explicit_slack_user_id(client, db, monkeypatch, caplog):
    """Unsupported message chatter is ignored (metadata-only); explicit slack_user_id mapping verifies actor."""
    from conftest import create_user

    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)

    # 1. Message event must be ignored without persisting message text
    msg_payload = {
        "type": "event_callback",
        "event_id": "Ev01MSGIGNORE",
        "event": {
            "type": "message",
            "user": "U01BOB",
            "text": "Sensitive chat message that must not be persisted",
            "ts": "1765000200.000100",
        },
    }
    raw_msg, hdr_msg = _signed_headers(msg_payload)
    msg_resp = await client.post("/api/webhooks/slack", content=raw_msg, headers=hdr_msg)
    assert msg_resp.status_code == 200
    assert msg_resp.json()["status"] == "ignored"
    assert await db.events.find_one({"event_id": "slack_Ev01MSGIGNORE"}) is None
    assert any(
        entry["stage"] == "event_ignored"
        and entry.get("outcome") == "ignored"
        and entry.get("reason_code") == "unsupported_event_type"
        and entry.get("event_type") == "message"
        for entry in _diagnostic_entries(caplog)
    )
    diagnostic_text = "\n".join(record.getMessage() for record in caplog.records)
    assert "Sensitive chat message" not in diagnostic_text

    # 2. Explicitly mapped slack_user_id binds verified user_id
    await create_user("bob-mapped", email="bob@corp.com", role="USER")
    await db.users.update_one({"user_id": "bob-mapped"}, {"$set": {"slack_user_id": "U01BOB_VERIFIED"}})

    pub_payload = {
        "team_id": "T01TEAM123",
        "type": "event_callback",
        "event_id": "Ev01FILEPUB",
        "event_time": 1_765_000_300,
        "event": {
            "type": "file_public",
            "file_id": "F09SECRET",
            "user_id": "U01BOB_VERIFIED",
            "file": {"id": "F09SECRET", "name": "Customer_Keys.txt"},
        },
    }
    raw_pub, hdr_pub = _signed_headers(pub_payload)
    pub_resp = await client.post("/api/webhooks/slack", content=raw_pub, headers=hdr_pub)
    assert pub_resp.status_code == 200
    assert pub_resp.json()["status"] == "ingested"

    stored = await db.events.find_one({"event_id": "slack_Ev01FILEPUB"})
    assert stored is not None
    assert stored["user_id"] == "bob-mapped"
    assert stored["action"] == "PERMISSION_CHANGE"
    assert stored["metadata"]["identity_verified"] is True
    assert stored["metadata"]["identity_status"] == "VERIFIED"


@pytest.mark.asyncio
async def test_slack_webhook_ingests_file_created(client, db, monkeypatch, caplog):
    """A signed file_created event is normalized, persisted, and diagnosed without file content."""
    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)

    payload = {
        "team_id": "T01TEAM123",
        "type": "event_callback",
        "event_id": "Ev01FILECREATED",
        "event_time": int(time.time()),
        "event": {
            "type": "file_created",
            "file_id": "F01PDF123",
            "user_id": "U01UPLOAD",
            "file": {"id": "F01PDF123", "name": "Private_Security_Report.pdf", "filetype": "pdf"},
        },
    }
    raw, headers = _signed_headers(payload)
    response = await client.post("/api/webhooks/slack", content=raw, headers=headers)

    assert response.status_code == 200
    assert response.json()["status"] == "ingested"
    stored = await db.events.find_one({"event_id": "slack_Ev01FILECREATED"})
    assert stored is not None
    assert stored["event_type"] == "slack.file_created"
    assert stored["action"] == "UPLOAD"
    entries = _diagnostic_entries(caplog)
    assert any(entry["stage"] == "event_persisted" and entry.get("outcome") == "ingested" for entry in entries)
    diagnostic_text = "\n".join(record.getMessage() for record in caplog.records)
    assert "Private_Security_Report.pdf" not in diagnostic_text
    assert headers["X-Slack-Signature"] not in diagnostic_text


@pytest.mark.asyncio
async def test_slack_webhook_logs_sanitized_persistence_failure(client, monkeypatch, caplog):
    """A Mongo persistence failure is logged by type and returns a generic 500."""
    from unittest.mock import AsyncMock
    from app.api import webhooks

    caplog.set_level(logging.INFO, logger="app.api.webhooks")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", TEST_SIGNING_SECRET)
    monkeypatch.setattr(
        webhooks,
        "log_event",
        AsyncMock(side_effect=RuntimeError("private-db-error xoxb-secret confidential-file-body")),
    )

    payload = {
        "type": "event_callback",
        "event_id": "Ev01DBFAIL",
        "event_time": int(time.time()),
        "event": {
            "type": "file_shared",
            "file_id": "F01PRIVATE",
            "user_id": "U01UPLOAD",
            "file": {"id": "F01PRIVATE", "name": "Private_Report.pdf"},
        },
    }
    raw, headers = _signed_headers(payload)
    response = await client.post("/api/webhooks/slack", content=raw, headers=headers)

    assert response.status_code == 500
    assert response.json() == {"detail": "Slack webhook processing failed"}
    entries = _diagnostic_entries(caplog)
    assert any(
        entry["stage"] == "processing_failed"
        and entry.get("outcome") == "failed"
        and entry.get("failed_stage") == "event_persistence"
        and entry.get("error_type") == "RuntimeError"
        for entry in entries
    )
    assert not any(
        entry.get("outcome") == "ingested"
        or entry["stage"] in {"event_persisted", "event_duplicate"}
        for entry in entries
    )
    diagnostic_text = "\n".join(record.getMessage() for record in caplog.records)
    response_text = response.text
    for forbidden in (
        "private-db-error",
        "xoxb-secret",
        "confidential-file-body",
        "Private_Report.pdf",
        headers["X-Slack-Signature"],
    ):
        assert forbidden not in diagnostic_text
        assert forbidden not in response_text
