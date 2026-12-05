"""Focused tests for inbound Slack Events API webhook verification, normalization, and Live Activity retrieval."""

from __future__ import annotations

import json
import time

import pytest

from app.services.slack_webhook import (
    compute_slack_signature,
    verify_slack_signature,
)

TEST_SIGNING_SECRET = "test_slack_signing_secret_0123456789abcdef"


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
async def test_slack_webhook_url_verification_challenge(client, monkeypatch):
    """Valid signed url_verification returns challenge; invalid signature is rejected with 401."""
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

    # Tampered signature must be rejected even on url_verification
    bad_headers = {**headers, "X-Slack-Signature": "v0=0000000000000000"}
    bad_resp = await client.post("/api/webhooks/slack", content=raw, headers=bad_headers)
    assert bad_resp.status_code == 401


@pytest.mark.asyncio
async def test_slack_webhook_rejects_missing_config_and_stale_timestamp(client, monkeypatch):
    """Unconfigured secret returns 503; stale replay timestamp returns 401."""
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


@pytest.mark.asyncio
async def test_slack_webhook_event_callback_dedupe_sanitization_and_live_activity(client, db, monkeypatch):
    """Valid Slack file_shared callback normalizes cleanly, sanitizes secrets, deduplicates, and appears in Live Activity."""
    from conftest import create_user, login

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
    first = await client.post("/api/webhooks/slack", content=raw, headers=headers)
    assert first.status_code == 200
    assert first.json()["status"] == "ingested"
    assert first.json()["duplicate"] is False
    assert first.json()["event_id"] == "slack_Ev01SHARE999"

    # Duplicate delivery must not insert a second event
    second = await client.post("/api/webhooks/slack", content=raw, headers=headers)
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"
    assert second.json()["duplicate"] is True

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
async def test_slack_webhook_ignores_message_content_events_and_binds_explicit_slack_user_id(client, db, monkeypatch):
    """Unsupported message chatter is ignored (metadata-only); explicit slack_user_id mapping verifies actor."""
    from conftest import create_user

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
