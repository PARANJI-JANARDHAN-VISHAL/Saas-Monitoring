"""Focused tests for inbound Jira Cloud webhook verification, normalization, and Live Activity retrieval."""

from __future__ import annotations

import json
import time

import pytest

from app.services.jira_webhook import (
    compute_jira_signature,
    validate_jira_timestamp,
    verify_jira_signature,
)

TEST_JIRA_SECRET = "test_jira_webhook_secret_abcdef0123456789"


def _signed_jira(payload: dict, secret: str = TEST_JIRA_SECRET, extra_headers: dict | None = None) -> tuple[bytes, dict]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = compute_jira_signature(secret, raw)
    headers = {
        "Content-Type": "application/json",
        "X-Hub-Signature": sig,
        "X-Atlassian-Webhook-Identifier": "wh-jira-test-1",
    }
    if extra_headers:
        headers.update(extra_headers)
    return raw, headers


def test_jira_signature_and_timestamp_unit_validation():
    """Verify constant-time SHA-256 signature validation and replay-window timestamp checks."""
    body = b'{"webhookEvent":"jira:issue_created","timestamp":1765000000000}'
    sig = compute_jira_signature(TEST_JIRA_SECRET, body)

    assert verify_jira_signature(raw_body=body, signature_header=sig, webhook_secret=TEST_JIRA_SECRET) == (True, "ok")
    assert verify_jira_signature(raw_body=body, signature_header="sha256=badhex", webhook_secret=TEST_JIRA_SECRET)[0] is False
    assert verify_jira_signature(raw_body=body, signature_header="sha1=weak", webhook_secret=TEST_JIRA_SECRET)[0] is False
    assert verify_jira_signature(raw_body=body, signature_header=None, webhook_secret=TEST_JIRA_SECRET)[0] is False
    assert verify_jira_signature(raw_body=body, signature_header=sig, webhook_secret="")[1] == "webhook_secret_not_configured"

    now_sec = 1_765_000_000
    ok_ts, dt, reason = validate_jira_timestamp({"timestamp": (now_sec - 20) * 1000}, now_epoch=now_sec)
    assert ok_ts is True
    assert dt is not None
    assert reason == "ok"

    stale_ok, _, stale_reason = validate_jira_timestamp({"timestamp": (now_sec - 400) * 1000}, now_epoch=now_sec)
    assert stale_ok is False
    assert stale_reason == "stale_timestamp"


@pytest.mark.asyncio
async def test_jira_webhook_auth_failures_malformed_and_query_secret_rejection(client, monkeypatch):
    """Unconfigured secret -> 503; missing/invalid signature -> 401; query secret/malformed -> 400; stale -> 401."""
    now_ms = int(time.time() * 1000)
    payload = {"webhookEvent": "jira:issue_created", "timestamp": now_ms}

    # Unconfigured secret
    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", "")
    raw, headers = _signed_jira(payload)
    assert (await client.post("/api/webhooks/jira", content=raw, headers=headers)).status_code == 503

    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", TEST_JIRA_SECRET)

    # Missing signature header
    assert (await client.post("/api/webhooks/jira", content=raw, headers={"Content-Type": "application/json"})).status_code == 401

    # Invalid signature
    bad_headers = {**headers, "X-Hub-Signature": "sha256=0000deadbeef"}
    assert (await client.post("/api/webhooks/jira", content=raw, headers=bad_headers)).status_code == 401

    # Secret in query string rejected
    assert (await client.post("/api/webhooks/jira?secret=leak", content=raw, headers=headers)).status_code == 400

    # Malformed JSON (even if signed)
    bad_raw = b"{not-valid-json"
    bad_json_headers = {"Content-Type": "application/json", "X-Hub-Signature": compute_jira_signature(TEST_JIRA_SECRET, bad_raw)}
    assert (await client.post("/api/webhooks/jira", content=bad_raw, headers=bad_json_headers)).status_code == 400

    # Missing webhookEvent
    raw_no_ev, hdr_no_ev = _signed_jira({"timestamp": now_ms})
    assert (await client.post("/api/webhooks/jira", content=raw_no_ev, headers=hdr_no_ev)).status_code == 400

    # Stale timestamp (replay protection)
    raw_stale, hdr_stale = _signed_jira({"webhookEvent": "jira:issue_created", "timestamp": now_ms - 600_000})
    assert (await client.post("/api/webhooks/jira", content=raw_stale, headers=hdr_stale)).status_code == 401


@pytest.mark.asyncio
async def test_jira_webhook_hmac_uses_exact_raw_body_without_timestamp_header(client, monkeypatch):
    """Jira's signed payload timestamp is valid without a timestamp HTTP header; HMAC covers exact bytes."""
    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", TEST_JIRA_SECRET)
    now_ms = int(time.time() * 1000)
    # Deliberately retain whitespace and UTF-8 bytes so signing a re-serialized
    # JSON object would produce a different signature.
    raw_body = (
        '{ "webhookEvent" : "project_created", "timestamp" : '
        f'{now_ms}, "project" : {{"id":"10011","key":"RAW","name":"Café"}} }}'
    ).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Hub-Signature": compute_jira_signature(TEST_JIRA_SECRET, raw_body),
        "X-Atlassian-Webhook-Identifier": "jira-raw-body-test",
    }
    assert "X-Timestamp" not in headers

    accepted = await client.post("/api/webhooks/jira", content=raw_body, headers=headers)
    assert accepted.status_code == 200
    assert accepted.json()["status"] == "ingested"

    # Reusing the signature with even a one-byte-different body must fail.
    changed_body = raw_body.replace(b"RAW", b"TAMPERED")
    rejected = await client.post("/api/webhooks/jira", content=changed_body, headers=headers)
    assert rejected.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("signature", ["sha1=deadbeef", "sha256=not-hex", "sha256="])
async def test_jira_webhook_rejects_malformed_hub_signature_headers(client, monkeypatch, signature):
    """Only a well-formed Jira Cloud SHA-256 signature header is accepted."""
    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", TEST_JIRA_SECRET)
    payload = {"webhookEvent": "jira:issue_created", "timestamp": int(time.time() * 1000)}
    raw_body, headers = _signed_jira(payload)
    headers["X-Hub-Signature"] = signature

    response = await client.post("/api/webhooks/jira", content=raw_body, headers=headers)
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_jira_webhook_enforces_https_in_production(client, monkeypatch):
    """In production mode, plaintext HTTP requests are rejected with 403 while X-Forwarded-Proto: https succeeds."""
    from app.core.config import settings

    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", TEST_JIRA_SECRET)
    monkeypatch.setattr(settings, "APP_ENV", "production")

    now_ms = int(time.time() * 1000)
    payload = {
        "webhookEvent": "project_created",
        "timestamp": now_ms,
        "project": {"id": "10010", "key": "SEC", "name": "Security Ops"},
    }
    raw, headers = _signed_jira(payload)

    http_resp = await client.post("/api/webhooks/jira", content=raw, headers=headers)
    assert http_resp.status_code == 403

    https_resp = await client.post(
        "/api/webhooks/jira",
        content=raw,
        headers={**headers, "X-Forwarded-Proto": "https"},
    )
    assert https_resp.status_code == 200
    assert https_resp.json()["status"] == "ingested"


@pytest.mark.asyncio
async def test_jira_webhook_issue_comment_dedupe_sanitization_and_live_activity(client, db, monkeypatch):
    """Issue & comment webhooks persist metadata only, never infer actors, deduplicate, and appear in Live Activity."""
    from conftest import create_user, login

    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", TEST_JIRA_SECRET)
    await create_user("jira-soc-admin", role="ADMIN")
    # Unmapped user with same email/name proves we never infer identity from Jira displayName/emailAddress
    await create_user("dev-alice", email="alice@corp.com", role="USER")

    now_ms = int(time.time() * 1000)
    issue_payload = {
        "webhookEvent": "jira:issue_updated",
        "issue_event_type_name": "issue_updated",
        "timestamp": now_ms,
        "user": {
            "accountId": "5b10ac8d82e05b22cc7d4ef5",
            "displayName": "dev-alice",
            "emailAddress": "alice@corp.com",
        },
        "issue": {
            "id": "10042",
            "key": "KAN-42",
            "fields": {
                "summary": "Sensitive customer SSN export ticket title",
                "description": "Private description body with SSN 123-45-6789 that must NEVER be persisted",
                "issuetype": {"name": "Incident"},
                "project": {"id": "10001", "key": "KAN", "name": "Kanban"},
            },
        },
    }

    raw, headers = _signed_jira(issue_payload)
    first = await client.post("/api/webhooks/jira", content=raw, headers=headers)
    assert first.status_code == 200
    body = first.json()
    assert body["status"] == "ingested"
    assert body["duplicate"] is False
    assert body["provider"] == "jira"
    assert body["source"] == "provider_webhook"
    event_id = body["event_id"]

    # Duplicate delivery must not insert a second event
    second = await client.post("/api/webhooks/jira", content=raw, headers=headers)
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"
    assert second.json()["duplicate"] is True
    assert await db.events.count_documents({"event_id": event_id}) == 1

    stored = await db.events.find_one({"event_id": event_id})
    assert stored["saas_app"] == "jira"
    assert stored["source"] == "provider_webhook"
    assert stored["event_type"] == "jira.issue_updated"
    assert stored["action"] == "MODIFY"
    assert stored["resource_id"] == "KAN-42"
    assert stored["resource_name"] == "KAN-42"
    assert stored["user_id"] is None
    assert stored["metadata"]["identity_verified"] is False
    assert stored["metadata"]["identity_status"] == "UNVERIFIED"
    assert stored["metadata"]["event_origin"] == "provider_webhook"
    assert stored["metadata"]["collection_method"] == "webhook_notification"
    assert stored["metadata"]["provider_label"] == "Jira"
    assert stored["metadata"]["source_label"] == "Provider Webhook"
    assert stored["metadata"]["project_key"] == "KAN"
    assert stored["metadata"]["jira_actor_account_id"] == "5b10ac8d82e05b22cc7d4ef5"

    # Descriptions, summaries and email addresses must never be stored.
    serialized = json.dumps(stored, default=str)
    assert "123-45-6789" not in serialized
    assert "Private description body" not in serialized
    assert "Sensitive customer SSN export" not in serialized
    assert "alice@corp.com" not in serialized
    assert stored["metadata"]["jira_actor_display_name"] == "dev-alice"

    # Comment created event stores metadata only (never comment.body)
    comment_payload = {
        "webhookEvent": "comment_created",
        "timestamp": now_ms + 1000,
        "issue": {"id": "10042", "key": "KAN-42", "fields": {"project": {"id": "10001", "key": "KAN"}}},
        "comment": {
            "id": "20099",
            "body": "Secret comment text with password=hunter2 that must NOT be stored",
            "author": {"accountId": "5b10ac8d82e05b22cc7d4ef5"},
        },
    }
    raw_c, hdr_c = _signed_jira(comment_payload)
    c_resp = await client.post("/api/webhooks/jira", content=raw_c, headers=hdr_c)
    assert c_resp.status_code == 200
    c_doc = await db.events.find_one({"event_id": c_resp.json()["event_id"]})
    assert c_doc["event_type"] == "jira.comment_created"
    assert c_doc["metadata"]["comment_id"] == "20099"
    assert "hunter2" not in json.dumps(c_doc, default=str)

    # Live Activity API retrieval with provider, source, action, and search filters
    token = (await login(client, "jira-soc-admin"))["access_token"]
    live_resp = await client.get(
        "/api/events",
        params={"saas_app": "jira", "source": "provider_webhook", "action": "MODIFY", "q": "KAN-42"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert live_resp.status_code == 200
    returned_ids = {item["event_id"] for item in live_resp.json()}
    assert event_id in returned_ids
    assert c_resp.json()["event_id"] in returned_ids


@pytest.mark.asyncio
async def test_jira_webhook_unsupported_event_and_explicit_mapped_actor(client, db, monkeypatch):
    """Unsupported event types are ignored; explicitly mapped jira_account_id binds verified user_id."""
    from conftest import create_user

    monkeypatch.setenv("JIRA_WEBHOOK_SECRET", TEST_JIRA_SECRET)
    now_ms = int(time.time() * 1000)

    # Unsupported event type
    raw_ign, hdr_ign = _signed_jira({"webhookEvent": "sprint_started", "timestamp": now_ms})
    ign_resp = await client.post("/api/webhooks/jira", content=raw_ign, headers=hdr_ign)
    assert ign_resp.status_code == 200
    assert ign_resp.json()["status"] == "ignored"

    # Explicitly mapped actor on attachment_created
    await create_user("bob-jira", email="bob@corp.com", role="USER")
    await db.users.update_one({"user_id": "bob-jira"}, {"$set": {"jira_account_id": "acct-bob-verified"}})

    att_payload = {
        "webhookEvent": "attachment_created",
        "timestamp": now_ms + 2000,
        "attachment": {
            "id": "99001",
            "filename": "audit_export.csv",
            "mimeType": "text/csv",
            "size": 4096,
            "author": {"accountId": "acct-bob-verified"},
        },
    }
    raw_att, hdr_att = _signed_jira(att_payload)
    att_resp = await client.post("/api/webhooks/jira", content=raw_att, headers=hdr_att)
    assert att_resp.status_code == 200
    assert att_resp.json()["status"] == "ingested"

    stored = await db.events.find_one({"event_id": att_resp.json()["event_id"]})
    assert stored["action"] == "UPLOAD"
    assert stored["resource_id"] == "attachment_99001"
    assert stored["resource_name"] == "audit_export.csv"
    assert stored["user_id"] == "bob-jira"
    assert stored["metadata"]["identity_verified"] is True
    assert stored["metadata"]["identity_status"] == "VERIFIED"
