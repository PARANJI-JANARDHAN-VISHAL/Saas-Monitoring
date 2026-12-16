"""Security and data-integrity tests for user-authorized Google Drive activity."""

from datetime import datetime, timezone
import logging
from urllib.parse import parse_qs, urlparse

import pytest

from app.core.secret_envelope import encrypt_versioned_secret
from app.models.cloud_activity import CollectionMethod
from app.models.event import ActionEnum
from app.services import cloud_activity, google_drive_collector as collector, monitoring
from app.api import google_drive_activity as google_drive_api
from app.services.cloud_collector_state import (
    CollectorStateUpdate,
    get_cursor_checkpoint,
    save_collector_state,
)
from app.services.collector_lease import (
    CollectorLeaseTarget,
    acquire_lease,
    generate_worker_id,
    release_lease,
)
from app.services.provider_identity import account_namespace
from conftest import bearer, create_user, login


def test_oauth_authorization_uses_state_pkce_nonce_offline_scopes_and_account_guard(monkeypatch):
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_CLIENT_ID", "client-id")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_CLIENT_SECRET", "client-secret")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_REDIRECT_URI", "https://backend.test/api/google-drive/oauth/callback")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_ACCOUNT_EMAIL", "allowed@gmail.com")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")
    auth = collector.build_authorization_request()
    query = parse_qs(urlparse(auth["authorization_url"]).query)
    assert query["state"] == [auth["state"]]
    assert query["nonce"] == [auth["nonce"]]
    assert query["code_challenge_method"] == ["S256"]
    assert query["access_type"] == ["offline"]
    assert "drive.activity.readonly" in query["scope"][0]
    assert "drive.metadata.readonly" in query["scope"][0]
    assert len(auth["code_verifier"]) >= 43


def test_http_client_summaries_redact_oauth_and_page_token_queries():
    record = logging.LogRecord(
        "httpx", logging.INFO, "httpx.py", 1,
        "HTTP Request: %s %s %s",
        ("GET", "https://www.googleapis.com/drive/v3/changes?pageToken=cursor-secret&access_token=oauth-secret", "200 OK"),
        None,
    )
    collector._HttpxQueryRedaction().filter(record)
    assert "cursor-secret" not in str(record.args)
    assert "oauth-secret" not in str(record.args)
    assert record.args[1] == "https://www.googleapis.com/drive/v3/changes"


@pytest.mark.asyncio
async def test_oauth_start_and_callback_consume_encrypted_state_without_returning_tokens(client, db, monkeypatch):
    await create_user("gdrive-admin", email="gdrive-admin@example.com", role="ADMIN")
    auth_login = await login(client, "gdrive-admin")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_CLIENT_ID", "client-id")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_CLIENT_SECRET", "client-secret")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_REDIRECT_URI", "https://backend.test/api/google-drive/oauth/callback")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_ACCOUNT_EMAIL", "allowed@gmail.com")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")
    start = await client.post("/api/google-drive/oauth/start", headers=bearer(auth_login["access_token"]))
    assert start.status_code == 200
    state = parse_qs(urlparse(start.json()["authorization_url"]).query)["state"][0]
    state_doc = await db.oauth_states.find_one({"state": state, "provider": "google_drive_activity"})
    assert state_doc and state_doc["code_verifier_enc"].startswith("v1:")
    assert state_doc["code_verifier_enc"] != "code-verifier"
    async def exchange(_code, _verifier):
        return {"id_token": "signed-id-token", "refresh_token": "new-refresh-secret"}

    monkeypatch.setattr(google_drive_api, "exchange_authorization_code", exchange)
    monkeypatch.setattr(google_drive_api, "verify_identity_token", lambda _token, _nonce: {"sub": "oidc-subject", "email": "allowed@gmail.com"})
    response = await client.get("/api/google-drive/oauth/callback", params={"state": state, "code": "one-time-code"})
    assert response.status_code == 200
    assert response.json() == {"status": "connected", "provider": "google_drive", "collector": "starting"}
    assert await db.oauth_states.find_one({"state": state}) is None
    namespace = account_namespace("google_drive", "oidc-subject")
    account = await db.system_config.find_one({"key": collector._oauth_key(namespace)})
    assert account["refresh_token_enc"].startswith("v1:")
    assert "new-refresh-secret" not in str(account)


@pytest.mark.asyncio
async def test_refresh_token_is_encrypted_and_google_subject_namespaces_accounts(db):
    first = await collector.save_oauth_account(db, subject="immutable-subject-a", refresh_token="refresh-secret-a", connected_by="admin")
    second = await collector.save_oauth_account(db, subject="immutable-subject-b", refresh_token="refresh-secret-b", connected_by="admin")
    assert first == account_namespace("google_drive", "immutable-subject-a")
    assert second == account_namespace("google_drive", "immutable-subject-b")
    assert first != second
    doc = await db.system_config.find_one({"key": collector._oauth_key(first)})
    assert "refresh-secret-a" not in str(doc)
    assert doc["refresh_token_enc"].startswith("v1:")
    assert doc.get("email") is None
    assert doc.get("google_subject") is None


@pytest.mark.asyncio
async def test_webhook_channel_validation_sync_duplicates_and_out_of_order_are_safe(db, monkeypatch):
    monkeypatch.setattr(collector, "get_database", lambda: db)
    namespace = account_namespace("google_drive", "subject-for-channel")
    account_key = collector._oauth_key(namespace)
    await db.system_config.insert_one({
        "key": account_key,
        "record_type": "google_drive_oauth_account",
        "account_namespace": namespace,
        "status": "configured",
    })
    await db.system_config.insert_one({
        "key": collector._channel_key("channel-1"),
        "record_type": "google_drive_channel",
        "account_namespace": namespace,
        "channel_id": "channel-1",
        "state": "active",
        "resource_id": "resource-1",
        "channel_token_enc": encrypt_versioned_secret("channel-secret"),
    })
    assert not await collector.accept_notification("bad", "resource-1", "channel-secret", "update", "4")
    assert not await collector.accept_notification("channel-1", "wrong-resource", "channel-secret", "update", "4")
    assert not await collector.accept_notification("channel-1", "resource-1", "wrong-secret", "update", "4")
    assert await collector.accept_notification("channel-1", "resource-1", "channel-secret", "update", "7")
    assert await collector.accept_notification("channel-1", "resource-1", "channel-secret", "update", "7")
    assert await collector.accept_notification("channel-1", "resource-1", "channel-secret", "update", "6")
    account = await db.system_config.find_one({"key": account_key})
    assert account["sync_requested"] is True
    assert account["last_notification_at"]


@pytest.mark.asyncio
async def test_pending_initial_sync_is_accepted_only_with_first_message(db, monkeypatch):
    monkeypatch.setattr(collector, "get_database", lambda: db)
    namespace = account_namespace("google_drive", "subject-pending")
    await db.system_config.insert_one({"key": collector._oauth_key(namespace), "record_type": "google_drive_oauth_account", "account_namespace": namespace})
    await db.system_config.insert_one({
        "key": collector._channel_key("pending-channel"),
        "record_type": "google_drive_channel",
        "account_namespace": namespace,
        "channel_id": "pending-channel",
        "state": "pending",
        "resource_id": None,
        "channel_token_enc": encrypt_versioned_secret("pending-secret"),
    })
    assert await collector.accept_notification("pending-channel", "resource-not-yet-saved", "pending-secret", "sync", "1")
    assert not await collector.accept_notification("pending-channel", "resource-not-yet-saved", "pending-secret", "update", "2")
    assert not await collector.accept_notification("pending-channel", "resource-not-yet-saved", "pending-secret", "sync", "2")


@pytest.mark.asyncio
async def test_public_webhook_endpoint_uses_headers_and_ignores_notification_body(client, db):
    namespace = account_namespace("google_drive", "http-webhook-subject")
    await db.system_config.insert_one({
        "key": collector._oauth_key(namespace),
        "record_type": "google_drive_oauth_account",
        "account_namespace": namespace,
        "status": "configured",
    })
    await db.system_config.insert_one({
        "key": collector._channel_key("http-channel"),
        "record_type": "google_drive_channel",
        "account_namespace": namespace,
        "channel_id": "http-channel",
        "state": "active",
        "resource_id": "http-resource",
        "channel_token_enc": encrypt_versioned_secret("http-channel-secret"),
    })
    headers = {
        "X-Goog-Channel-ID": "http-channel",
        "X-Goog-Resource-ID": "http-resource",
        "X-Goog-Channel-Token": "http-channel-secret",
        "X-Goog-Resource-State": "update",
        "X-Goog-Message-Number": "3",
    }
    response = await client.post("/api/google-drive/webhooks/changes", headers=headers, content=b'{"invented":"file.download"}')
    assert response.status_code == 204
    invalid = await client.post(
        "/api/google-drive/webhooks/changes",
        headers={**headers, "X-Goog-Channel-Token": "wrong"},
        content=b'{"invented":"file.download"}',
    )
    assert invalid.status_code == 404
    assert await db.events.count_documents({}) == 0


@pytest.mark.asyncio
async def test_refresh_failure_is_safe_and_marks_collector_degraded(db, monkeypatch, caplog):
    namespace = await collector.save_oauth_account(
        db, subject="refresh-subject", refresh_token="refresh-secret", connected_by="admin"
    )

    class FakeResponse:
        status_code = 400

        @staticmethod
        def json():
            return {"error": "invalid_grant", "error_description": "refresh-secret"}

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def post(self, *_args, **_kwargs):
            return FakeResponse()

    monkeypatch.setattr(collector.httpx, "AsyncClient", lambda **_kwargs: FakeClient())
    account = await db.system_config.find_one({"key": collector._oauth_key(namespace)})
    with pytest.raises(collector.GoogleDriveCollectorError, match="refresh failed"):
        await collector.get_access_token(db, account)
    stored = await db.system_config.find_one({"key": collector._oauth_key(namespace)})
    assert stored["status"] == "token_refresh_error"
    assert "refresh-secret" not in caplog.text


@pytest.mark.asyncio
async def test_expiring_channel_is_replaced_with_overlap_and_encrypted_token(db, monkeypatch):
    namespace = account_namespace("google_drive", "renewal-subject")
    assert await save_collector_state(
        db, "google_drive", "renewal-subject", CollectorStateUpdate(status="idle"),
        expected_revision=0, cursor_checkpoint="renewal-page", resource_scope="changes",
    ) == 1
    lease_result = await acquire_lease(
        db, CollectorLeaseTarget("google_drive", namespace, "changes"),
        generate_worker_id("gdrive-renewal"), ttl_seconds=60,
    )
    assert lease_result.acquired and lease_result.lease
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")
    old_expiration = datetime.now(timezone.utc) + collector.timedelta(hours=1)
    await db.system_config.insert_one({
        "key": collector._channel_key("old-channel"),
        "record_type": "google_drive_channel",
        "account_namespace": namespace,
        "channel_id": "old-channel",
        "state": "active",
        "resource_id": "old-resource",
        "expiration_at": old_expiration,
        "channel_token_enc": encrypt_versioned_secret("old-secret"),
    })
    requests = []

    async def fake_google_request(method, url, access_token, *, params=None, json_body=None):
        requests.append((method, url, params, json_body))
        return {"id": json_body["id"], "resourceId": "new-resource", "expiration": int((datetime.now(timezone.utc) + collector.timedelta(days=6)).timestamp() * 1000)}

    monkeypatch.setattr(collector, "_google_request", fake_google_request)
    await collector._create_or_renew_channel(db, {"account_namespace": namespace}, "access-token", lease=lease_result.lease)
    assert len(requests) == 1
    assert requests[0][0] == "POST" and requests[0][1].endswith("/changes/watch")
    assert requests[0][2]["includeRemoved"] == "true"
    assert requests[0][2]["includeItemsFromAllDrives"] == "true"
    assert requests[0][2]["supportsAllDrives"] == "true"
    channels = await db.system_config.find({"record_type": "google_drive_channel", "account_namespace": namespace}).to_list(length=10)
    assert len(channels) == 2
    assert next(channel for channel in channels if channel["channel_id"] == "old-channel")["state"] == "active"
    replacement = next(channel for channel in channels if channel["channel_id"] != "old-channel")
    assert replacement["state"] == "active"
    assert replacement["channel_token_enc"].startswith("v1:")
    assert requests[0][3]["token"] not in str(replacement)
    await release_lease(db, lease_result.lease)


def test_change_and_activity_normalization_preserve_provenance_and_no_fake_reads():
    namespace = account_namespace("google_drive", "normalization-subject")
    change = collector._change_event({
        "id": "change-id-1",
        "fileId": "file-1",
        "time": "2026-12-08T09:00:00Z",
        "file": {"id": "file-1", "name": "quarterly-plan.docx", "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "trashed": False},
    }, namespace)
    assert change is not None
    mapped = cloud_activity.to_event_model(change)
    assert mapped.saas_app == "google_drive"
    assert mapped.source == "provider_api"
    assert mapped.metadata["event_origin"] == "delta_metadata_state_change"
    assert change.event_type == "google_drive.file_modified"
    assert change.collection_method == CollectionMethod.DELTA_STATE_CHANGE
    assert change.action not in {ActionEnum.DOWNLOAD, ActionEnum.ACCESS}

    named_change = collector._change_event({
        "id": "named-change-id",
        "fileId": "file-2",
        # Drive's Changes timestamp can lag the Docs modifiedTime by minutes.
        "time": "2026-12-08T09:03:00Z",
        "file": {
            "id": "file-2",
            "name": "identity-test.docx",
            "modifiedTime": "2026-12-08T09:00:01Z",
            "lastModifyingUser": {
                "displayName": "PARANJI JANARDHAN VISHAL",
                "permissionId": "123456789",
            },
        },
    }, namespace)
    assert named_change is not None
    assert named_change.actor_id == "people/123456789"
    assert named_change.metadata["google_actor_display_name"] == "PARANJI JANARDHAN VISHAL"

    stale_modifier = collector._change_event({
        "id": "stale-modifier-change",
        "fileId": "file-3",
        "time": "2026-12-08T09:00:00Z",
        "file": {
            "id": "file-3",
            "name": "metadata-only-change.docx",
            "modifiedTime": "2026-12-08T08:00:00Z",
            "lastModifyingUser": {
                "displayName": "PARANJI JANARDHAN VISHAL",
                "permissionId": "123456789",
            },
        },
    }, namespace)
    assert stale_modifier is not None
    assert stale_modifier.actor_id is None
    assert "google_actor_display_name" not in stale_modifier.metadata

    activity = collector._activity_event({
        "timestamp": "2026-12-08T09:01:00Z",
        "actions": [{"detail": {"rename": {}}}],
        "actors": [{"user": {"knownUser": {"personName": "people/123"}}}],
        "targets": [{"driveItem": {"name": "items/file-1", "title": "quarterly-plan.docx"}}],
    }, namespace)
    assert activity is not None
    activity_model = cloud_activity.to_event_model(activity)
    assert activity_model.event_type == "google_drive.file_renamed"
    assert activity_model.metadata["event_origin"] == "provider_activity"
    assert activity.actor_id == "people/123"
    assert activity.resource_id == "file-1"
    assert activity_model.metadata["identity_status"] == "UNVERIFIED"
    upload = collector._activity_event({
        "timestamp": "2026-12-08T09:01:30Z",
        "actions": [{"detail": {"create": {"upload": {}}}}],
        "targets": [{"driveItem": {"name": "items/file-2"}}],
    }, namespace)
    assert upload is not None
    assert upload.event_type == "google_drive.file_uploaded"
    assert upload.action == ActionEnum.UPLOAD
    comment = collector._activity_event({
        "timestamp": "2026-12-08T09:02:00Z",
        "actions": [{"detail": {"comment": {"post": {"subtype": "SUGGESTION"}, "content": "sensitive comment text"}}}],
        "actors": [{"user": {"knownUser": {"personName": "people/456"}}}],
        "targets": [{"driveItem": {"name": "items/file-3", "title": "test-doc"}}],
    }, namespace)
    assert comment is not None
    assert comment.event_type == "google_drive.comment_activity"
    assert comment.action == ActionEnum.MODIFY
    assert comment.actor_id == "people/456"
    # Comment text is used only transiently in the provider-event digest.
    assert "sensitive comment text" not in str(comment.model_dump())
    ranged_activity = collector._activity_event({
        "timeRange": {"startTime": "2026-12-08T09:00:00Z", "endTime": "2026-12-08T09:02:00Z"},
        "primaryActionDetail": {"edit": {}},
        "targets": [{"driveItem": {"name": "items/file-1"}}],
    }, namespace)
    assert ranged_activity is not None
    assert ranged_activity.occurred_at == datetime(2026, 12, 8, 9, 2, tzinfo=timezone.utc)
    assert ranged_activity.metadata["timestamp_precision"] == "provider_time_range_end"
    # Accept seconds/nanos timestamps too, as returned by protobuf-backed clients.
    protobuf_activity = collector._activity_event({
        "timestamp": {"seconds": "1796720400", "nanos": 250000000},
        "actions": [{"detail": {"edit": {}}}],
        "actors": [{"user": {"knownUser": {
            "personName": "people/123", "isCurrentUser": True,
        }}}],
        "targets": [{"driveItem": {"name": "items/file-1"}}],
    }, namespace)
    assert protobuf_activity is not None
    assert protobuf_activity.occurred_at == datetime.fromtimestamp(
        1796720400.25, tz=timezone.utc,
    )
    assert protobuf_activity.actor_id == "people/123"
    protobuf_range_activity = collector._activity_event({
        "timeRange": {
            "startTime": {"seconds": "1796720400", "nanos": 0},
            "endTime": {"seconds": "1796720520", "nanos": 500000000},
        },
        "primaryActionDetail": {"edit": {}},
        "targets": [{"driveItem": {"name": "items/file-1"}}],
    }, namespace)
    assert protobuf_range_activity is not None
    assert protobuf_range_activity.occurred_at == datetime.fromtimestamp(
        1796720520.5, tz=timezone.utc,
    )
    assert protobuf_range_activity.metadata["timestamp_precision"] == "provider_time_range_end"
    unsupported = collector._activity_event({
        "timestamp": "2026-12-08T09:01:00Z",
        "actions": [{"detail": {"view": {}}}],
        "targets": [{"driveItem": {"name": "items/file-1"}}],
    }, namespace)
    assert unsupported is None


@pytest.mark.asyncio
async def test_changes_pages_persist_before_fenced_checkpoint_advances(db, monkeypatch):
    namespace = account_namespace("google_drive", "pagination-subject")
    account_id = "pagination-subject"
    assert await save_collector_state(
        db, "google_drive", account_id, CollectorStateUpdate(status="idle"),
        expected_revision=0, cursor_checkpoint="initial-page-token", resource_scope="changes",
    ) == 1
    target = CollectorLeaseTarget("google_drive", namespace, "changes")
    acquired = await acquire_lease(db, target, generate_worker_id("gdrive-test"), ttl_seconds=60)
    assert acquired.acquired and acquired.lease
    calls = []
    persisted = []

    async def fake_google_request(method, url, access_token, *, params=None, json_body=None):
        calls.append(params["pageToken"])
        if len(calls) == 1:
            return {
                "changes": [{"id": "change-1", "fileId": "file-1", "time": "2026-12-08T09:00:00Z", "file": {"id": "file-1", "name": "file.txt"}}],
                "nextPageToken": "page-two",
            }
        return {"changes": [], "newStartPageToken": "latest-token"}

    async def fake_persist(events):
        persisted.extend(events)
        return len(events)

    monkeypatch.setattr(collector, "_google_request", fake_google_request)
    monkeypatch.setattr(collector, "_persist_page", fake_persist)
    count, pages = await collector._run_changes(
        db, {"account_namespace": namespace}, "access-token", lease=acquired.lease, scope="changes"
    )
    assert calls == ["initial-page-token", "page-two"]
    assert count == 1 and pages == 2
    assert len(persisted) == 1 and persisted[0].provider_event_id == "change-1"
    assert await get_cursor_checkpoint(db, "google_drive", account_id, "changes") == "latest-token"
    await release_lease(db, acquired.lease)


@pytest.mark.asyncio
async def test_change_persistence_failure_does_not_advance_page_token(db, monkeypatch):
    namespace = account_namespace("google_drive", "failure-subject")
    assert await save_collector_state(
        db, "google_drive", "failure-subject", CollectorStateUpdate(status="idle"),
        expected_revision=0, cursor_checkpoint="must-not-advance", resource_scope="changes",
    ) == 1
    target = CollectorLeaseTarget("google_drive", namespace, "changes")
    acquired = await acquire_lease(db, target, generate_worker_id("gdrive-failure"), ttl_seconds=60)
    assert acquired.acquired and acquired.lease

    async def one_page(*_args, **_kwargs):
        return {
            "changes": [{"id": "change-fail", "fileId": "file-fail", "time": "2026-12-08T09:00:00Z", "file": {"id": "file-fail"}}],
            "newStartPageToken": "unsafe-next-token",
        }

    async def fail_persist(_events):
        raise RuntimeError("database insert failed")

    monkeypatch.setattr(collector, "_google_request", one_page)
    monkeypatch.setattr(collector, "_persist_page", fail_persist)
    with pytest.raises(RuntimeError, match="insert failed"):
        await collector._run_changes(
            db, {"account_namespace": namespace}, "access-token", lease=acquired.lease, scope="changes"
        )
    assert await get_cursor_checkpoint(db, "google_drive", "failure-subject", "changes") == "must-not-advance"
    await release_lease(db, acquired.lease)


@pytest.mark.asyncio
async def test_cloud_events_join_existing_event_collection_without_identity_inference(db, monkeypatch):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    namespace = account_namespace("google_drive", "event-subject")
    event = collector._change_event({
        "id": "event-stream-change",
        "fileId": "file-stream",
        "time": "2026-12-08T09:00:00Z",
        "file": {"id": "file-stream", "name": "report.pdf", "mimeType": "application/pdf"},
    }, namespace)
    assert event is not None
    assert await cloud_activity.persist_cloud_activity(event)
    assert not await cloud_activity.persist_cloud_activity(event)
    stored = await db.events.find_one({"event_id": cloud_activity.provider_event_identifier(event)})
    assert stored["saas_app"] == "google_drive"
    assert stored["user_id"] is None
    assert stored["source"] == "provider_api"
    assert stored["metadata"]["event_origin"] == "delta_metadata_state_change"
    assert stored["resource_name"] == "report.pdf"
    assert await db.events.count_documents({"event_id": stored["event_id"]}) == 1


@pytest.mark.asyncio
async def test_google_drive_events_appear_in_unified_live_activity_and_activity_endpoint(client, db, monkeypatch):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    await create_user("gdrive-live-admin", email="gdrive-live-admin@example.com", role="ADMIN")
    auth_login = await login(client, "gdrive-live-admin")
    namespace = account_namespace("google_drive", "live-activity-subject")

    event = collector._activity_event({
        "timestamp": "2026-12-08T10:15:00Z",
        "actions": [{"detail": {"edit": {}}}],
        "targets": [{"driveItem": {"name": "items/file-live-1", "title": "Q4_Budget.xlsx"}}],
    }, namespace)
    assert event is not None
    assert await cloud_activity.persist_cloud_activity(event)

    # Must appear in the existing unified /api/events endpoint consumed by Live Activity
    unified = await client.get(
        "/api/events",
        params={"saas_app": "google_drive"},
        headers=bearer(auth_login["access_token"]),
    )
    assert unified.status_code == 200, unified.text
    rows = unified.json()
    assert any(
        row["saas_app"] == "google_drive"
        and row["resource_name"] == "Q4_Budget.xlsx"
        and row["action"] == "MODIFY"
        and row["source"] == "provider_api"
        and row["user_id"] is None
        for row in rows
    )

    # Also accessible via admin /api/google-drive/activity querying the same unified collection
    activity_resp = await client.get(
        "/api/google-drive/activity",
        headers=bearer(auth_login["access_token"]),
    )
    assert activity_resp.status_code == 200, activity_resp.text
    body = activity_resp.json()
    assert body["count"] >= 1
    assert any(row["resource_name"] == "Q4_Budget.xlsx" for row in body["events"])


@pytest.mark.asyncio
async def test_persist_page_invokes_auto_risk_only_for_new_events_and_fails_open(db, monkeypatch):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    monkeypatch.setattr(collector, "get_database", lambda: db)
    monkeypatch.setattr(collector.settings, "AUTO_RISK_ENABLED", True)
    evaluated = []

    async def fake_eval(_db, ev_doc):
        evaluated.append(ev_doc["event_id"])

    monkeypatch.setattr(collector, "evaluate_persisted_endpoint_event", fake_eval)
    namespace = account_namespace("google_drive", "risk-subject")
    ev = collector._change_event({
        "id": "risk-change-1",
        "fileId": "file-risk-1",
        "time": "2026-12-08T11:00:00Z",
        "file": {"id": "file-risk-1", "name": "secrets_audit.docx"},
    }, namespace)
    assert ev is not None

    assert await collector._persist_page([ev]) == 1
    assert len(evaluated) == 1
    # Duplicate delivery must not re-run risk evaluation
    assert await collector._persist_page([ev]) == 1
    assert len(evaluated) == 1

    # Risk failure must fail open without failing event persistence
    ev2 = collector._change_event({
        "id": "risk-change-2",
        "fileId": "file-risk-2",
        "time": "2026-12-08T11:05:00Z",
        "file": {"id": "file-risk-2", "name": "plan.pdf"},
    }, namespace)
    async def failing_eval(_db, _ev_doc):
        raise RuntimeError("transient risk error")

    monkeypatch.setattr(collector, "evaluate_persisted_endpoint_event", failing_eval)
    assert await collector._persist_page([ev2]) == 1
    assert await db.events.find_one({"event_id": cloud_activity.provider_event_identifier(ev2)}) is not None


@pytest.mark.asyncio
async def test_google_drive_sync_endpoint_and_scheduler_clean_shutdown(client, db, monkeypatch):
    import asyncio

    await create_user("gdrive-sync-admin", email="gdrive-sync-admin@example.com", role="ADMIN")
    auth_login = await login(client, "gdrive-sync-admin")
    resp = await client.post("/api/google-drive/sync", headers=bearer(auth_login["access_token"]))
    assert resp.status_code == 200, resp.text
    assert resp.json()["accounts"] == 0

    cycles = []
    stop_event = asyncio.Event()

    async def fake_cycle():
        cycles.append(1)
        stop_event.set()
        return {"status": "degraded", "accounts": 1, "results": [{"status": "degraded"}]}

    monkeypatch.setattr(collector, "run_collector_cycle", fake_cycle)
    await collector.periodic_google_drive_scheduler(interval_seconds=60, stop_event=stop_event)
    assert len(cycles) == 1


@pytest.mark.asyncio
async def test_oauth_start_enforces_admin_csrf_and_conditional_mfa(client, db, monkeypatch):
    from app.core.mfa import compute_totp, encrypt_mfa_secret, generate_totp_secret

    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_CLIENT_ID", "client-id")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_CLIENT_SECRET", "client-secret")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_REDIRECT_URI", "https://backend.test/api/google-drive/oauth/callback")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_OAUTH_ACCOUNT_EMAIL", "allowed@gmail.com")
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")

    # 1. Unauthenticated request is rejected
    unauth = await client.post("/api/google-drive/oauth/start")
    assert unauth.status_code == 401

    # 2. Non-admin user is rejected
    await create_user("gdrive-regular-user", email="gdrive-regular@example.com", role="USER")
    user_login = await login(client, "gdrive-regular-user")
    non_admin = await client.post("/api/google-drive/oauth/start", headers=bearer(user_login["access_token"]))
    assert non_admin.status_code == 403

    # 3. Admin with MFA disabled succeeds without X-MFA-Code
    await create_user("gdrive-no-mfa-admin", email="gdrive-nomfa@example.com", role="ADMIN")
    no_mfa_login = await login(client, "gdrive-no-mfa-admin")
    ok_no_mfa = await client.post("/api/google-drive/oauth/start", headers=bearer(no_mfa_login["access_token"]))
    assert ok_no_mfa.status_code == 200, ok_no_mfa.text
    assert "authorization_url" in ok_no_mfa.json()

    # 4. Cookie-authenticated Admin still requires valid CSRF token
    csrf_fail = await client.post(
        "/api/google-drive/oauth/start",
        cookies={"access_token": no_mfa_login["access_token"], "csrf_token": "csrf-expected"},
    )
    assert csrf_fail.status_code == 403
    assert "CSRF" in csrf_fail.json()["detail"]

    csrf_ok = await client.post(
        "/api/google-drive/oauth/start",
        cookies={"access_token": no_mfa_login["access_token"], "csrf_token": "csrf-expected"},
        headers={"X-CSRF-Token": "csrf-expected"},
    )
    assert csrf_ok.status_code == 200, csrf_ok.text

    # 5. Admin with mfa_enabled=True but no configured secret is not locked out
    await db.users.update_one(
        {"user_id": "gdrive-no-mfa-admin"},
        {"$set": {"mfa_enabled": True, "mfa_secret_enc": None}},
    )
    ok_unconfigured = await client.post("/api/google-drive/oauth/start", headers=bearer(no_mfa_login["access_token"]))
    assert ok_unconfigured.status_code == 200, ok_unconfigured.text

    # 6. Admin with MFA enabled and configured requires a valid TOTP X-MFA-Code
    raw_secret = generate_totp_secret()
    await db.users.update_one(
        {"user_id": "gdrive-no-mfa-admin"},
        {"$set": {"mfa_enabled": True, "mfa_secret_enc": encrypt_mfa_secret(raw_secret)}},
    )
    missing_mfa = await client.post("/api/google-drive/oauth/start", headers=bearer(no_mfa_login["access_token"]))
    assert missing_mfa.status_code == 403
    assert "MFA" in missing_mfa.json()["detail"]

    bad_mfa = await client.post(
        "/api/google-drive/oauth/start",
        headers={**bearer(no_mfa_login["access_token"]), "X-MFA-Code": "000000"},
    )
    assert bad_mfa.status_code == 403

    valid_code = compute_totp(raw_secret)
    ok_mfa = await client.post(
        "/api/google-drive/oauth/start",
        headers={**bearer(no_mfa_login["access_token"]), "X-MFA-Code": valid_code},
    )
    assert ok_mfa.status_code == 200, ok_mfa.text
    query = parse_qs(urlparse(ok_mfa.json()["authorization_url"]).query)
    assert query["code_challenge_method"] == ["S256"]
    assert "state" in query and "nonce" in query


@pytest.mark.asyncio
async def test_changes_fields_valid_v3_structured_failure_diagnostics_and_recovery(db, monkeypatch, caplog):
    import httpx

    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    monkeypatch.setattr(collector, "get_database", lambda: db)
    monkeypatch.setattr(collector.settings, "AUTO_RISK_ENABLED", False)
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")

    namespace = await collector.save_oauth_account(
        db, subject="diag-recovery-subject", refresh_token="refresh-token-secret-xyz", connected_by="admin"
    )
    account = await db.system_config.find_one({"key": collector._oauth_key(namespace)})
    assert account is not None

    async def fake_access_token(_db, _account):
        return "access-token-secret-xyz"

    monkeypatch.setattr(collector, "get_access_token", fake_access_token)

    # First cycle: changes.watch succeeds, changes.list returns HTTP 400 with structured reason
    captured_changes_fields = []
    captured_activity_queries = []
    fail_changes = {"active": True}

    async def fake_google_request(method, url, access_token, *, params=None, json_body=None):
        operation = collector._operation_for_url(method, url)
        if operation == "changes.getStartPageToken":
            return {"startPageToken": "tok-1"}
        if operation == "changes.watch":
            return {"id": json_body["id"], "resourceId": "res-diag-1", "expiration": "4102444800000"}
        if operation == "changes.list":
            captured_changes_fields.append(params["fields"])
            if fail_changes["active"]:
                fake_resp = httpx.Response(
                    400,
                    json={
                        "error": {
                            "code": 400,
                            "message": "SENSITIVE_PROVIDER_MESSAGE_DO_NOT_LOG",
                            "errors": [{"reason": "invalidParameter"}],
                        }
                    },
                )
                raise collector.GoogleDriveCollectorError(
                    "Google API request failed with HTTP 400",
                    operation="changes.list",
                    http_status=400,
                    error_reason=collector._extract_google_error_reason(fake_resp),
                )
            return {
                "changes": [
                    {
                        "changeType": "file",
                        "fileId": "file-diag-1",
                        "time": "2026-12-09T09:00:00Z",
                        "removed": False,
                        "file": {"id": "file-diag-1", "name": "Recovered.docx", "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
                    }
                ],
                "newStartPageToken": "tok-2",
            }
        if operation == "activity.query":
            captured_activity_queries.append(json_body)
            return {"activities": []}
        raise AssertionError(f"Unexpected operation {operation}")

    monkeypatch.setattr(collector, "_google_request", fake_google_request)

    with caplog.at_level(logging.INFO, logger=collector.logger.name):
        degraded = await collector._process_account(db, account)

    assert degraded["status"] == "partial"
    assert degraded["changes_status"] == "degraded"
    assert degraded["activity_status"] == "healthy"
    assert captured_activity_queries
    assert captured_changes_fields
    # Verify invalid v2/activity fields are absent from Drive v3 changes.list fields
    change_fields = captured_changes_fields[0]
    assert "removedParents" not in change_fields
    assert "changes(id," not in change_fields
    assert "changeType" in change_fields and "fileId" in change_fields
    assert "lastModifyingUser(displayName,permissionId)" in change_fields

    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert "correlation_id=gdrive_" in logs
    assert "operation=changes.list" in logs
    assert "exception=GoogleDriveCollectorError" in logs
    assert "http_status=400" in logs
    assert "error_reason=invalidParameter" in logs
    assert "SENSITIVE_PROVIDER_MESSAGE_DO_NOT_LOG" not in logs
    assert "access-token-secret-xyz" not in logs
    assert "refresh-token-secret-xyz" not in logs

    health_degraded = await collector.get_collector_health(db)
    assert health_degraded["status"] == "partial"
    assert health_degraded["accounts"][0]["channel_status"] == "active"
    assert health_degraded["accounts"][0]["changes_error_reason"] == "invalidParameter"
    assert health_degraded["accounts"][0]["retry_count"] == 1

    # Second cycle: recovery succeeds, clears last_error_category, resets retry_count, persists event
    fail_changes["active"] = False
    account = await db.system_config.find_one({"key": collector._oauth_key(namespace)})
    recovered = await collector._process_account(db, account)
    assert recovered["status"] == "healthy"
    assert recovered["change_events"] == 1
    assert captured_activity_queries
    assert "time >= " in captured_activity_queries[0]["filter"]
    assert '"' not in captured_activity_queries[0]["filter"]

    health_ok = await collector.get_collector_health(db)
    assert health_ok["status"] == "healthy"
    assert health_ok["accounts"][0]["retry_count"] == 0
    assert health_ok["accounts"][0]["last_error_category"] is None
    assert health_ok["accounts"][0]["last_successful_collection"] is not None


@pytest.mark.asyncio
async def test_changes_success_with_activity_403_preserves_changes_and_reports_partial(db, monkeypatch, caplog):
    import httpx

    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    monkeypatch.setattr(collector, "get_database", lambda: db)
    monkeypatch.setattr(collector.settings, "AUTO_RISK_ENABLED", False)
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")

    # Verify ErrorInfo extraction prefers detailed reason over generic PERMISSION_DENIED
    resp_scope = httpx.Response(
        403,
        json={
            "error": {
                "code": 403,
                "status": "PERMISSION_DENIED",
                "message": "SECRET_ERROR_BODY_SHOULD_NOT_APPEAR",
                "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "ACCESS_TOKEN_SCOPE_INSUFFICIENT"}],
            }
        },
    )
    assert collector._extract_google_error_reason(resp_scope) == "ACCESS_TOKEN_SCOPE_INSUFFICIENT"
    assert collector._parse_granted_scopes("openid email https://www.googleapis.com/auth/drive.metadata.readonly") == {
        "drive_metadata_readonly": True,
        "drive_activity_readonly": False,
    }

    namespace = await collector.save_oauth_account(
        db, subject="partial-success-subject", refresh_token="refresh-secret-partial", connected_by="admin"
    )
    account = await db.system_config.find_one({"key": collector._oauth_key(namespace)})
    assert account is not None

    async def fake_access_token(_db, _account):
        return "access-secret-partial"

    monkeypatch.setattr(collector, "get_access_token", fake_access_token)

    mode = {"activity": "403"}

    async def fake_google_request(method, url, access_token, *, params=None, json_body=None):
        op = collector._operation_for_url(method, url)
        if op == "changes.getStartPageToken":
            return {"startPageToken": "p-start"}
        if op == "changes.watch":
            return {"id": json_body["id"], "resourceId": "res-partial-1", "expiration": "4102444800000"}
        if op == "changes.list":
            return {
                "changes": [
                    {
                        "changeType": "file",
                        "fileId": "file-partial-1",
                        "time": "2026-12-09T10:00:00Z",
                        "removed": False,
                        "file": {"id": "file-partial-1", "name": "LiveDoc.pdf", "mimeType": "application/pdf"},
                    }
                ],
                "newStartPageToken": "p-next",
            }
        if op == "activity.query":
            if mode["activity"] == "403":
                raise collector.GoogleDriveCollectorError(
                    "Google API request failed with HTTP 403",
                    operation="activity.query",
                    http_status=403,
                    error_reason=collector._extract_google_error_reason(resp_scope),
                )
            return {
                "activities": [
                    {
                        "timestamp": "2026-12-09T10:01:00Z",
                        "actions": [{"detail": {"rename": {"oldTitle": "Draft.pdf", "newTitle": "LiveDoc.pdf"}}}],
                        "targets": [{"driveItem": {"name": "items/file-partial-1", "title": "LiveDoc.pdf"}}],
                    }
                ]
            }
        raise AssertionError(f"Unexpected op {op}")

    monkeypatch.setattr(collector, "_google_request", fake_google_request)

    # 1. Changes succeeds + Activity 403 -> partial success, Changes event persisted, no synthetic download/view
    with caplog.at_level(logging.INFO, logger=collector.logger.name):
        cycle_partial = await collector.run_collector_cycle(db)

    assert cycle_partial["status"] == "partial"
    res = cycle_partial["results"][0]
    assert res["status"] == "partial"
    assert res["changes_status"] == "healthy"
    assert res["activity_status"] == "degraded"
    assert res["activity_http_status"] == 403
    assert res["activity_error_reason"] == "ACCESS_TOKEN_SCOPE_INSUFFICIENT"
    assert res["change_events"] == 1
    assert res["activity_events"] == 0

    stored_events = await db.events.find({"saas_app": "google_drive"}).to_list(length=20)
    assert len(stored_events) == 1
    assert stored_events[0]["resource_name"] == "LiveDoc.pdf"
    assert stored_events[0]["action"] == "MODIFY"
    assert stored_events[0]["action"] not in {"DOWNLOAD", "ACCESS"}

    health_partial = await collector.get_collector_health(db)
    assert health_partial["status"] == "partial"
    acct_health = health_partial["accounts"][0]
    assert acct_health["status"] == "partial"
    assert acct_health["changes_status"] == "healthy"
    assert acct_health["activity_status"] == "degraded"
    assert acct_health["activity_http_status"] == 403
    assert acct_health["activity_error_reason"] == "ACCESS_TOKEN_SCOPE_INSUFFICIENT"
    assert acct_health["retry_count"] == 1
    assert acct_health["last_successful_collection"] is not None

    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert "operation=activity.query" in logs
    assert "http_status=403" in logs
    assert "error_reason=ACCESS_TOKEN_SCOPE_INSUFFICIENT" in logs
    assert "SECRET_ERROR_BODY_SHOULD_NOT_APPEAR" not in logs
    assert "access-secret-partial" not in logs
    assert "refresh-secret-partial" not in logs

    # 2. Both Changes and Activity succeed -> healthy
    mode["activity"] = "ok"
    cycle_ok = await collector.run_collector_cycle(db)
    assert cycle_ok["status"] == "ok"
    assert cycle_ok["results"][0]["status"] == "healthy"
    assert cycle_ok["results"][0]["activity_status"] == "healthy"
    assert cycle_ok["results"][0]["activity_events"] == 1

    health_ok = await collector.get_collector_health(db)
    assert health_ok["status"] == "healthy"
    assert health_ok["accounts"][0]["activity_status"] == "healthy"
    assert health_ok["accounts"][0]["activity_http_status"] is None
    assert health_ok["accounts"][0]["activity_error_reason"] is None
    assert health_ok["accounts"][0]["last_error_category"] is None


@pytest.mark.asyncio
async def test_activity_actor_event_is_collected_even_when_changes_api_fails(db, monkeypatch):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    monkeypatch.setattr(collector, "get_database", lambda: db)
    monkeypatch.setattr(collector.settings, "AUTO_RISK_ENABLED", False)
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")
    namespace = await collector.save_oauth_account(
        db, subject="changes-outage-activity-subject", refresh_token="refresh-secret", connected_by="admin"
    )
    account = await db.system_config.find_one({"key": collector._oauth_key(namespace)})

    async def fake_access_token(_db, _account):
        return "access-secret"

    async def fake_google_request(method, url, access_token, *, params=None, json_body=None):
        operation = collector._operation_for_url(method, url)
        if operation == "changes.getStartPageToken":
            return {"startPageToken": "start-token"}
        if operation == "changes.watch":
            return {"id": json_body["id"], "resourceId": "resource", "expiration": "4102444800000"}
        if operation == "changes.list":
            raise collector.GoogleDriveCollectorError(
                "Google API request failed with HTTP 400", operation="changes.list",
                http_status=400, error_reason="invalidParameter",
            )
        if operation == "activity.query":
            return {"activities": [{
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actions": [{"detail": {"edit": {}}}],
                "actors": [{"user": {"knownUser": {"personName": "people/12345", "isCurrentUser": True}}}],
                "targets": [{"driveItem": {"name": "items/live-doc", "title": "Cross-Cloud Name Verification Test 20261215"}}],
            }]}
        raise AssertionError(f"Unexpected operation {operation}")

    async def fake_actor_names(_token, names):
        return {name: "Paranji Janardhan Vishal" for name in names}

    async def fake_current_actor_name(_token):
        return "Paranji Janardhan Vishal"

    monkeypatch.setattr(collector, "get_access_token", fake_access_token)
    monkeypatch.setattr(collector, "_google_request", fake_google_request)
    monkeypatch.setattr(collector, "_google_actor_names", fake_actor_names)
    monkeypatch.setattr(collector, "_google_current_actor_name", fake_current_actor_name)

    result = await collector._process_account(db, account)

    assert result["status"] == "partial"
    assert result["changes_status"] == "degraded"
    assert result["activity_status"] == "healthy"
    assert result["activity_events"] == 1
    stored = await db.events.find_one({"saas_app": "google_drive", "resource_name": "Cross-Cloud Name Verification Test 20261215"})
    assert stored is not None
    assert stored["event_type"] == "google_drive.file_modified"
    assert stored["metadata"]["google_actor_display_name"] == "Paranji Janardhan Vishal"
    assert stored["metadata"]["identity_status"] == "UNVERIFIED"


@pytest.mark.asyncio
async def test_activity_typeerror_diagnostic_log_records_traceback_without_secrets_or_pii(db, monkeypatch, caplog):
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    monkeypatch.setattr(collector, "get_database", lambda: db)
    monkeypatch.setattr(collector.settings, "AUTO_RISK_ENABLED", False)
    monkeypatch.setattr(collector.settings, "GOOGLE_DRIVE_WEBHOOK_URL", "https://backend.test/api/google-drive/webhooks/changes")

    namespace = await collector.save_oauth_account(
        db, subject="typeerror-diag-subject", refresh_token="refresh-secret-999999999999", connected_by="admin"
    )
    account = await db.system_config.find_one({"key": collector._oauth_key(namespace)})
    assert account is not None

    async def fake_access_token(_db, _account):
        return "ya29.access-token-secret-999999999999"

    monkeypatch.setattr(collector, "get_access_token", fake_access_token)

    async def fake_google_request(method, url, access_token, *, params=None, json_body=None):
        op = collector._operation_for_url(method, url)
        if op == "changes.getStartPageToken":
            return {"startPageToken": "tok-diag-1"}
        if op == "changes.watch":
            return {"id": json_body["id"], "resourceId": "res-diag-tb", "expiration": "4102444800000"}
        if op == "changes.list":
            return {"changes": [], "newStartPageToken": "tok-diag-2"}
        raise AssertionError(f"Unexpected op {op}")

    monkeypatch.setattr(collector, "_google_request", fake_google_request)

    async def failing_run_activity(*_args, **_kwargs):
        raise TypeError(
            "'NoneType' object is not subscriptable while reading 'Confidential_Payroll_2026.pdf' "
            "for people/1092837465 alice@gmail.com Authorization: Bearer ya29.leaked_header_token_1234567890 "
            "client_secret=super-secret-oauth-val https://drive.google.com/file/d/secret123"
        )

    monkeypatch.setattr(collector, "_run_activity", failing_run_activity)

    with caplog.at_level(logging.WARNING, logger=collector.logger.name):
        result = await collector._process_account(db, account)

    assert result["status"] == "partial"
    assert result["changes_status"] == "healthy"
    assert result["activity_status"] == "degraded"

    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert "correlation_id=gdrive_" in logs
    assert "operation=activity.query" in logs
    assert "exception=TypeError" in logs
    assert "message='NoneType' object is not subscriptable" in logs
    assert "traceback=" in logs
    assert "in _process_account" in logs
    assert "in failing_run_activity" in logs

    for forbidden in (
        "Confidential_Payroll_2026.pdf",
        "people/1092837465",
        "alice@gmail.com",
        "ya29.leaked_header_token_1234567890",
        "ya29.access-token-secret-999999999999",
        "refresh-secret-999999999999",
        "super-secret-oauth-val",
        "https://drive.google.com/file/d/secret123",
    ):
        assert forbidden not in logs, f"Sensitive value leaked in diagnostic log: {forbidden}"


@pytest.mark.asyncio
async def test_realistic_drive_activity_persists_with_single_arg_log_event_and_unified_events_api(client, db, monkeypatch):
    """Ensure persist_cloud_activity works with production 1-arg monitoring.log_event(event_data)."""
    monkeypatch.setattr(monitoring, "get_database", lambda: db)
    monkeypatch.setattr(collector, "get_database", lambda: db)
    monkeypatch.setattr(collector.settings, "AUTO_RISK_ENABLED", False)

    real_log_event = monitoring.log_event

    async def single_arg_log_event(event_data):
        return await real_log_event(event_data)

    monkeypatch.setattr(monitoring, "log_event", single_arg_log_event)

    await create_user("gdrive-prod-sig-admin", email="gdrive-prodsig@example.com", role="ADMIN")
    auth_login = await login(client, "gdrive-prod-sig-admin")

    namespace = account_namespace("google_drive", "prod-sig-subject")
    assert await save_collector_state(
        db, "google_drive", "prod-sig-subject", CollectorStateUpdate(status="idle"),
        expected_revision=0, cursor_checkpoint="prod-tok-1", resource_scope="changes",
    ) == 1
    target = CollectorLeaseTarget("google_drive", namespace, "changes")
    acquired = await acquire_lease(db, target, generate_worker_id("gdrive-prodsig"), ttl_seconds=60)
    assert acquired.acquired and acquired.lease

    async def fake_google_request(method, url, access_token, *, params=None, json_body=None):
        assert collector._operation_for_url(method, url) == "activity.query"
        return {
            "activities": [
                {
                    "primaryActionDetail": {"edit": {}},
                    "actors": [{"user": {"knownUser": {"personName": "people/104567890123456789012", "isCurrentUser": True}}}],
                    "actions": [{"detail": {"edit": {}}}],
                    "targets": [
                        {
                            "driveItem": {
                                "name": "items/1AbCdEfGhIjKlMnOpQrStUvWxYz",
                                "title": "Capstone_Architecture_Final.pdf",
                                "driveFile": {},
                            }
                        }
                    ],
                    "timestamp": "2026-12-09T10:30:00Z",
                }
            ]
        }

    monkeypatch.setattr(collector, "_google_request", fake_google_request)

    count = await collector._run_activity(
        db, {"account_namespace": namespace}, "access-token", lease=acquired.lease, scope="changes"
    )
    await release_lease(db, acquired.lease)
    assert count == 1

    resp = await client.get(
        "/api/events",
        params={"saas_app": "google_drive"},
        headers=bearer(auth_login["access_token"]),
    )
    assert resp.status_code == 200, resp.text
    rows = resp.json()
    matched = [r for r in rows if r.get("resource_name") == "Capstone_Architecture_Final.pdf"]
    assert len(matched) == 1
    ev = matched[0]
    assert ev["saas_app"] == "google_drive"
    assert ev["source"] == "provider_api"
    assert ev["action"] == "MODIFY"
    assert ev["event_type"] == "google_drive.file_modified"
    assert ev["resource_id"] == "1AbCdEfGhIjKlMnOpQrStUvWxYz"
    assert ev["user_id"] is None
    assert ev["device_id"] is None
    assert ev["metadata"]["provider_label"] == "Google Drive"
    assert ev["metadata"]["actor_id"] == "people/104567890123456789012"
    assert ev["metadata"]["event_origin"] == "provider_activity"
    assert ev["timestamp"].startswith("2026-12-09T10:30:00")
