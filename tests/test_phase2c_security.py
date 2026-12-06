"""Phase 2C security remediation tests: legacy cursor ownership, migration CAS,
account-scoped Graph event IDs, immutable account identity, and restart-safe cleanup."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.graph_delta_sync import (
    CursorRevisionConflictError,
    MissingImmutableAccountIdentityError,
    _cursor_config_key,
    _cursor_account_scope,
    _legacy_cursor_config_key,
    _legacy_owner_mapping_key,
    _legacy_ownership_is_verified,
    _load_delta_cursor_state,
    build_graph_event_id,
    load_delta_cursor,
    save_delta_cursor,
    sync_drive_delta,
)
from app.services.onedrive import OneDriveService
from app.services.provider_identity import account_namespace


def _org_service(tenant_id: str, drive_id: str = "drv-1") -> OneDriveService:
    svc = OneDriveService(
        tenant_id=tenant_id,
        client_id="client-id",
        client_secret="client-secret",
        drive_id=drive_id,
    )
    svc._token = "fake-tok"
    svc._token_expires_at = 9_999_999_999
    return svc


def _make_change(
    *,
    provider_file_id: str = "file-1",
    name: str = "Q4.xlsx",
    action: str = "MODIFY",
    ts: datetime | None = None,
    drive_id: str = "drv-1",
    tenant_id: str | None = None,
    site_id: str | None = None,
    web_url: str | None = None,
):
    now = ts or datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    return {
        "file_id": f"onedrive_{provider_file_id}",
        "provider_file_id": provider_file_id,
        "action": action,
        "actor_email": None,
        "timestamp": now,
        "deleted": False,
        "shared": False,
        "file_record": {
            "id": f"onedrive_{provider_file_id}",
            "provider_file_id": provider_file_id,
            "name": name,
            "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "size": 1024,
            "source": "onedrive",
            "drive_id": drive_id,
            "tenant_id": tenant_id,
            "site_id": site_id,
            "webUrl": web_url,
        },
    }


# ---------------------------------------------------------------------------
# STEP 2: Legacy Graph Cursor Ownership & Quarantine
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ambiguous_legacy_cursor_is_quarantined_and_never_claimed_by_wrong_or_racing_accounts(db):
    """Unscoped legacy cursors must be quarantined, preserved intact, and never claimed by racing accounts."""
    legacy_key = _legacy_cursor_config_key("shared-legacy-drv")
    legacy_val = "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=SECRET_AMBIGUOUS"
    await db.system_config.insert_one({"key": legacy_key, "delta_link": legacy_val})

    scope_a = account_namespace("microsoft_graph", "tenant:acct-a")
    scope_b = account_namespace("microsoft_graph", "tenant:acct-b")

    # Two accounts race for the same unscoped legacy cursor
    res_a, res_b = await asyncio.gather(
        load_delta_cursor(db, drive_id="shared-legacy-drv", account_id=scope_a),
        load_delta_cursor(db, drive_id="shared-legacy-drv", account_id=scope_b),
    )
    assert res_a is None
    assert res_b is None

    # Ambiguous legacy doc is quarantined non-destructively (cursor preserved, never assigned)
    legacy_doc = await db.system_config.find_one({"key": legacy_key})
    assert legacy_doc["quarantined"] is True
    assert legacy_doc["quarantine_reason"] == "ambiguous_legacy_ownership"
    assert legacy_doc["delta_link"] == legacy_val
    assert "account_namespace" not in legacy_doc

    # Neither account created a scoped cursor from the ambiguous legacy record
    assert await db.system_config.find_one({"key": _cursor_config_key("shared-legacy-drv", scope_a)}) is None
    assert await db.system_config.find_one({"key": _cursor_config_key("shared-legacy-drv", scope_b)}) is None


@pytest.mark.asyncio
async def test_legacy_cursor_migrates_only_with_verified_provenance_or_explicit_operator_mapping(db):
    """Migration succeeds with verified tenant_id or explicit operator mapping; wrong account is denied."""
    # Case 1: Trustworthy tenant_id provenance on legacy doc
    key_t = _legacy_cursor_config_key("drv-tenant-prov")
    await db.system_config.insert_one({
        "key": key_t,
        "tenant_id": "tenant-verified-1",
        "delta_link": "https://graph.microsoft.com/delta?token=ver1",
    })
    wrong_scope = account_namespace("microsoft_graph", "tenant:tenant-other")
    right_scope = account_namespace("microsoft_graph", "tenant:tenant-verified-1")

    assert await load_delta_cursor(db, drive_id="drv-tenant-prov", account_id=wrong_scope) is None
    assert await load_delta_cursor(db, drive_id="drv-tenant-prov", account_id=right_scope) == "https://graph.microsoft.com/delta?token=ver1"

    # Case 2: Explicit operator mapping in system_config
    key_op = _legacy_cursor_config_key("drv-operator-map")
    op_scope = account_namespace("microsoft_graph", "user:graph-user-42")
    await db.system_config.insert_one({"key": key_op, "delta_link": "https://graph.microsoft.com/delta?token=op42"})
    await db.system_config.insert_one({
        "key": _legacy_owner_mapping_key(key_op),
        "account_namespace": op_scope,
        "verified_by": "admin",
        "ownership_provenance": "operator_review",
    })
    assert await load_delta_cursor(db, drive_id="drv-operator-map", account_id=op_scope) == "https://graph.microsoft.com/delta?token=op42"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_mapping", [
    {"verified_by": "   "},
    {"verified_by": True},
    {"verified_by": None},
    {"verified_by": "operator", "revoked": True},
    {"verified_by": "operator", "active": False},
    {"verified_by": "operator", "account_namespace": "sha256:bad"},
    {"verified_by": "operator", "account_namespace": "sha256:" + "A" * 64},
    {"verified_by": "operator", "key": "wrong-key"},
    {"verified_by": "operator", "ownership_provenance": "unknown"},
])
async def test_malformed_operator_ownership_mappings_never_authorize(db, bad_mapping):
    legacy_key = _legacy_cursor_config_key("drv-bad-owner")
    scope = account_namespace("microsoft_graph", "tenant:strict-map")
    await db.system_config.insert_one({"key": legacy_key, "delta_link": "opaque-cursor"})
    mapping = {
        "key": _legacy_owner_mapping_key(legacy_key),
        "account_namespace": scope,
        "verified_by": "reviewer",
        "ownership_provenance": "operator_review",
        "active": True,
        "revoked": False,
    }
    mapping.update(bad_mapping)
    await db.system_config.insert_one(mapping)
    legacy_doc = await db.system_config.find_one({"key": legacy_key})
    assert not await _legacy_ownership_is_verified(db, legacy_key, legacy_doc, scope)


@pytest.mark.asyncio
async def test_scope_argument_without_verified_operator_record_does_not_authorize(db):
    legacy_key = _legacy_cursor_config_key("drv-scope-assertion")
    scope = account_namespace("microsoft_graph", "tenant:scope-assertion")
    await db.system_config.insert_one({"key": legacy_key, "delta_link": "opaque-cursor"})
    legacy_doc = await db.system_config.find_one({"key": legacy_key})
    assert not await _legacy_ownership_is_verified(
        db, legacy_key, legacy_doc, scope, verified_legacy_owner_scope=scope,
    )


@pytest.mark.parametrize("invalid_scope", [
    "sha256:", "sha256:bad", "sha256:" + "A" * 64, " sha256:" + "a" * 64,
    "sha256:" + "a" * 63, "prefix:sha256:" + "a" * 64, 17, None,
])
def test_cursor_scope_requires_exact_lowercase_sha256_namespace(invalid_scope):
    with pytest.raises(MissingImmutableAccountIdentityError):
        _cursor_account_scope(invalid_scope)


def test_legacy_cursor_key_honors_custom_service_instances():
    service_a = _org_service("tenant-a", drive_id="drive-a")
    service_b = _org_service("tenant-b", drive_id="drive-b")
    assert _legacy_cursor_config_key(service=service_a) == "onedrive_delta_drive-a"
    assert _legacy_cursor_config_key(service=service_b) == "onedrive_delta_drive-b"
    assert _legacy_cursor_config_key("", service=service_a) == "onedrive_delta_drive-a"


# ---------------------------------------------------------------------------
# STEP 3: Migration Concurrency & Strict Compare-and-Set
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_migration_cas_rejects_stale_write_when_newer_checkpoint_appears(db):
    """If a newer scoped checkpoint appears between lookup and migration write, migration must fail and preserve it."""
    scope = account_namespace("microsoft_graph", "tenant:cas-race")
    legacy_key = _legacy_cursor_config_key("drv-cas")
    dest_key = _cursor_config_key("drv-cas", scope)

    await db.system_config.insert_one({
        "key": legacy_key,
        "account_namespace": scope,
        "delta_link": "https://graph.microsoft.com/delta?token=OLD_LEGACY",
    })

    # Inject a racing newer v2 checkpoint right after legacy ownership check and before migration write
    from app.services import graph_delta_sync as gds

    orig_verify = gds._legacy_ownership_is_verified
    injected = False

    async def racing_verify(*args, **kwargs):
        nonlocal injected
        ok = await orig_verify(*args, **kwargs)
        if ok and not injected:
            injected = True
            await save_delta_cursor(
                db,
                "https://graph.microsoft.com/delta?token=NEWER_CHECKPOINT",
                drive_id="drv-cas",
                account_id=scope,
                expected_revision=0,
            )
        return ok

    with patch.object(gds, "_legacy_ownership_is_verified", side_effect=racing_verify):
        with pytest.raises(CursorRevisionConflictError):
            await _load_delta_cursor_state(db, drive_id="drv-cas", account_id=scope)

    # Newer checkpoint must remain intact at revision 1
    current = await load_delta_cursor(db, drive_id="drv-cas", account_id=scope)
    assert current == "https://graph.microsoft.com/delta?token=NEWER_CHECKPOINT"
    dest_doc = await db.system_config.find_one({"key": dest_key})
    assert dest_doc["revision"] == 1


@pytest.mark.asyncio
async def test_concurrent_migrations_and_initial_insert_race(db):
    """A deterministic barrier makes both workers observe absence before either CAS writes.

    Uses a thin DB/collection proxy so synchronization works identically against both
    MockDatabase and real Motor AsyncIOMotorDatabase (where db.system_config returns a
    fresh collection wrapper on each attribute access).
    """
    scope = account_namespace("microsoft_graph", "tenant:cas-concurrent")
    legacy_key = _legacy_cursor_config_key("drv-conc-mig")
    await db.system_config.insert_one({
        "key": legacy_key,
        "account_namespace": scope,
        "delta_link": "https://graph.microsoft.com/delta?token=MIG_ONCE",
    })

    dest_key = _cursor_config_key("drv-conc-mig", scope)
    barrier = asyncio.Barrier(2)
    observed_absent = 0

    class _SynchronizedCollection:
        def __init__(self, inner):
            self._inner = inner

        async def find_one(self, query=None, *args, **kwargs):
            nonlocal observed_absent
            if isinstance(query, dict) and query.get("key") == dest_key and observed_absent < 2:
                result = await self._inner.find_one(query, *args, **kwargs)
                if result is None:
                    observed_absent += 1
                    await barrier.wait()
                return result
            return await self._inner.find_one(query, *args, **kwargs)

        def __getattr__(self, name):
            return getattr(self._inner, name)

    class _SynchronizedDB:
        def __init__(self, inner):
            self._inner = inner
            self.system_config = _SynchronizedCollection(inner.system_config)

        def __getattr__(self, name):
            return getattr(self._inner, name)

    sync_db = _SynchronizedDB(db)
    results = await asyncio.gather(
        _load_delta_cursor_state(sync_db, drive_id="drv-conc-mig", account_id=scope),
        _load_delta_cursor_state(sync_db, drive_id="drv-conc-mig", account_id=scope),
        return_exceptions=True,
    )
    migrations = [r for r in results if not isinstance(r, Exception) and r[0] == "https://graph.microsoft.com/delta?token=MIG_ONCE"]
    conflicts = [r for r in results if isinstance(r, CursorRevisionConflictError)]
    no_cursor_losers = [r for r in results if r == (None, 0)]
    assert observed_absent == 2
    assert len(migrations) == 1
    assert len(conflicts) + len(no_cursor_losers) == 1
    assert await load_delta_cursor(db, drive_id="drv-conc-mig", account_id=scope) == "https://graph.microsoft.com/delta?token=MIG_ONCE"
    dest_doc = await db.system_config.find_one({"key": dest_key})
    assert dest_doc is not None and dest_doc["revision"] == 1
    assert not await save_delta_cursor(db, "https://graph.microsoft.com/delta?token=STALE", drive_id="drv-conc-mig", account_id=scope, expected_revision=0)
    assert await load_delta_cursor(db, drive_id="drv-conc-mig", account_id=scope) == "https://graph.microsoft.com/delta?token=MIG_ONCE"


# ---------------------------------------------------------------------------
# STEP 4: Account-Scoped Graph Event IDs & Historical Compatibility
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_account_scoped_graph_event_ids_prevent_cross_account_and_cross_drive_collisions(db):
    """Same file/action/timestamp across two accounts or two drives never collide; same-account replay deduplicates."""
    ts = datetime(2026, 12, 6, 11, 0, 0, tzinfo=timezone.utc)
    svc_a = _org_service("tenant-alpha", drive_id="drv-shared")
    svc_b = _org_service("tenant-beta", drive_id="drv-shared")
    change_a = _make_change(provider_file_id="same-item", ts=ts, drive_id="drv-shared", tenant_id="tenant-alpha")
    change_b = _make_change(provider_file_id="same-item", ts=ts, drive_id="drv-shared", tenant_id="tenant-beta")

    with patch.object(svc_a, "get_delta_events", return_value=([change_a], "https://graph/delta?t=a1")), \
         patch.object(svc_a, "sync_token_state_to_db"):
        r_a1 = await sync_drive_delta(db, service=svc_a)
        r_a2 = await sync_drive_delta(db, service=svc_a)  # same-account replay

    with patch.object(svc_b, "get_delta_events", return_value=([change_b], "https://graph/delta?t=b1")), \
         patch.object(svc_b, "sync_token_state_to_db"):
        r_b1 = await sync_drive_delta(db, service=svc_b)

    assert r_a1["events_ingested"] == 1
    assert r_a2["events_ingested"] == 0 and r_a2["duplicates"] == 1
    assert r_b1["events_ingested"] == 1
    assert await db.events.count_documents({"resource_id": "onedrive_same-item"}) == 2

    # Multiple drives in one tenant must also produce distinct event IDs
    scope_a = svc_a.account_namespace
    ev_drv1 = build_graph_event_id(account_scope=scope_a, provider_file_id="f1", action="MODIFY", timestamp=ts, drive_id="drv-1")
    ev_drv2 = build_graph_event_id(account_scope=scope_a, provider_file_id="f1", action="MODIFY", timestamp=ts, drive_id="drv-2")
    assert ev_drv1 != ev_drv2
    assert "tenant-alpha" not in ev_drv1


@pytest.mark.asyncio
async def test_historical_event_replay_with_and_without_provenance(db):
    """Historical event with matching provenance deduplicates; historical event without provenance is preserved untouched."""
    ts = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    legacy_id = f"msgraph_hist-item_modify_{int(ts.timestamp())}"

    # 1. Historical event WITH matching tenant_id provenance -> deduplicates cleanly
    await db.events.insert_one({
        "event_id": legacy_id,
        "event_type": "onedrive.delta_modify",
        "saas_app": "onedrive",
        "source": "provider_api",
        "action": "MODIFY",
        "timestamp": ts,
        "metadata": {"tenant_id": "tenant-hist", "drive_id": "drv-h"},
    })
    svc_hist = _org_service("tenant-hist", drive_id="drv-h")
    ch_hist = _make_change(provider_file_id="hist-item", ts=ts, drive_id="drv-h", tenant_id="tenant-hist")
    with patch.object(svc_hist, "get_delta_events", return_value=([ch_hist], "https://graph/delta?t=h1")), \
         patch.object(svc_hist, "sync_token_state_to_db"):
        res_hist = await sync_drive_delta(db, service=svc_hist)
    assert res_hist["events_ingested"] == 0 and res_hist["duplicates"] == 1
    assert await db.events.count_documents({}) == 1

    # 2. Historical event WITHOUT account provenance -> preserved untouched AND new scoped event persisted
    legacy_unprov_id = f"msgraph_unprov-item_modify_{int(ts.timestamp())}"
    await db.events.insert_one({
        "event_id": legacy_unprov_id,
        "event_type": "onedrive.delta_modify",
        "saas_app": "onedrive",
        "source": "provider_api",
        "action": "MODIFY",
        "timestamp": ts,
        "metadata": {},
    })
    ch_unprov = _make_change(provider_file_id="unprov-item", ts=ts, drive_id="drv-h", tenant_id="tenant-hist")
    with patch.object(svc_hist, "get_delta_events", return_value=([ch_unprov], "https://graph/delta?t=h2")), \
         patch.object(svc_hist, "sync_token_state_to_db"):
        res_unprov = await sync_drive_delta(db, service=svc_hist)
    assert res_unprov["events_ingested"] == 1
    # Original unattributed historical document was never overwritten or deleted
    assert await db.events.find_one({"event_id": legacy_unprov_id}) is not None

    # Matching tenant alone is insufficient when historical drive provenance is absent.
    legacy_no_drive_id = f"msgraph_no-drive-item_modify_{int(ts.timestamp())}"
    await db.events.insert_one({
        "event_id": legacy_no_drive_id,
        "event_type": "onedrive.delta_modify",
        "saas_app": "onedrive",
        "source": "provider_api",
        "action": "MODIFY",
        "timestamp": ts,
        "metadata": {"tenant_id": "tenant-hist"},
    })
    ch_no_drive = _make_change(provider_file_id="no-drive-item", ts=ts, drive_id="drv-h", tenant_id="tenant-hist")
    with patch.object(svc_hist, "get_delta_events", return_value=([ch_no_drive], "https://graph/delta?t=h3")), \
         patch.object(svc_hist, "sync_token_state_to_db"):
        res_no_drive = await sync_drive_delta(db, service=svc_hist)
    assert res_no_drive["events_ingested"] == 1
    assert await db.events.find_one({"event_id": legacy_no_drive_id}) is not None


# ---------------------------------------------------------------------------
# STEP 5: Immutable Account Identity — Fail Closed
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_immutable_identity_rejects_email_upn_site_hostname_and_detects_refresh_change(db):
    """Email/UPN/site_id/webUrl hostname must never produce an account namespace; identity change aborts sync."""
    # 1. Delegated /me/drive returning email/UPN ONLY (no immutable user id) -> account_namespace stays None
    personal = OneDriveService(client_id="cid", client_secret="csec", authority="consumers")
    drive_resp = MagicMock(status_code=200)
    drive_resp.raise_for_status.return_value = None
    drive_resp.json.return_value = {
        "id": "drv-personal",
        "driveType": "personal",
        "owner": {"user": {"email": "alice@gmail.com", "userPrincipalName": "alice@gmail.com"}},
    }
    me_resp = MagicMock(status_code=200)
    me_resp.json.return_value = {"mail": "alice@gmail.com", "userPrincipalName": "alice@gmail.com"}

    with patch("app.services.onedrive.requests.get", side_effect=[drive_resp, me_resp]):
        personal._discover_personal_drive("access-tok")
    assert personal.account_namespace is None

    # 2. Missing immutable identity fails closed (even if changes contain site_id and webUrl hostname)
    change_with_site_host = _make_change(
        provider_file_id="f-site",
        site_id="contoso.sharepoint.com,s1,w1",
        web_url="https://contoso.sharepoint.com/sites/Eng/doc.pdf",
    )
    with patch.object(personal, "get_delta_events", return_value=([change_with_site_host], "https://graph/delta?t=x")) as mock_delta:
        with pytest.raises(MissingImmutableAccountIdentityError):
            await sync_drive_delta(db, service=personal)
    mock_delta.assert_not_called()
    assert await db.events.count_documents({}) == 0
    assert await db.system_config.count_documents({
        "$or": [
            {"delta_link": {"$exists": True}},
            {"delta_link_enc": {"$exists": True}},
            {"cursor_checkpoint_enc": {"$exists": True}},
        ]
    }) == 0

    # 3. Identity changing mid-sync during token refresh aborts cursor & event write
    svc_shift = _org_service("tenant-before", drive_id="drv-shift")

    def shifting_delta(delta_link=None):
        svc_shift._account_namespace = account_namespace("microsoft_graph", "tenant:tenant-after")
        return [_make_change(provider_file_id="f-shift", drive_id="drv-shift")], "https://graph/delta?t=shift"

    with patch.object(svc_shift, "get_delta_events", side_effect=shifting_delta), \
         patch.object(svc_shift, "sync_token_state_to_db"):
        with pytest.raises(CursorRevisionConflictError):
            await sync_drive_delta(db, service=svc_shift)
    assert await db.events.count_documents({}) == 0
    assert await db.system_config.count_documents({
        "$or": [
            {"delta_link": {"$exists": True}},
            {"delta_link_enc": {"$exists": True}},
            {"cursor_checkpoint_enc": {"$exists": True}},
        ]
    }) == 0


@pytest.mark.asyncio
async def test_refresh_identity_mismatch_writes_no_events_or_cursor(db):
    """A refresh that authenticates a different account aborts before event/cursor persistence."""
    from app.services.provider_identity import account_namespace

    service = OneDriveService(
        client_id="cid", client_secret="csec", auth_mode="delegated",
        authority="consumers", drive_id="drive-account-a",
    )
    service._token = "expired-access"
    service._refresh_token = "account-a-refresh"
    service._token_expires_at = 0
    service._account_namespace = account_namespace("microsoft_graph", "user:account-a")
    service._account_namespace_version = 2
    token_response = MagicMock(status_code=200)
    token_response.raise_for_status = MagicMock()
    token_response.json.return_value = {"access_token": "rotated-access", "refresh_token": "rotated-refresh"}
    me_response = MagicMock(status_code=200)
    me_response.raise_for_status = MagicMock()
    me_response.json.return_value = {"id": "account-b"}

    with patch("app.services.onedrive.requests.post", return_value=token_response), \
         patch("app.services.onedrive.requests.get", return_value=me_response), \
         patch.object(service, "get_delta_events", side_effect=lambda *a, **kw: service._refresh_delegated_token()), \
         patch.object(service, "sync_token_state_to_db", new_callable=AsyncMock):
        with pytest.raises(RuntimeError, match="identity changed"):
            await sync_drive_delta(db, service=service)

    assert await db.events.count_documents({}) == 0
    assert await db.system_config.count_documents({
        "$or": [
            {"delta_link": {"$exists": True}},
            {"delta_link_enc": {"$exists": True}},
            {"cursor_checkpoint_enc": {"$exists": True}},
        ]
    }) == 0
    assert service._account_namespace is None


@pytest.mark.asyncio
async def test_hydrated_legacy_v1_delegated_namespace_fails_closed_for_direct_cursor_helpers(db):
    """Hydrated Phase 2B email-derived v1 delegated namespaces must return None and fail closed on direct cursor helpers."""
    from app.core.security import encrypt_oauth_secret
    from app.services.onedrive import ONEDRIVE_TOKEN_CONFIG_KEY

    legacy_email_scope = account_namespace("microsoft_graph", "alice@example.test")
    await db.system_config.insert_one({
        "key": ONEDRIVE_TOKEN_CONFIG_KEY,
        "auth_mode": "delegated",
        "access_token_enc": encrypt_oauth_secret("legacy-access"),
        "refresh_token_enc": encrypt_oauth_secret("legacy-refresh"),
        "expires_at": 9_999_999_999,
        "drive_id": "drv-v1",
        "drive_type": "personal",
        "account_namespace": legacy_email_scope,
        # No account_namespace_version -> hydrated as legacy v1
    })

    svc = OneDriveService(client_id="cid", client_secret="csec", auth_mode="delegated", authority="consumers")
    assert await svc.hydrate_from_mongodb(db) is True
    assert svc._account_namespace_version == 1
    # Must fail closed: never expose mutable v1 namespace
    assert svc.account_namespace is None

    # Direct cursor helpers fail closed until immutable Graph identity is established
    with pytest.raises(MissingImmutableAccountIdentityError):
        await load_delta_cursor(db, drive_id="drv-v1", service=svc)
    with pytest.raises(MissingImmutableAccountIdentityError):
        await save_delta_cursor(db, "https://graph.microsoft.com/delta?token=nope", drive_id="drv-v1", service=svc)

    # Missing Graph user id during discovery keeps namespace None and prevents cursor access
    drive_no_id = MagicMock(status_code=200)
    drive_no_id.raise_for_status.return_value = None
    drive_no_id.json.return_value = {"id": "drv-v1", "driveType": "personal", "owner": {"user": {"email": "alice@example.test"}}}
    me_no_id = MagicMock(status_code=200)
    me_no_id.json.return_value = {"mail": "alice@example.test"}
    with patch("app.services.onedrive.requests.get", side_effect=[drive_no_id, me_no_id]):
        svc._discover_personal_drive("legacy-access")
    assert svc.account_namespace is None
    with pytest.raises(MissingImmutableAccountIdentityError):
        await load_delta_cursor(db, drive_id="drv-v1", service=svc)

    # Successful immutable Graph identity discovery establishes v2 namespace and enables cursor operations
    drive_with_id = MagicMock(status_code=200)
    drive_with_id.raise_for_status.return_value = None
    drive_with_id.json.return_value = {
        "id": "drv-v1",
        "driveType": "personal",
        "owner": {"user": {"id": "immutable-graph-user-99", "email": "alice@example.test"}},
    }
    with patch("app.services.onedrive.requests.get", return_value=drive_with_id):
        svc._discover_personal_drive("legacy-access")
    expected_v2 = account_namespace("microsoft_graph", "user:immutable-graph-user-99")
    assert svc._account_namespace_version == 2
    assert svc.account_namespace == expected_v2
    assert svc.account_namespace != legacy_email_scope
    assert await save_delta_cursor(db, "https://graph.microsoft.com/delta?token=v2-ok", drive_id="drv-v1", service=svc, expected_revision=0) is True
    assert await load_delta_cursor(db, drive_id="drv-v1", service=svc) == "https://graph.microsoft.com/delta?token=v2-ok"

    # Organizational tenant namespace remains valid without delegated discovery
    org_svc = _org_service("tenant-org-valid", drive_id="drv-org")
    assert org_svc.account_namespace == account_namespace("microsoft_graph", "tenant:tenant-org-valid")
    assert await save_delta_cursor(db, "https://graph.microsoft.com/delta?token=org-ok", service=org_svc, expected_revision=0) is True
    assert await load_delta_cursor(db, service=org_svc) == "https://graph.microsoft.com/delta?token=org-ok"


# ---------------------------------------------------------------------------
# STEP 6: Restart-Safe Plaintext Cleanup
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_restart_safe_plaintext_cleanup_and_changed_source_preservation(db):
    """Cleanup resumes after restart when source matches; preserves source if changed or quarantined."""
    scope = account_namespace("microsoft_graph", "tenant:cleanup-test")
    legacy_key = _legacy_cursor_config_key("drv-cleanup")
    original_plain = "https://graph.microsoft.com/delta?token=CLEAN_ME"
    await db.system_config.insert_one({
        "key": legacy_key,
        "account_namespace": scope,
        "delta_link": original_plain,
    })

    # Simulate crash after writing v2 destination but BEFORE removing legacy plaintext
    cursor, rev = await _load_delta_cursor_state(
        db,
        drive_id="drv-cleanup",
        account_id=scope,
        simulate_crash_before_cleanup=True,
    )
    assert cursor == original_plain and rev == 1
    assert (await db.system_config.find_one({"key": legacy_key})).get("delta_link") == original_plain

    # Simulate restart: next load resumes conditional cleanup and removes plaintext
    cursor2, _ = await _load_delta_cursor_state(db, drive_id="drv-cleanup", account_id=scope)
    assert cursor2 == original_plain
    assert "delta_link" not in (await db.system_config.find_one({"key": legacy_key}))

    # Now test changed source before cleanup: source must be preserved untouched
    legacy_key_chg = _legacy_cursor_config_key("drv-cleanup-changed")
    await db.system_config.insert_one({
        "key": legacy_key_chg,
        "account_namespace": scope,
        "delta_link": "https://graph.microsoft.com/delta?token=V1",
    })
    await _load_delta_cursor_state(
        db,
        drive_id="drv-cleanup-changed",
        account_id=scope,
        simulate_crash_before_cleanup=True,
    )
    # Concurrent writer updates legacy source before restart cleanup runs
    await db.system_config.update_one(
        {"key": legacy_key_chg},
        {"$set": {"delta_link": "https://graph.microsoft.com/delta?token=V2_CHANGED"}},
    )
    await _load_delta_cursor_state(db, drive_id="drv-cleanup-changed", account_id=scope)
    assert (await db.system_config.find_one({"key": legacy_key_chg}))["delta_link"] == "https://graph.microsoft.com/delta?token=V2_CHANGED"

    # Quarantined legacy record must NEVER be cleaned up even if cleanup_pending is set
    legacy_key_q = _legacy_cursor_config_key("drv-cleanup-quarantined")
    await db.system_config.insert_one({
        "key": legacy_key_q,
        "account_namespace": scope,
        "quarantined": True,
        "quarantine_reason": "ambiguous_legacy_ownership",
        "delta_link": "https://graph.microsoft.com/delta?token=KEEP_QUARANTINED",
    })
    await save_delta_cursor(
        db,
        "https://graph.microsoft.com/delta?token=KEEP_QUARANTINED",
        drive_id="drv-cleanup-quarantined",
        account_id=scope,
        expected_revision=0,
        extra_fields={
            "migrated_legacy_key": legacy_key_q,
            "migrated_legacy_sha256": "unused",
            "legacy_cleanup_pending": True,
        },
    )
    await _load_delta_cursor_state(db, drive_id="drv-cleanup-quarantined", account_id=scope)
    q_doc = await db.system_config.find_one({"key": legacy_key_q})
    assert q_doc["quarantined"] is True
    assert q_doc["delta_link"] == "https://graph.microsoft.com/delta?token=KEEP_QUARANTINED"


@pytest.mark.asyncio
async def test_tenant_provenance_is_required_for_plaintext_cleanup(db):
    """Cleanup matches exact tenant provenance as well as cursor and quarantine state."""
    scope = account_namespace("microsoft_graph", "tenant:tenant-cleanup")
    legacy_key = _legacy_cursor_config_key("drv-tenant-cleanup")
    cursor_value = "https://graph.microsoft.com/delta?token=tenant-cleanup"
    await db.system_config.insert_one({
        "key": legacy_key,
        "tenant_id": "tenant-cleanup",
        "delta_link": cursor_value,
    })

    # A restart resumes cleanup when the exact tenant and cursor are unchanged.
    await _load_delta_cursor_state(
        db, drive_id="drv-tenant-cleanup", account_id=scope, simulate_crash_before_cleanup=True,
    )
    await _load_delta_cursor_state(db, drive_id="drv-tenant-cleanup", account_id=scope)
    source = await db.system_config.find_one({"key": legacy_key})
    assert "delta_link" not in source
    assert source["tenant_id"] == "tenant-cleanup"

    # If tenant provenance changes before the restart cleanup, preserve plaintext.
    changed_key = _legacy_cursor_config_key("drv-tenant-cleanup-changed")
    await db.system_config.insert_one({
        "key": changed_key,
        "tenant_id": "tenant-cleanup",
        "delta_link": cursor_value,
    })
    await _load_delta_cursor_state(
        db, drive_id="drv-tenant-cleanup-changed", account_id=scope, simulate_crash_before_cleanup=True,
    )
    await db.system_config.update_one({"key": changed_key}, {"$set": {"tenant_id": "tenant-other"}})
    await _load_delta_cursor_state(db, drive_id="drv-tenant-cleanup-changed", account_id=scope)
    source_changed = await db.system_config.find_one({"key": changed_key})
    assert source_changed["tenant_id"] == "tenant-other"
    assert source_changed["delta_link"] == cursor_value


@pytest.mark.asyncio
async def test_recorded_namespace_provenance_enforced_during_restart_cleanup(db):
    """Cleanup uses recorded migrated_legacy_account_namespace; removed, changed, or missing provenance preserves plaintext."""
    scope = account_namespace("microsoft_graph", "tenant:ns-cleanup-prov")
    other_scope = account_namespace("microsoft_graph", "tenant:ns-cleanup-other")
    cursor_val = "https://graph.microsoft.com/delta?token=NS_CLEANUP_VAL"

    # 1. Legacy account_namespace removed before restart cleanup -> plaintext preserved
    key_removed = _legacy_cursor_config_key("drv-ns-removed")
    await db.system_config.insert_one({
        "key": key_removed,
        "account_namespace": scope,
        "delta_link": cursor_val,
    })
    await _load_delta_cursor_state(db, drive_id="drv-ns-removed", account_id=scope, simulate_crash_before_cleanup=True)
    await db.system_config.update_one({"key": key_removed}, {"$unset": {"account_namespace": ""}})
    await _load_delta_cursor_state(db, drive_id="drv-ns-removed", account_id=scope)
    doc_removed = await db.system_config.find_one({"key": key_removed})
    assert doc_removed["delta_link"] == cursor_val

    # 2. Legacy account_namespace changed before restart cleanup -> plaintext preserved
    key_changed = _legacy_cursor_config_key("drv-ns-changed")
    await db.system_config.insert_one({
        "key": key_changed,
        "account_namespace": scope,
        "delta_link": cursor_val,
    })
    await _load_delta_cursor_state(db, drive_id="drv-ns-changed", account_id=scope, simulate_crash_before_cleanup=True)
    await db.system_config.update_one({"key": key_changed}, {"$set": {"account_namespace": other_scope}})
    await _load_delta_cursor_state(db, drive_id="drv-ns-changed", account_id=scope)
    doc_changed = await db.system_config.find_one({"key": key_changed})
    assert doc_changed["account_namespace"] == other_scope
    assert doc_changed["delta_link"] == cursor_val

    # 3. Missing recorded provenance on dest_doc -> plaintext preserved
    key_missing_prov = _legacy_cursor_config_key("drv-ns-missing-prov")
    await db.system_config.insert_one({
        "key": key_missing_prov,
        "account_namespace": scope,
        "delta_link": cursor_val,
    })
    await _load_delta_cursor_state(db, drive_id="drv-ns-missing-prov", account_id=scope, simulate_crash_before_cleanup=True)
    dest_missing_key = _cursor_config_key("drv-ns-missing-prov", scope)
    await db.system_config.update_one({"key": dest_missing_key}, {"$unset": {"migrated_legacy_account_namespace": ""}})
    await _load_delta_cursor_state(db, drive_id="drv-ns-missing-prov", account_id=scope)
    doc_missing = await db.system_config.find_one({"key": key_missing_prov})
    assert doc_missing["delta_link"] == cursor_val

    # 4. Recorded namespace unchanged -> restart cleanup succeeds
    key_ok = _legacy_cursor_config_key("drv-ns-unchanged")
    await db.system_config.insert_one({
        "key": key_ok,
        "account_namespace": scope,
        "delta_link": cursor_val,
    })
    await _load_delta_cursor_state(db, drive_id="drv-ns-unchanged", account_id=scope, simulate_crash_before_cleanup=True)
    await _load_delta_cursor_state(db, drive_id="drv-ns-unchanged", account_id=scope)
    doc_ok = await db.system_config.find_one({"key": key_ok})
    assert "delta_link" not in doc_ok
    assert doc_ok["account_namespace"] == scope


@pytest.mark.asyncio
async def test_fresh_sync_starts_cleanly_when_legacy_cursor_is_ambiguous(db):
    """When a legacy cursor lacks verified ownership, sync_drive_delta quarantines it and starts fresh with delta_link=None."""
    legacy_key = _legacy_cursor_config_key("drv-fresh-ambig")
    await db.system_config.insert_one({
        "key": legacy_key,
        "delta_link": "https://graph.microsoft.com/delta?token=AMBIGUOUS_DO_NOT_USE",
    })
    svc = _org_service("tenant-fresh", drive_id="drv-fresh-ambig")
    observed_delta_links = []

    def fake_delta(delta_link=None):
        observed_delta_links.append(delta_link)
        return [_make_change(provider_file_id="f-fresh", drive_id="drv-fresh-ambig")], "https://graph/delta?t=fresh-v2"

    with patch.object(svc, "get_delta_events", side_effect=fake_delta), \
         patch.object(svc, "sync_token_state_to_db"):
        res = await sync_drive_delta(db, service=svc)

    assert observed_delta_links == [None]  # Started fresh without using ambiguous legacy cursor
    assert res["events_ingested"] == 1
    assert res["delta_cursor_saved"] is True
    legacy_doc = await db.system_config.find_one({"key": legacy_key})
    assert legacy_doc["quarantined"] is True
    assert legacy_doc["delta_link"] == "https://graph.microsoft.com/delta?token=AMBIGUOUS_DO_NOT_USE"


@pytest.mark.asyncio
async def test_real_mongodb_cas_and_event_deduplication_races():
    """Real MongoDB integration test for CAS DuplicateKeyError races and account-scoped unique event_id.

    Runs only when TEST_USE_REAL_MONGO=1 against an ephemeral *_test database and drops it in finally.
    """
    import os
    if os.getenv("TEST_USE_REAL_MONGO") != "1":
        pytest.skip("Set TEST_USE_REAL_MONGO=1 to execute real MongoDB CAS integration test")

    from motor.motor_asyncio import AsyncIOMotorClient
    from pymongo import ASCENDING
    from app.database import mongodb
    from app.models.event import ActionEnum, EventModel
    from app.services.monitoring import log_event

    client = AsyncIOMotorClient("mongodb://localhost:27017", serverSelectionTimeoutMS=4000, tz_aware=True)
    db_name = "saas_monitor_phase2c_test"
    real_db = client[db_name]
    prev_client, prev_db = mongodb.db_client.client, mongodb.db_client.db
    mongodb.db_client.client = client
    mongodb.db_client.db = real_db
    try:
        await client.drop_database(db_name)
        await real_db.system_config.create_index([("key", ASCENDING)], unique=True)
        await real_db.events.create_index([("event_id", ASCENDING)], unique=True)

        scope_a = account_namespace("microsoft_graph", "tenant:real-cas-a")
        scope_b = account_namespace("microsoft_graph", "tenant:real-cas-b")

        # 5 concurrent initial cursor writes -> strictly 1 winner
        race = await asyncio.gather(*[
            save_delta_cursor(real_db, f"https://graph/delta?t={i}", drive_id="drv-rm", account_id=scope_a, expected_revision=0)
            for i in range(5)
        ])
        assert race.count(True) == 1 and race.count(False) == 4
        assert await save_delta_cursor(real_db, "https://graph/delta?t=stale", drive_id="drv-rm", account_id=scope_a, expected_revision=0) is False

        # Same-account concurrent replay deduplicates; cross-account identical file/action/ts does not collide
        ts = datetime(2026, 12, 6, 13, 0, 0, tzinfo=timezone.utc)
        ev_a = EventModel(event_id=build_graph_event_id(account_scope=scope_a, provider_file_id="f1", action=ActionEnum.MODIFY, timestamp=ts, drive_id="d1"), saas_app="onedrive", source="provider_api", action=ActionEnum.MODIFY, timestamp=ts)
        ev_b = EventModel(event_id=build_graph_event_id(account_scope=scope_b, provider_file_id="f1", action=ActionEnum.MODIFY, timestamp=ts, drive_id="d1"), saas_app="onedrive", source="provider_api", action=ActionEnum.MODIFY, timestamp=ts)
        ins_a = await asyncio.gather(log_event(ev_a), log_event(ev_a), log_event(ev_a))
        assert ins_a.count(True) == 1 and ins_a.count(False) == 2
        assert await log_event(ev_b) is True
        assert await real_db.events.count_documents({}) == 2
    finally:
        await client.drop_database(db_name)
        client.close()
        mongodb.db_client.client = prev_client
        mongodb.db_client.db = prev_db

