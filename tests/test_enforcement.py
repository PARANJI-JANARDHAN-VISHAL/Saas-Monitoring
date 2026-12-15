"""Administrator-confirmed enforcement and rollback tests."""

from datetime import datetime, timezone
import time
import uuid

import pytest

from conftest import create_device, create_user, login
from app.core.config import settings
from app.services.token_validator import generate_identity_proof


async def _seed_risk(db, risk_id: str, user_id: str, category: str = "CRITICAL") -> dict:
    document = {
        "risk_id": risk_id,
        "user_id": user_id,
        "event_id": f"event-{risk_id}",
        "risk_category": category,
        "combined_score": 92.0,
        "privacy_score": 90.0,
        "behavioral_score": 70.0,
        "endpoint_score": 60.0,
        "access_score": 40.0,
        "explanation": ["Sensitive data exposure"],
        "risk_factors": ["HIGH_SENSITIVITY_PII"],
        "timestamp": datetime.now(timezone.utc),
    }
    await db.risk_assessments.insert_one(document)
    return document


def _signed_inline_payload(**overrides):
    payload = {
        "evaluation_id": str(uuid.uuid4()),
        "issued_at": int(time.time()),
        "user_id": None,
        "session_id": "session-test",
        "saas_app": "onedrive",
        "action": "ACCESS",
        "resource_id": None,
        "tenant_id": None,
        "identity_status": "UNVERIFIED",
        "method": "GET",
        "path": "/v1.0/me/drive/root",
        "client_ip": "127.0.0.1",
    }
    payload.update(overrides)
    context = {
        "action": payload["action"],
        "resource_id": payload["resource_id"] or "",
        "tenant_id": payload["tenant_id"] or "",
        "issued_at": payload["issued_at"],
    }
    payload["identity_proof"] = generate_identity_proof(
        status=payload["identity_status"],
        user_id=payload["user_id"],
        session_id=payload["session_id"],
        provider=payload["saas_app"],
        event_id=payload["evaluation_id"],
        request_context=context,
    )
    return payload


def _inline_headers(key="inline-test-key"):
    return {"X-Ingestion-Key": key}


@pytest.mark.asyncio
@pytest.mark.parametrize(("action", "decision", "policy"), [
    ("ACCESS", "ALLOW", "POL-ROLE-ALERT"),
    ("DOWNLOAD", "ALLOW", "POL-ROLE-ALERT"),
    ("DELETE", "BLOCK", "POL-ROLE-RESOURCE-MISMATCH"),
    ("PERMISSION_CHANGE", "BLOCK", "POL-ROLE-RESOURCE-MISMATCH"),
])
async def test_inline_role_policy_uses_verified_identity_and_scoped_file(client, db, monkeypatch, action, decision, policy):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await db.users.insert_one({"user_id": "hr-inline", "business_role": "HR", "enforcement_status": "ACTIVE"})
    await db.files.insert_one({"file_id": "finance-inline", "source": "google_drive",
                               "name": "Finance invoices.xlsx", "sensitivity_score": 0})
    body = _signed_inline_payload(user_id="hr-inline", identity_status="VERIFIED", saas_app="google_drive",
                                  action=action, resource_id="finance-inline")
    response = await client.post("/api/enforcement/evaluate-request", json=body, headers=_inline_headers())
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == decision
    assert response.json()["policy_id"] == policy
    alert = await db.alerts.find_one({"event_id": body["evaluation_id"]})
    assert alert["source"] == "inline_role_policy"
    assert alert["user_id"] == "hr-inline"


@pytest.mark.asyncio
async def test_inline_blocks_critical_credential_even_below_numeric_threshold(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await db.files.insert_one({"file_id": "credential-file", "source": "google_drive",
                               "name": "credentials.txt", "sensitivity_score": 10,
                               "finding_id": "credential-finding"})
    await db.pii_findings.insert_one({"finding_id": "credential-finding", "critical_credentials_detected": True})
    body = _signed_inline_payload(user_id="verified-owner", identity_status="VERIFIED", saas_app="google_drive",
                                  action="DOWNLOAD", resource_id="credential-file")
    response = await client.post("/api/enforcement/evaluate-request", json=body, headers=_inline_headers())
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert "critical credential" in response.json()["reason"]


@pytest.mark.asyncio
async def test_enforcement_is_admin_only(client, db):
    await create_user("enf-user")
    await create_user("enf-admin", role="ADMIN")
    await _seed_risk(db, "risk-enf-0001", "enf-user")
    user = {"Authorization": f"Bearer {(await login(client, 'enf-user'))['access_token']}"}
    admin = {"Authorization": f"Bearer {(await login(client, 'enf-admin'))['access_token']}"}

    assert (
        await client.post(
            "/api/enforcement/respond", json={"risk_id": "risk-enf-0001"}, headers=user
        )
    ).status_code == 403
    assert (
        await client.get("/api/enforcement/recommendation/risk-enf-0001", headers=user)
    ).status_code == 403

    recommendation = await client.get(
        "/api/enforcement/recommendation/risk-enf-0001", headers=admin
    )
    assert recommendation.status_code == 200
    assert recommendation.json()["recommended_action"] == "RESTRICT_USER"
    assert recommendation.json()["requires_confirmation"] is True


@pytest.mark.asyncio
async def test_active_action_requires_explicit_confirmation(client, db):
    await create_user("enf-target", consent="ALLOWED")
    await create_user("enf-admin2", role="ADMIN")
    await _seed_risk(db, "risk-enf-0002", "enf-target")
    admin = {"Authorization": f"Bearer {(await login(client, 'enf-admin2'))['access_token']}"}

    unconfirmed = await client.post(
        "/api/enforcement/respond",
        json={"risk_id": "risk-enf-0002", "action": "RESTRICT_USER", "confirm": False},
        headers=admin,
    )
    assert unconfirmed.status_code == 409

    user = await db.users.find_one({"user_id": "enf-target"})
    assert user["enforcement_status"] == "ACTIVE"


@pytest.mark.asyncio
async def test_restrict_user_revokes_devices_and_rollback_restores(client, db):
    await create_user("enf-restrict", consent="ALLOWED")
    await create_user("enf-admin3", role="ADMIN")
    await create_device("enf-restrict", device_id="device-enf-01", token="dev_enf_token")
    await _seed_risk(db, "risk-enf-0003", "enf-restrict")
    admin_headers = {
        "Authorization": f"Bearer {(await login(client, 'enf-admin3'))['access_token']}"
    }

    response = await client.post(
        "/api/enforcement/respond",
        json={
            "risk_id": "risk-enf-0003",
            "action": "RESTRICT_USER",
            "confirm": True,
            "reason": "Confirmed data exfiltration",
        },
        headers=admin_headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["response_status"] == "EXECUTED"
    assert body["revoked_devices"] == 1
    assert "user:enf-restrict" in body["targets"]

    user = await db.users.find_one({"user_id": "enf-restrict"})
    assert user["enforcement_status"] == "RESTRICTED"
    device = await db.devices.find_one({"device_id": "device-enf-01"})
    assert device["status"] == "REVOKED"

    # Restricted users can no longer authenticate device heartbeats.
    blocked = await client.post(
        "/api/agent/heartbeat",
        json={"hostname": "h", "os_version": "o", "agent_version": "2.0.0"},
        headers={"X-Device-Token": "dev_enf_token"},
    )
    assert blocked.status_code == 403

    # Duplicate execution is reported, not silently repeated.
    duplicate = await client.post(
        "/api/enforcement/respond",
        json={"risk_id": "risk-enf-0003", "confirm": True},
        headers=admin_headers,
    )
    assert duplicate.status_code == 201
    assert duplicate.json()["response_status"] == "ALREADY_HANDLED"

    rollback = await client.post(
        f"/api/enforcement/responses/{body['response_id']}/rollback",
        json={"reason": "False positive confirmed"},
        headers=admin_headers,
    )
    assert rollback.status_code == 200, rollback.text
    assert rollback.json()["response_status"] == "ROLLED_BACK"

    user = await db.users.find_one({"user_id": "enf-restrict"})
    assert user["enforcement_status"] == "ACTIVE"
    # Revoked devices must re-enroll; rollback does not resurrect credentials.
    device = await db.devices.find_one({"device_id": "device-enf-01"})
    assert device["status"] == "REVOKED"

    second_rollback = await client.post(
        f"/api/enforcement/responses/{body['response_id']}/rollback",
        json={"reason": "again"},
        headers=admin_headers,
    )
    assert second_rollback.status_code == 409


@pytest.mark.asyncio
async def test_revoke_devices_action_and_non_active_action(client, db):
    await create_user("enf-revoke", consent="ALLOWED")
    await create_user("enf-admin4", role="ADMIN")
    await create_device("enf-revoke", device_id="device-enf-02", token="dev_enf_token_2")
    await _seed_risk(db, "risk-enf-0004", "enf-revoke", category="HIGH")
    await _seed_risk(db, "risk-enf-0005", "enf-revoke", category="MEDIUM")
    admin = {"Authorization": f"Bearer {(await login(client, 'enf-admin4'))['access_token']}"}

    revoked = await client.post(
        "/api/enforcement/respond",
        json={
            "risk_id": "risk-enf-0004",
            "action": "REVOKE_DEVICES",
            "confirm": True,
        },
        headers=admin,
    )
    assert revoked.status_code == 201
    assert revoked.json()["revoked_devices"] == 1
    assert (await db.users.find_one({"user_id": "enf-revoke"}))["enforcement_status"] == "ACTIVE"

    warned = await client.post(
        "/api/enforcement/respond",
        json={"risk_id": "risk-enf-0005", "action": "WARN"},
        headers=admin,
    )
    assert warned.status_code == 201
    assert warned.json()["action_taken"] == "WARN"
    assert await db.alerts.count_documents({"risk_id": "risk-enf-0005"}) == 1

    responses = await client.get("/api/enforcement/responses", headers=admin)
    assert responses.status_code == 200
    assert {r["risk_id"] for r in responses.json()} == {"risk-enf-0004", "risk-enf-0005"}

    rollback_warn = await client.post(
        f"/api/enforcement/responses/{warned.json()['response_id']}/rollback",
        json={"reason": "not reversible"},
        headers=admin,
    )
    assert rollback_warn.status_code == 409


@pytest.mark.asyncio
async def test_unknown_risk_returns_404(client, db):
    await create_user("enf-admin5", role="ADMIN")
    admin = {"Authorization": f"Bearer {(await login(client, 'enf-admin5'))['access_token']}"}
    response = await client.post(
        "/api/enforcement/respond", json={"risk_id": "missing"}, headers=admin
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_evaluate_request_allows_normal_active_user(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await create_user("enf-eval-user")
    res = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="enf-eval-user", identity_status="VERIFIED"
        ),
        headers=_inline_headers(),
    )
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "ALLOW"
    assert data["policy_id"] == "POL-DEFAULT-ALLOW"


@pytest.mark.asyncio
async def test_evaluate_request_blocks_restricted_user(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await create_user("enf-restricted-user")
    await db.users.update_one(
        {"user_id": "enf-restricted-user"},
        {"$set": {"enforcement_status": "RESTRICTED"}},
    )
    res = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="enf-restricted-user", action="DOWNLOAD", method="GET",
            resource_id="nonexistent-file", identity_status="VERIFIED",
        ),
        headers=_inline_headers(),
    )
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "BLOCK"
    assert data["policy_id"] == "POL-RESTRICTED-USER"
    assert "restricted" in data["reason"].lower()


@pytest.mark.asyncio
async def test_evaluate_request_protects_sensitive_file(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    # Insert sensitive file
    await db.files.insert_one({
        "file_id": "sensitive-financial-doc-99",
        "name": "financial_records.xlsx",
        "sensitivity_score": 85.0,
        "source": "onedrive",
        "owner_email": "audited-manager@example.com",
        "tenant_id": "tenant-1",
    })

    # Unverified identity attempt to download
    res_unverified = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            action="DOWNLOAD", resource_id="sensitive-financial-doc-99",
        ),
        headers=_inline_headers(),
    )
    assert res_unverified.status_code == 200
    assert res_unverified.json()["decision"] == "BLOCK"
    assert res_unverified.json()["policy_id"] == "POL-SENSITIVE-RESOURCE-PROTECT"

    # Verified identity attempt to download
    res_verified = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="audited-manager@example.com", action="DOWNLOAD",
            resource_id="sensitive-financial-doc-99", identity_status="VERIFIED",
        ),
        headers=_inline_headers(),
    )
    assert res_verified.status_code == 200
    assert res_verified.json()["decision"] == "BLOCK"
    assert "ownership or tenant scope" in res_verified.json()["reason"]


@pytest.mark.asyncio
async def test_inline_evaluation_requires_configured_ingestion_key(client, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    body = _signed_inline_payload()
    missing = await client.post("/api/enforcement/evaluate-request", json=body)
    wrong = await client.post(
        "/api/enforcement/evaluate-request", json=body,
        headers={"X-Ingestion-Key": "wrong-key"},
    )
    assert missing.status_code == 401
    assert wrong.status_code == 401


@pytest.mark.asyncio
async def test_inline_evaluation_fails_when_service_auth_is_unconfigured(client, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "")
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(),
        headers=_inline_headers(),
    )
    assert response.status_code == 503


@pytest.mark.asyncio
async def test_inline_database_unavailable_is_explicit_and_fails_closed_for_protected_actions(client, monkeypatch):
    from app.api import enforcement as enforcement_api

    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    monkeypatch.setattr(enforcement_api, "get_database", lambda: None)
    protected = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(action="DOWNLOAD", resource_id="file-1"),
        headers=_inline_headers(),
    )
    general = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(action="ACCESS"),
        headers=_inline_headers(),
    )
    assert protected.status_code == 200
    assert protected.json()["decision"] == "BLOCK"
    assert protected.json()["reason"] == "database_unavailable_fail_closed"
    assert general.status_code == 200
    assert general.json()["decision"] == "ALLOW"
    assert general.json()["reason"] == "database_unavailable_fail_open"


@pytest.mark.asyncio
async def test_inline_evaluation_rejects_forged_verified_status(client, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    body = _signed_inline_payload()
    body["identity_status"] = "VERIFIED"
    body["user_id"] = "victim@example.com"
    response = await client.post(
        "/api/enforcement/evaluate-request", json=body, headers=_inline_headers()
    )
    assert response.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("user_id", "other@example.com"),
        ("saas_app", "google_drive"),
        ("action", "DELETE"),
        ("resource_id", "another-file"),
        ("tenant_id", "another-tenant"),
    ],
)
async def test_inline_evaluation_rejects_altered_proof_context(client, monkeypatch, field, value):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    body = _signed_inline_payload(
        user_id="person@example.com", identity_status="VERIFIED"
    )
    body[field] = value
    response = await client.post(
        "/api/enforcement/evaluate-request", json=body, headers=_inline_headers()
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_inline_evaluation_rejects_replayed_proof_with_new_evaluation_id(client, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    body = _signed_inline_payload()
    body["evaluation_id"] = str(uuid.uuid4())
    response = await client.post(
        "/api/enforcement/evaluate-request", json=body, headers=_inline_headers()
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_inline_evaluation_rejects_exact_replay(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    body = _signed_inline_payload()
    first = await client.post(
        "/api/enforcement/evaluate-request", json=body, headers=_inline_headers()
    )
    replay = await client.post(
        "/api/enforcement/evaluate-request", json=body, headers=_inline_headers()
    )
    assert first.status_code == 200
    assert replay.status_code == 409
    assert await db.inline_evaluation_nonces.count_documents({}) == 1


@pytest.mark.asyncio
async def test_inline_evaluation_never_uses_cross_provider_file_sensitivity(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await db.files.insert_one({
        "file_id": "same-id", "source": "google_drive", "sensitivity_score": 92,
        "owner_email": "person@example.com",
    })
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="person@example.com", identity_status="VERIFIED",
            action="DOWNLOAD", resource_id="same-id",
        ),
        headers=_inline_headers(),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert response.json()["policy_id"] == "POL-SENSITIVE-RESOURCE-PROTECT"
    assert response.json()["risk_score"] is None
    audit = await db.audit_logs.find_one({"action": "enforcement.inline_block"})
    assert audit["actor_id"] == "saas_proxy"
    assert audit["metadata"]["verified_subject_id"] == "person@example.com"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "file_fields",
    [
        {"owner_email": "person@example.com"},
        {"owner_email": "someone-else@example.com", "tenant_id": "tenant-a"},
    ],
)
async def test_inline_sensitive_file_fails_closed_without_verified_scope(client, db, monkeypatch, file_fields):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await db.files.insert_one({
        "file_id": "scope-file", "source": "onedrive", "sensitivity_score": 92,
        **file_fields,
    })
    body = _signed_inline_payload(
        user_id="person@example.com", identity_status="VERIFIED",
        action="DOWNLOAD", resource_id="scope-file", tenant_id="tenant-a",
    )
    response = await client.post(
        "/api/enforcement/evaluate-request", json=body, headers=_inline_headers()
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert response.json()["policy_id"] == "POL-SENSITIVE-RESOURCE-PROTECT"
    assert response.json()["risk_score"] is None


@pytest.mark.asyncio
async def test_inline_sensitive_file_allows_matching_verified_owner_and_tenant(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await db.files.insert_one({
        "file_id": "owned-file", "source": "onedrive", "site_id": None,
        "sensitivity_score": 92, "owner_email": "person@example.com", "tenant_id": "tenant-a",
    })
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="person@example.com", identity_status="VERIFIED",
            action="DOWNLOAD", resource_id="owned-file", tenant_id="tenant-a",
        ),
        headers=_inline_headers(),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"


@pytest.mark.asyncio
async def test_inline_sensitive_file_fails_closed_on_ambiguous_provider_records(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    for owner in ("person@example.com", "person@example.com"):
        await db.files.insert_one({
            "file_id": "ambiguous-file", "source": "onedrive", "site_id": None,
            "sensitivity_score": 92, "owner_email": owner, "tenant_id": "tenant-a",
        })
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="person@example.com", identity_status="VERIFIED",
            action="DOWNLOAD", resource_id="ambiguous-file", tenant_id="tenant-a",
        ),
        headers=_inline_headers(),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert "scope is unavailable" in response.json()["reason"]


@pytest.mark.asyncio
async def test_inline_protected_action_fails_closed_when_sensitivity_is_unknown(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await db.files.insert_one({
        "file_id": "unanalyzed-file", "source": "onedrive", "site_id": None,
        "owner_email": "person@example.com", "tenant_id": "tenant-a",
    })
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="person@example.com", identity_status="VERIFIED",
            action="DOWNLOAD", resource_id="unanalyzed-file", tenant_id="tenant-a",
        ),
        headers=_inline_headers(),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert "sensitivity could not be verified" in response.json()["reason"]


@pytest.mark.asyncio
async def test_inline_protected_file_action_requires_resource_id(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="person@example.com", identity_status="VERIFIED",
            saas_app="onedrive", action="DELETE",
        ),
        headers=_inline_headers(),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert "identifier is required" in response.json()["reason"]


@pytest.mark.asyncio
async def test_inline_critical_risk_propagates_combined_score_and_audits_service_actor(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await db.risk_assessments.insert_one({
        "user_id": "person@example.com", "risk_category": "CRITICAL",
        "combined_score": 92.0, "timestamp": datetime.now(timezone.utc),
    })
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="person@example.com", identity_status="VERIFIED",
            saas_app="slack", action="DELETE",
        ),
        headers=_inline_headers(),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert response.json()["risk_score"] == 92.0
    audit = await db.audit_logs.find_one({"action": "enforcement.inline_block"})
    assert audit["actor_id"] == "saas_proxy"
    assert audit["actor_role"] == "SERVICE"
    assert audit["metadata"]["verified_subject_id"] == "person@example.com"


@pytest.mark.asyncio
async def test_inline_audit_storage_failure_does_not_change_block_decision(client, db, monkeypatch):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    await create_user("restricted-inline-user")
    await db.users.update_one(
        {"user_id": "restricted-inline-user"},
        {"$set": {"enforcement_status": "RESTRICTED"}},
    )

    async def fail_audit_write(_document):
        raise RuntimeError("audit storage unavailable")

    monkeypatch.setattr(db.audit_logs, "insert_one", fail_audit_write)
    response = await client.post(
        "/api/enforcement/evaluate-request",
        json=_signed_inline_payload(
            user_id="restricted-inline-user", identity_status="VERIFIED", action="DOWNLOAD"
        ),
        headers=_inline_headers(),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"

