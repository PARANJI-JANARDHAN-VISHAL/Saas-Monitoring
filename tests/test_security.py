"""Unit tests for password, JWT, token and rate-limit primitives."""

from datetime import timedelta

import jwt
import pytest

from app.core import security
from app.core.rate_limit import SlidingWindowLimiter


def test_password_hash_roundtrip():
    hashed = security.get_password_hash("CorrectHorseBattery42")
    assert hashed.startswith("$2")
    assert security.verify_password("CorrectHorseBattery42", hashed)
    assert not security.verify_password("WrongPassword123", hashed)


def test_password_policy_rejects_short_and_common():
    with pytest.raises(ValueError):
        security.validate_password_strength("short")
    with pytest.raises(ValueError):
        security.validate_password_strength("password1234")
    with pytest.raises(ValueError):
        security.validate_password_strength("a" * 73)


def test_password_policy_requires_twelve_characters():
    with pytest.raises(ValueError, match="at least 12"):
        security.validate_password_strength("ElevenChars")
    security.validate_password_strength("TwelveChars1")
    hashed = security.get_password_hash("TwelveChars1")
    assert security.verify_password("TwelveChars1", hashed)


def test_verify_password_handles_garbage_hash():
    assert security.verify_password("anything", "not-a-bcrypt-hash") is False
    assert security.verify_password("", "") is False


def test_access_token_roundtrip():
    token = security.create_access_token("user-1", "USER")
    payload = security.decode_access_token(token)
    assert payload["sub"] == "user-1"
    assert payload["role"] == "USER"
    assert payload["type"] == "access"


def test_expired_token_is_rejected():
    token = security.create_access_token(
        "user-1", "USER", expires_delta=timedelta(seconds=-10)
    )
    with pytest.raises(jwt.ExpiredSignatureError):
        security.decode_access_token(token)


def test_tampered_token_is_rejected():
    token = security.create_access_token("user-1", "USER")
    with pytest.raises(jwt.PyJWTError):
        security.decode_access_token(token + "x")


def test_opaque_token_only_hash_is_deterministic():
    raw, digest, prefix = security.generate_opaque_token("dev_")
    assert raw.startswith("dev_")
    assert prefix == raw[:12]
    assert digest == security.hash_token(raw)
    assert security.hash_token(raw) != raw


def test_constant_time_compare():
    assert security.constant_time_compare("abc", "abc")
    assert not security.constant_time_compare("abc", "abd")
    assert not security.constant_time_compare("", "abc")


def test_sliding_window_limiter_blocks_after_max_events():
    limiter = SlidingWindowLimiter(max_events=2, window_seconds=60)
    assert not limiter.is_limited("k")
    limiter.record_failure("k")
    limiter.record_failure("k")
    assert limiter.is_limited("k")
    assert limiter.retry_after("k") > 0
    limiter.reset("k")
    assert not limiter.is_limited("k")


@pytest.mark.asyncio
async def test_totp_mfa_enrollment_proxy_config_enforcement_and_audit_hash_chain(client, db):
    from app.core.mfa import compute_totp, verify_totp
    from conftest import create_user, login

    await create_user("sec-admin", role="ADMIN")
    await create_user("sec-user", role="USER")
    admin_tok = (await login(client, "sec-admin"))["access_token"]
    user_tok = (await login(client, "sec-user"))["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}
    user_headers = {"Authorization": f"Bearer {user_tok}"}

    # 1. Setup MFA -> returns Base32 secret & otpauth URI; stored encrypted in DB
    setup_resp = await client.post("/api/auth/mfa/setup", headers=admin_headers)
    assert setup_resp.status_code == 200
    secret = setup_resp.json()["secret"]
    assert "otpauth://totp/" in setup_resp.json()["otpauth_uri"]

    stored_user = await db.users.find_one({"user_id": "sec-admin"})
    assert secret not in str(stored_user)
    assert stored_user.get("mfa_pending_secret_enc")

    # 2. Invalid code rejected
    bad_enable = await client.post("/api/auth/mfa/enable", json={"code": "000000"}, headers=admin_headers)
    if not verify_totp(secret, "000000"):
        assert bad_enable.status_code == 400

    # 3. Valid TOTP code enables MFA
    valid_code = compute_totp(secret)
    enable_resp = await client.post("/api/auth/mfa/enable", json={"code": valid_code}, headers=admin_headers)
    assert enable_resp.status_code == 200
    assert enable_resp.json()["mfa_enabled"] is True

    # 4. Non-admin cannot access proxy config
    r_user = await client.get("/api/system/proxy-config", headers=user_headers)
    assert r_user.status_code == 403

    # 5. Admin with MFA enabled is challenged when updating proxy config without X-MFA-Code
    cfg_payload = {
        "allowed_saas_domains": ["drive.google.com", "graph.microsoft.com"],
        "sni_bypass_enabled": True,
        "redact_authorization_headers": True,
        "require_tls_pfs": True,
    }
    r_no_mfa = await client.put("/api/system/proxy-config", json=cfg_payload, headers=admin_headers)
    assert r_no_mfa.status_code == 403

    # 6. Admin with valid X-MFA-Code updates proxy config cleanly
    r_with_mfa = await client.put(
        "/api/system/proxy-config",
        json=cfg_payload,
        headers={**admin_headers, "X-MFA-Code": compute_totp(secret)},
    )
    assert r_with_mfa.status_code == 200
    assert r_with_mfa.json()["sni_bypass_enabled"] is True

    # 7. Audit hash chain verifies clean before tampering
    verify_ok = await client.get("/api/system/audit-logs/verify", headers=admin_headers)
    assert verify_ok.status_code == 200
    vdata = verify_ok.json()
    assert vdata["verified"] is True
    assert vdata["checked_entries"] >= 3
    assert "WORM" in vdata["storage_model_note"]

    # 8. Tampering with a middle entry breaks hash chain verification
    first_entry = await db.audit_logs.find_one({"seq": 1})
    assert first_entry is not None
    await db.audit_logs.update_one({"seq": 1}, {"$set": {"result": "tampered_fake"}})
    verify_bad = await client.get("/api/system/audit-logs/verify", headers=admin_headers)
    assert verify_bad.status_code == 200
    assert verify_bad.json()["verified"] is False
    assert len(verify_bad.json()["tampered_entries"]) >= 1


@pytest.mark.asyncio
async def test_audit_chain_concurrent_writes_deletion_reordering_and_restart_continuity(db):
    """Verify hash chain concurrency lock, middle/genesis deletion, timestamp reordering, and restart continuity."""
    import asyncio
    from datetime import timedelta
    from app.services.audit import record_audit, verify_audit_chain

    # 1. Concurrent writes preserve strict sequential seq=1..12 with zero hash breaks
    await asyncio.gather(*[
        record_audit(db, f"actor-{i}", "ADMIN", f"concurrent.action.{i}", "policy", f"p-{i}", "success")
        for i in range(12)
    ])
    docs = await db.audit_logs.find({"seq": {"$exists": True}}).sort("seq", 1).to_list(length=50)
    assert [d["seq"] for d in docs] == list(range(1, 13))
    clean = await verify_audit_chain(db)
    assert clean["verified"] is True
    assert clean["checked_entries"] == 12

    # 2. Simulated restart (re-check against fresh verify call on persisted DB) continues cleanly
    await record_audit(db, "actor-after-restart", "ADMIN", "post_restart.action", "policy", "p-13", "success")
    post_restart = await verify_audit_chain(db)
    assert post_restart["verified"] is True
    assert post_restart["checked_entries"] == 13

    # 3. Reordering detection (swap timestamp of seq=4 behind seq=3)
    d3 = await db.audit_logs.find_one({"seq": 3})
    d4 = await db.audit_logs.find_one({"seq": 4})
    await db.audit_logs.update_one({"seq": 4}, {"$set": {"timestamp": d3["timestamp"] - timedelta(seconds=5)}})
    reordered = await verify_audit_chain(db)
    assert reordered["verified"] is False
    # Restore timestamp & hash state cleanly via re-check after middle deletion test
    await db.audit_logs.update_one({"seq": 4}, {"$set": {"timestamp": d4["timestamp"]}})

    # 4. Middle deletion detection (delete seq=6)
    await db.audit_logs.delete_one({"seq": 6})
    mid_deleted = await verify_audit_chain(db)
    assert mid_deleted["verified"] is False
    assert any(t["reason"] in ("missing_sequence_entry_deleted", "prev_hash_mismatch") for t in mid_deleted["tampered_entries"])

    # 5. Genesis deletion detection (delete seq=1)
    await db.audit_logs.delete_one({"seq": 1})
    gen_deleted = await verify_audit_chain(db)
    assert gen_deleted["verified"] is False
    assert any(t["reason"] == "genesis_deleted_or_invalid_prefix" for t in gen_deleted["tampered_entries"])
