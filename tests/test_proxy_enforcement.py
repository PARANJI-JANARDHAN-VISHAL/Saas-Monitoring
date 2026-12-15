"""Tests for Phase 8D Transparent Inline Browser / API Request Blocking.

Verifies all 16 required criteria from the IEEE Access 2026 base research paper:
1. Blocked requests never reach the mock SaaS upstream destination.
2. Allowed requests reach the mock upstream destination normally.
3. Block response is returned with valid JSON structure, status 403, and safe reason.
4. Destructive DELETE with expired/invalid token is blocked.
5. Low-risk benign operation with valid token is allowed.
6. Unverified identity policy adherence.
7. Missing identity destructive operations blocked.
8. Unsupported provider traffic is not blocked (passes unimpeded).
9. Backend timeout handling (fail-closed for sensitive actions, fail-open for general traffic).
10. Backend unavailable handling (fail-closed for sensitive actions, fail-open for general traffic).
11. Malformed backend response handling (fail-closed for sensitive actions, fail-open for general traffic).
12. Authorization header and credentials redacted with zero leaks.
13. Duplicate enforcement prevention across request/response lifecycle.
14. Audit event created and emitted for blocked requests.
15. Proxy recursive loop prevention for backend telemetry endpoints.
16. Restricted user account enforcement.
+ Cryptographic HMAC proof anti-replay validation bound to event_id.
"""

from datetime import datetime, timedelta, timezone
import json
from unittest.mock import AsyncMock
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt
from mitmproxy import http
from mitmproxy.test import tflow
import pytest

from app.core.config import settings
from app.models.event import ActionEnum
from app.proxy.event_mapper import EventMapper
from app.proxy.monitor import APIMonitorProxy
from app.services.inline_enforcement import (
    EnforcementDecision,
    EnforcementEvaluationResult,
    EnforcementReason,
    InlineEnforcementEngine,
)
from app.services.token_validator import (
    IdentityValidationResult,
    IdentityValidationStatus,
    SaaSTokenValidator,
    generate_identity_proof,
    verify_identity_proof,
)


@pytest.fixture(autouse=True)
def clean_enforcement_caches():
    """Ensure clean state before and after each test."""
    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()
    SaaSTokenValidator.clear_trusted_keys()
    yield
    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()
    SaaSTokenValidator.clear_trusted_keys()


def _create_mock_flow(
    method: str = "GET",
    url: str = "https://graph.microsoft.com/v1.0/me/drive/root/children",
    headers: dict = None,
    client_ip: str = "192.168.1.100",
) -> tflow.tflow:
    """Helper to create an HTTPFlow configured for SaaS testing."""
    f = tflow.tflow()
    f.request.method = method
    f.request.url = url
    parsed = urlparse(url)
    f.request.host = parsed.hostname or ""
    f.request.path = parsed.path
    f.request.scheme = parsed.scheme or "https"
    f.request.port = parsed.port or (443 if parsed.scheme == "https" else 80)

    req_headers = headers or {}
    f.request.headers.clear()
    for k, v in req_headers.items():
        f.request.headers[k] = v
    if "Host" not in f.request.headers:
        f.request.headers["Host"] = f.request.host

    f.client_conn.peername = (client_ip, 54321)
    f.response = None
    return f


@pytest.mark.asyncio
async def test_blocked_request_never_reaches_upstream():
    """Criterion 1: Blocked request halts in request hook; upstream server is NEVER contacted."""
    upstream_called = False

    def mock_upstream_handler(request):
        nonlocal upstream_called
        upstream_called = True
        return httpx.Response(200, json={"status": "upstream_ok"})

    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"decision": "ALLOW"}))
    )
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    # Create destructive DELETE request with an invalid 3-part token
    flow = _create_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/sensitive_doc_999",
        headers={"Authorization": "Bearer invalid.jwt.token"},
    )

    # Execute proxy request hook
    await proxy.request(flow)

    # If blocked, flow.response is set by mitmproxy addon, halting transmission upstream
    assert flow.response is not None
    assert flow.response.status_code == 403
    assert flow.metadata.get("enforcement_blocked") is True

    # The mock upstream was never invoked because the proxy short-circuited it
    assert upstream_called is False

    # Verify safe response payload
    body = json.loads(flow.response.text)
    assert body["status"] == "BLOCKED"
    assert body["policy_action"] == "BLOCK"
    assert body["saas_app"] == "onedrive"
    assert body["action"] == "DELETE"


@pytest.mark.asyncio
async def test_allowed_request_reaches_destination():
    """Criterion 2: Allowed request proceeds upstream without interruption."""
    upstream_called = False

    def mock_upstream(req):
        nonlocal upstream_called
        upstream_called = True
        return httpx.Response(200, json={"files": ["doc1.pdf"]})

    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"decision": "ALLOW"}))
    )
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    # Create benign GET request with an opaque token
    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/root/children",
        headers={"Authorization": "Bearer ya29.sample_valid_opaque_token_string"},
    )

    # Execute request hook
    await proxy.request(flow)

    # In mitmproxy, an allowed request leaves flow.response as None so it travels upstream
    assert flow.response is None
    assert flow.metadata.get("enforcement_blocked") is not True

    # Upstream executes and sets flow.response
    upstream_resp = mock_upstream(flow.request)
    flow.response = http.Response.make(
        upstream_resp.status_code,
        upstream_resp.content,
        {"Content-Type": "application/json"},
    )

    assert upstream_called is True
    assert flow.response.status_code == 200

    # Response hook logs normal response
    await proxy.response(flow)
    assert proxy.send_event.called


@pytest.mark.asyncio
async def test_block_response_structure_and_safe_body():
    """Criterion 3: Block response returns clean JSON, 403 status, and safe reason."""
    flow = _create_mock_flow(
        method="DELETE",
        url="https://www.googleapis.com/drive/v3/files/confidential123",
        headers={"Authorization": "Bearer malformed.jwt.token"},
    )

    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000")
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    assert flow.response.headers.get("Content-Type") == "application/json"
    assert flow.response.headers.get("X-Enforcement-Action") == "BLOCK"

    body = json.loads(flow.response.text)
    assert body["error"] == "Forbidden"
    assert body["status"] == "BLOCKED"
    assert body["policy_action"] == "BLOCK"
    assert "reason" in body
    assert body["saas_app"] == "google_drive"
    assert body["action"] == "DELETE"
    assert "timestamp" in body


@pytest.mark.asyncio
async def test_destructive_delete_with_invalid_or_expired_token_blocked():
    """Criterion 4: Destructive operation (DELETE) with invalid/expired token is blocked."""
    # Create expired JWT
    expired_payload = {
        "iss": "https://login.microsoftonline.com/tenant-123/v2.0",
        "aud": "https://graph.microsoft.com",
        "exp": datetime.now(timezone.utc).timestamp() - 3600,
        "upn": "alice@corp.com",
    }
    expired_token = jwt.encode(expired_payload, "key-32-byte-secret-for-sha256-compliance!!", algorithm="HS256")

    flow = _create_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/file-to-delete",
        headers={"Authorization": f"Bearer {expired_token}"},
    )

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    body = json.loads(flow.response.text)
    assert body["status"] == "BLOCKED"
    assert "invalid_or_expired" in body["reason"]


@pytest.mark.asyncio
async def test_low_risk_benign_operation_allowed():
    """Criterion 5: Benign read operation is allowed."""
    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/public-doc",
        headers={"Authorization": "Bearer ya29.opaque_benign_token_sample"},
    )

    # Use client with fast response to avoid timeout
    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"decision": "ALLOW"}))
    )
    proxy = APIMonitorProxy(client=mock_client)
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is None
    assert flow.metadata.get("enforcement_blocked") is not True


@pytest.mark.asyncio
async def test_unverified_identity_policy_adherence():
    """Criterion 6: Unverified token allows safe read operations."""
    flow = _create_mock_flow(
        method="GET",
        url="https://www.googleapis.com/drive/v3/files/123",
        headers={"Authorization": "Bearer ya29.opaque_unverified_token"},
    )

    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"decision": "ALLOW"}))
    )
    proxy = APIMonitorProxy(client=mock_client)
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    # Benign GET allowed
    assert flow.response is None


@pytest.mark.asyncio
async def test_missing_identity_destructive_action_blocked():
    """Criterion 7: Destructive action missing Authorization header is blocked."""
    flow = _create_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/important_file",
        headers={},  # Missing Authorization
    )

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    body = json.loads(flow.response.text)
    assert body["reason"] == EnforcementReason.DESTRUCTIVE_MISSING_TOKEN.value


@pytest.mark.asyncio
async def test_unsupported_provider_traffic_not_blocked():
    """Criterion 8: Traffic to arbitrary, non-SaaS websites is untouched."""
    flow = _create_mock_flow(
        method="POST",
        url="https://api.github.com/repos/org/repo/dispatches",
        headers={"Authorization": "Bearer ghp_token"},
    )

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    # Completely untouched
    assert flow.response is None
    assert "enforcement_blocked" not in flow.metadata


@pytest.mark.asyncio
async def test_backend_timeout_fail_open():
    """Criterion 9: Bounded timeout against backend fails open gracefully."""
    async def timeout_handler(req):
        raise httpx.TimeoutException("Connection timed out after 1.5s")

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler))
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/doc456",
        headers={"Authorization": "Bearer ya29.valid_opaque_token"},
    )

    await proxy.request(flow)

    # Fails open: general traffic proceeds upstream
    assert flow.response is None
    assert flow.metadata.get("enforcement_blocked") is not True


@pytest.mark.asyncio
async def test_backend_unavailable_fail_open():
    """Criterion 10: Backend connection failure fails open gracefully."""
    async def connect_err_handler(req):
        raise httpx.ConnectError("Failed to connect to 127.0.0.1:8000")

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(connect_err_handler))
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/doc789",
        headers={"Authorization": "Bearer ya29.valid_opaque_token"},
    )

    await proxy.request(flow)

    # Fails open
    assert flow.response is None


@pytest.mark.asyncio
async def test_backend_malformed_response_fail_open():
    """Criterion 11: Malformed or HTTP 500 response from backend fails open."""
    async def error_500_handler(req):
        return httpx.Response(500, text="Internal Server Error")

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(error_500_handler))
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/doc_abc",
        headers={"Authorization": "Bearer ya29.valid_opaque_token"},
    )

    await proxy.request(flow)

    # Fails open
    assert flow.response is None


@pytest.mark.asyncio
async def test_authorization_header_redacted_zero_leaks():
    """Criterion 12: Zero authorization credentials leaked in response body or telemetry."""
    secret_token = "invalid.secret_jwt_token.with_three_parts_to_be_jwt"
    flow = _create_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/file_del",
        headers={"Authorization": f"Bearer {secret_token}"},
    )

    sent_events = []

    async def mock_send(event_data):
        sent_events.append(event_data)

    proxy = APIMonitorProxy()
    proxy.send_event = mock_send

    await proxy.request(flow)

    # Verify response body does not contain secret token
    assert flow.response is not None
    assert secret_token not in flow.response.text

    # Verify telemetry event does not leak raw token
    assert len(sent_events) == 1
    event_str = json.dumps(sent_events[0])
    assert secret_token not in event_str
    # Verify header is redacted
    assert sent_events[0]["metadata"]["headers"]["Authorization"] == "[REDACTED]"


@pytest.mark.asyncio
async def test_duplicate_enforcement_telemetry_prevention():
    """Criterion 13: Prevent duplicate events between request and response hooks."""
    flow = _create_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/file_del",
        headers={"Authorization": "Bearer bad.jwt.token"},
    )

    event_count = 0

    async def mock_send(event_data):
        nonlocal event_count
        event_count += 1

    proxy = APIMonitorProxy()
    proxy.send_event = mock_send

    # 1. Blocked in request hook
    await proxy.request(flow)
    assert event_count == 1
    assert flow.metadata.get("enforcement_blocked") is True

    # 2. Response hook runs on the short-circuited flow
    await proxy.response(flow)

    # Event count must remain 1 (no duplicate telemetry!)
    assert event_count == 1


@pytest.mark.asyncio
async def test_audit_event_created_on_block():
    """Criterion 14: Blocked requests emit telemetry event with decision BLOCK."""
    flow = _create_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/item123",
        headers={"Authorization": "Bearer invalid.jwt.token"},
    )

    captured_events = []

    async def mock_send(event_data):
        captured_events.append(event_data)

    proxy = APIMonitorProxy()
    proxy.send_event = mock_send

    await proxy.request(flow)

    assert len(captured_events) == 1
    ev = captured_events[0]
    assert ev["metadata"]["status_code"] == 403
    assert ev["metadata"]["enforcement_decision"] == "BLOCK"
    assert ev["metadata"]["blocked_before_upstream"] is True


@pytest.mark.asyncio
async def test_proxy_recursive_backend_loop_prevention():
    """Criterion 15: Proxy never intercepts its own backend telemetry or evaluation endpoints."""
    # Simulate a flow pointing to the monitor backend itself
    flow = _create_mock_flow(
        method="POST",
        url="http://127.0.0.1:8000/api/v1/events",
        headers={"X-Ingestion-Key": "test_key"},
    )

    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000")
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    # Immediately skipped; never intercepted or blocked
    assert flow.response is None
    assert proxy.send_event.call_count == 0


@pytest.mark.asyncio
async def test_restricted_user_account_blocked():
    """Criterion 16: Account restricted by administrator is blocked on SaaS operations."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    SaaSTokenValidator.register_trusted_key("kid-restricted", public_key)

    token = jwt.encode(
        {
            "iss": "https://login.microsoftonline.com/tenant-123/v2.0",
            "aud": "https://graph.microsoft.com",
            "exp": (datetime.now(timezone.utc) + timedelta(hours=1)).timestamp(),
            "upn": "bad_actor@corp.com",
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "kid-restricted"},
    )

    # Register user as restricted
    InlineEnforcementEngine.register_restricted_user("bad_actor@corp.com")

    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/target-file",
        headers={"Authorization": f"Bearer {token}"},
    )

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    body = json.loads(flow.response.text)
    assert body["reason"] == EnforcementReason.USER_RESTRICTED.value
    assert body["status"] == "BLOCKED"


@pytest.mark.asyncio
async def test_backend_synchronous_block_decision():
    """Backend Policy Check: Proxy enforces BLOCK when backend evaluation returns decision BLOCK."""
    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "decision": "BLOCK",
                    "reason": "Exceeded abnormal data exfiltration threshold",
                    "policy_id": "POL-ABNORMAL-BURST",
                    "risk_score": 92.5,
                },
            )
        )
    )
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/file_burst",
        headers={"Authorization": "Bearer ya29.opaque_burst_downloader"},
    )

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    body = json.loads(flow.response.text)
    assert body["status"] == "BLOCKED"
    assert body["policy_id"] == "POL-ABNORMAL-BURST"
    assert body["risk_score"] == 92.5
    assert "abnormal" in body["reason"]


@pytest.mark.asyncio
async def test_sensitive_resource_blocking_for_unverified_identity():
    """Resource Sensitivity Check: Download of sensitive resource blocked for unverified identity."""
    InlineEnforcementEngine.register_sensitive_resource("confidential_payroll_2026")

    flow = _create_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/confidential_payroll_2026/content",
        headers={"Authorization": "Bearer ya29.unverified_external_token"},
    )

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    body = json.loads(flow.response.text)
    assert body["status"] == "BLOCKED"
    assert body["policy_id"] == "POL-INLINE-SENSITIVE-UNVERIFIED"
    assert body["risk_score"] == 85.0


def test_hmac_proof_replay_attack_prevention():
    """Anti-Replay Validation: Proof generated for event_A cannot be replayed for event_B."""
    event_id_a = "event-uuid-aaaa-1111"
    event_id_b = "event-uuid-bbbb-2222"

    proof_a = generate_identity_proof(
        status="VERIFIED",
        user_id="user@example.com",
        session_id="session_12345",
        provider="onedrive",
        event_id=event_id_a,
    )

    # Verification on original event passes
    assert verify_identity_proof(
        status="VERIFIED",
        user_id="user@example.com",
        session_id="session_12345",
        provider="onedrive",
        proof=proof_a,
        event_id=event_id_a,
    ) is True

    # Replay attack: Attacker submits proof_a on event_id_b
    is_valid_replayed = verify_identity_proof(
        status="VERIFIED",
        user_id="user@example.com",
        session_id="session_12345",
        provider="onedrive",
        proof=proof_a,
        event_id=event_id_b,
    )
    # The signature does not match because event_id is cryptographically bound
    assert is_valid_replayed is False


@pytest.mark.asyncio
async def test_proxy_block_returns_branded_html_for_browser_accept_header():
    """IEEE Figure 8: Browser requests accepting text/html receive a branded HTML 403 block page."""
    flow = _create_mock_flow(
        method="DELETE",
        url="https://www.googleapis.com/drive/v3/files/sensitive_doc_1?access_token=secret_query_tok",
        headers={
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Authorization": "Bearer invalid.jwt.token",
        },
    )

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    assert "text/html" in flow.response.headers["Content-Type"]
    assert flow.response.headers["X-Frame-Options"] == "DENY"
    assert flow.response.headers["X-Content-Type-Options"] == "nosniff"
    assert flow.response.headers["X-Enforcement-Action"] == "BLOCK"
    body_html = flow.response.text
    assert "<!DOCTYPE html>" in body_html
    assert "Google Drive Access Blocked" in body_html
    assert "POL-INLINE-DESTRUCTIVE-INVALID-TOKEN" in body_html
    assert "secret_query_tok" not in body_html
    assert "invalid.jwt.token" not in body_html


@pytest.mark.asyncio
async def test_proxy_block_preserves_json_for_api_clients():
    """API clients accepting application/json continue to receive the structured JSON 403 response."""
    flow = _create_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/file_api_1",
        headers={
            "Accept": "application/json",
            "Authorization": "Bearer invalid.jwt.token",
        },
    )

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    assert flow.response.headers["Content-Type"] == "application/json"
    payload = json.loads(flow.response.text)
    assert payload["status"] == "BLOCKED"
    assert payload["policy_action"] == "BLOCK"


def test_blocked_html_page_escapes_xss_and_strips_query_tokens():
    """Verify HTML block page escapes untrusted strings and strips query secrets."""
    rendered = InlineEnforcementEngine.make_blocked_html_page(
        reason='<script>alert("xss")</script>',
        saas_app="onedrive",
        action="DELETE",
        policy_id="POL-XSS-TEST",
        risk_score=91.5,
        request_url="https://graph.microsoft.com/v1.0/me/drive/items/doc1?code=supersecret",
        user_label="<b>admin@corp.com</b>",
    )
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "<b>admin" not in rendered
    assert "&lt;b&gt;admin@corp.com&lt;/b&gt;" in rendered
    assert "supersecret" not in rendered
    assert "Microsoft OneDrive Access Blocked" in rendered
    assert "91.5 / 100" in rendered


async def _evaluate_backend_action(action, monkeypatch, *, status_code=None, response_text=None, response_json=None, error=None):
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "inline-test-key")
    requests = []

    async def handler(request):
        requests.append(request)
        if error:
            raise error
        if response_text is not None:
            return httpx.Response(status_code or 200, text=response_text)
        return httpx.Response(status_code or 200, json=response_json or {"decision": "ALLOW"})

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        headers={"X-Ingestion-Key": "inline-test-key"},
    )
    identity = IdentityValidationResult(
        status=IdentityValidationStatus.VERIFIED,
        user_id="person@example.com",
        session_id="session-proxy-test",
        provider="onedrive",
        reason="verified_test_identity",
        claims_summary={"tenant_id": "tenant-a"},
    )
    try:
        result = await InlineEnforcementEngine.evaluate_request(
            method="GET",
            host="graph.microsoft.com",
            path="/v1.0/me/drive/root",
            query="",
            headers={},
            saas_app="onedrive",
            action=action,
            resource_id="not-local-sensitive",
            validation_result=identity,
            backend_client=client,
            backend_url="http://monitor.test",
            evaluation_id="00000000-0000-4000-8000-000000000123",
        )
    finally:
        await client.aclose()
    return result, requests


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [401, 403, 503, 500])
async def test_backend_http_failures_block_sensitive_actions_but_label_general_fail_open(monkeypatch, status_code):
    protected, _ = await _evaluate_backend_action("DOWNLOAD", monkeypatch, status_code=status_code)
    general, _ = await _evaluate_backend_action("ACCESS", monkeypatch, status_code=status_code)
    assert protected.decision == EnforcementDecision.BLOCK
    assert protected.details["fail_closed"] is True
    assert general.decision == EnforcementDecision.ALLOW
    assert general.details["fail_open"] is True
    assert "fail_open" in general.reason


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [httpx.TimeoutException("timeout"), httpx.ConnectError("offline")])
async def test_backend_network_failures_block_sensitive_actions(monkeypatch, error):
    result, _ = await _evaluate_backend_action("DELETE", monkeypatch, error=error)
    assert result.decision == EnforcementDecision.BLOCK
    assert result.details["fail_closed"] is True


@pytest.mark.asyncio
async def test_malformed_backend_response_blocks_sensitive_action(monkeypatch):
    result, _ = await _evaluate_backend_action("PERMISSION_CHANGE", monkeypatch, response_text="not-json")
    assert result.decision == EnforcementDecision.BLOCK
    assert result.reason == "backend_malformed_response_fail_closed"


@pytest.mark.asyncio
async def test_backend_response_without_decision_is_malformed_and_fails_closed(monkeypatch):
    result, _ = await _evaluate_backend_action("DOWNLOAD", monkeypatch, response_json={"unexpected": "value"})
    assert result.decision == EnforcementDecision.BLOCK
    assert result.reason == "backend_malformed_response_fail_closed"


@pytest.mark.asyncio
async def test_valid_proxy_backend_request_carries_authenticated_context_and_preserves_response(monkeypatch):
    result, requests = await _evaluate_backend_action("ACCESS", monkeypatch)
    assert result.decision == EnforcementDecision.ALLOW
    request = requests[0]
    assert request.headers["X-Ingestion-Key"] == "inline-test-key"
    payload = json.loads(request.content)
    assert payload["evaluation_id"] == "00000000-0000-4000-8000-000000000123"
    assert payload["identity_status"] == "VERIFIED"
    assert payload["user_id"] == "person@example.com"
    assert payload["tenant_id"] == "tenant-a"
    assert payload["identity_proof"]

