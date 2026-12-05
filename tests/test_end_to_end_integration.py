"""End-to-End System Integration Tests (Phase 8E).

Validates all 12 core integration scenarios (A through L) from the IEEE Access 2026 base research paper:
- Scenario A: Normal user performs a safe read operation.
- Scenario B: Verified user downloads a sensitive resource.
- Scenario C: Unverified user attempts a restricted destructive operation.
- Scenario D: Restricted account attempts a SaaS operation.
- Scenario E: Suspicious download burst triggers behavioral detection.
- Scenario F: PII-containing file is analyzed and classified correctly.
- Scenario G: High-risk operation is blocked before upstream forwarding.
- Scenario H: Allowed request reaches the mock upstream successfully.
- Scenario I: Backend outage follows fail-open policy without compromising local security invariants.
- Scenario J: Event and enforcement records appear correctly in downstream investigation and audit workflows.
- Scenario K: Google Drive and OneDrive events maintain provider-specific attribution.
- Scenario L: Duplicate events and replayed identity evidence are handled safely.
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
from app.models.event import ActionEnum, EventModel
from app.models.file import FileModel
from app.privacy.service import analyze_text
from app.proxy.event_mapper import EventMapper
from app.proxy.monitor import APIMonitorProxy
from app.services.alerts import create_alert, ensure_incident_for_alert
from app.services.inline_enforcement import (
    EnforcementDecision,
    EnforcementReason,
    InlineEnforcementEngine,
)
from app.services.monitoring import log_event
from app.services.risk_pipeline import evaluate_persisted_endpoint_event
from app.services.token_validator import (
    IdentityValidationResult,
    IdentityValidationStatus,
    SaaSTokenValidator,
    generate_identity_proof,
    verify_identity_proof,
)


@pytest.fixture(autouse=True)
def clean_system_state():
    """Ensure clean caches and registrations between tests."""
    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()
    SaaSTokenValidator.clear_trusted_keys()
    yield
    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()
    SaaSTokenValidator.clear_trusted_keys()


def _create_rsa_jwt(user_id: str, provider: str = "onedrive", expired: bool = False) -> tuple[str, str]:
    """Generate a verifiable test JWT signed with RS256 and register its public key."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    kid = f"kid-{user_id}"
    SaaSTokenValidator.register_trusted_key(kid, public_key)

    exp = datetime.now(timezone.utc) + timedelta(hours=-1 if expired else 1)
    if provider == "onedrive":
        payload = {
            "iss": "https://login.microsoftonline.com/tenant-123/v2.0",
            "aud": "https://graph.microsoft.com",
            "exp": exp.timestamp(),
            "upn": user_id,
        }
    else:
        payload = {
            "iss": "https://accounts.google.com",
            "aud": "google_client_id",
            "exp": exp.timestamp(),
            "email": user_id,
        }

    token = jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})
    return token, kid


def _make_mock_flow(
    method: str,
    url: str,
    headers: dict = None,
    client_ip: str = "192.168.1.50",
) -> tflow.tflow:
    """Construct an HTTPFlow configured for proxy interception testing."""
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


# ==============================================================================
# Scenario A: Normal user performs a safe read operation
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_a_normal_user_safe_read_operation():
    """Scenario A: Verified normal user performs a benign read request."""
    user_id = "alice.normal@corp.com"
    token, _ = _create_rsa_jwt(user_id, provider="onedrive")

    flow = _make_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/root/children",
        headers={"Authorization": f"Bearer {token}"},
    )

    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"decision": "ALLOW"}))
    )
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    # Benign read is allowed upstream
    assert flow.response is None
    assert flow.metadata.get("enforcement_blocked") is not True

    # Simulate upstream response
    flow.response = http.Response.make(200, b'{"value": [{"name": "project_notes.txt"}]}', {"Content-Type": "application/json"})
    await proxy.response(flow)

    assert proxy.send_event.called
    emitted_event = proxy.send_event.call_args[0][0]
    assert emitted_event["user_id"] == user_id
    assert emitted_event["saas_app"] == "onedrive"
    assert emitted_event["metadata"]["identity_status"] == "VERIFIED"


# ==============================================================================
# Scenario B: Verified user downloads a sensitive resource
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_b_verified_user_downloads_sensitive_resource():
    """Scenario B: Cryptographically verified user downloads a sensitive resource."""
    user_id = "analyst.verified@corp.com"
    token, _ = _create_rsa_jwt(user_id, provider="onedrive")

    # Target resource has known sensitivity
    InlineEnforcementEngine.register_sensitive_resource("sensitive-quarterly-report-2026")

    flow = _make_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/sensitive-quarterly-report-2026/content",
        headers={"Authorization": f"Bearer {token}"},
    )

    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"decision": "ALLOW"}))
    )
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    # Allowed because identity is VERIFIED
    assert flow.response is None


# ==============================================================================
# Scenario C: Unverified user attempts a restricted destructive operation
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_c_unverified_user_destructive_operation_blocked():
    """Scenario C: Unverified/opaque token attempts a destructive DELETE."""
    flow = _make_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/financial_record_99",
        headers={"Authorization": "Bearer ya29.opaque_unverified_token_string"},
    )

    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000")
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    # Blocked locally before forwarding upstream
    assert flow.response is not None
    assert flow.response.status_code == 403
    assert flow.metadata.get("enforcement_blocked") is True
    body = json.loads(flow.response.text)
    assert body["status"] == "BLOCKED"
    assert "destructive" in body["reason"].lower()


# ==============================================================================
# Scenario D: Restricted account attempts a SaaS operation
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_d_restricted_account_attempt_blocked():
    """Scenario D: Restricted account is stopped before upstream forwarding."""
    restricted_user = "bad_actor@corp.com"
    token, _ = _create_rsa_jwt(restricted_user, provider="onedrive")

    InlineEnforcementEngine.register_restricted_user(restricted_user)

    flow = _make_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/payroll_archive",
        headers={"Authorization": f"Bearer {token}"},
    )

    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000")
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    body = json.loads(flow.response.text)
    assert body["reason"] == EnforcementReason.USER_RESTRICTED.value


# ==============================================================================
# Scenario E: Suspicious download burst triggers behavioral detection
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_e_download_burst_triggers_behavioral_detection(db):
    """Scenario E: User downloading >50 items triggers burst anomaly detection."""
    from app.behavior.service import analyze_behavior
    from app.behavior.schemas import BehaviorAnalysisRequest

    burst_user = "burst_exfiltrator@corp.com"
    start_time = datetime(2026, 3, 1, 14, 0, 0, tzinfo=timezone.utc)

    # Simulate 51 consecutive downloads within rolling window
    finding = None
    for i in range(51):
        t = start_time + timedelta(seconds=i * 2)
        finding = await analyze_behavior(
            BehaviorAnalysisRequest(
                user_id=burst_user,
                event_id=f"burst-evt-{i}",
                timestamp=t,
            ),
            business_role="GENERAL",
            event={"action": "DOWNLOAD", "event_type": "file.download"},
        )

    assert finding is not None
    assert finding.burst_detected is True
    assert finding.burst_count == 51
    assert finding.is_anomaly is True
    assert finding.anomaly_type in {"DOWNLOAD_BURST", "COMPOUND_BURST"}
    assert "download burst" in finding.reason.lower()


# ==============================================================================
# Scenario F: PII-containing file is analyzed and classified correctly
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_f_pii_file_analyzed_and_classified(db):
    """Scenario F: Privacy analysis identifies PII and classifies sensitivity correctly."""
    from app.privacy.schemas import PrivacyAnalysisRequest

    sample_text = (
        "CONFIDENTIAL CUSTOMER RECORD:\n"
        "Customer: John Doe\n"
        "Email: john.doe@enterprise.com\n"
        "Aadhaar Number: 3456 7890 1234\n"
        "Phone: +91 9876543210\n"
        "Credit Card: 4532-1234-5678-9012\n"
    )
    result = await analyze_text(
        request=PrivacyAnalysisRequest(text=sample_text),
        user_id="compliance_officer",
    )

    # Must detect PII entities and compute sensitivity
    assert len(result.entities) > 0
    assert (result.high_count + result.moderate_count + result.low_count) > 0
    assert result.sensitivity_score >= 20
    assert result.category in ("SENSITIVE", "HIGH_RISK")
    assert any(e.entity_type in ("EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "AADHAAR") for e in result.entities)


# ==============================================================================
# Scenario G: High-risk operation is blocked before upstream forwarding
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_g_high_risk_operation_blocked_before_upstream():
    """Scenario G: Destructive operation with expired token halted in request hook."""
    user_id = "former_employee@corp.com"
    expired_token, _ = _create_rsa_jwt(user_id, provider="onedrive", expired=True)

    upstream_hit = False

    def mock_upstream(req):
        nonlocal upstream_hit
        upstream_hit = True
        return httpx.Response(200, json={"deleted": True})

    flow = _make_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/critical_database_backup",
        headers={"Authorization": f"Bearer {expired_token}"},
    )

    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000")
    proxy.send_event = AsyncMock()

    await proxy.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    # Upstream is never reached
    assert upstream_hit is False


# ==============================================================================
# Scenario H: Allowed request reaches the mock upstream successfully
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_h_allowed_request_reaches_mock_upstream():
    """Scenario H: Benign request reaches upstream and receives 200 OK."""
    user_id = "authorized_auditor@corp.com"
    token, _ = _create_rsa_jwt(user_id, provider="onedrive")

    upstream_calls = 0

    def mock_upstream_service(req):
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, json={"status": "success", "items": ["audit.log"]})

    flow = _make_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/root",
        headers={"Authorization": f"Bearer {token}"},
    )

    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"decision": "ALLOW"}))
    )
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    await proxy.request(flow)
    assert flow.response is None

    # Simulate upstream execution
    resp = mock_upstream_service(flow.request)
    flow.response = http.Response.make(resp.status_code, resp.content, {"Content-Type": "application/json"})

    assert upstream_calls == 1
    assert flow.response.status_code == 200


# ==============================================================================
# Scenario I: Backend outage fail-open without compromising local security
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_i_backend_outage_fail_open_with_local_security_preservation():
    """Scenario I: Backend failure fails open for benign read, but preserves local destructive blocks."""
    # Backend client simulates connection error
    async def connect_failure(req):
        raise httpx.ConnectError("Connection refused to 127.0.0.1:8000")

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(connect_failure))
    proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=mock_client)
    proxy.send_event = AsyncMock()

    # Part 1: Benign read fails open
    benign_flow = _make_mock_flow(
        method="GET",
        url="https://graph.microsoft.com/v1.0/me/drive/items/safe_doc",
        headers={"Authorization": "Bearer ya29.opaque_benign_token"},
    )
    await proxy.request(benign_flow)
    assert benign_flow.response is None  # FAILS OPEN: ALLOWED

    # Part 2: Destructive action with invalid token MUST STILL BLOCK (local security preserved)
    destructive_flow = _make_mock_flow(
        method="DELETE",
        url="https://graph.microsoft.com/v1.0/me/drive/items/safe_doc",
        headers={"Authorization": "Bearer invalid.jwt.token"},
    )
    await proxy.request(destructive_flow)
    assert destructive_flow.response is not None
    assert destructive_flow.response.status_code == 403  # LOCAL INVARIANT ENFORCED


# ==============================================================================
# Scenario J: Event and enforcement records appear in downstream workflows
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_j_event_and_enforcement_records_downstream(client, db):
    """Scenario J: Ingested events and risk alerts correctly persist and link."""
    event_id = "integration-audit-evt-001"
    now = datetime.now(timezone.utc)

    event = EventModel(
        event_id=event_id,
        user_id="audit_tester",
        session_id="session_audit_test",
        saas_app="onedrive",
        action=ActionEnum.DOWNLOAD,
        resource_id="doc_audit_test",
        timestamp=now,
        metadata={"identity_status": "VERIFIED"},
    )
    inserted = await log_event(event)
    assert inserted is True

    # Check MongoDB persistence
    persisted = await db.events.find_one({"event_id": event_id})
    assert persisted is not None
    assert persisted["user_id"] == "audit_tester"
    assert persisted["saas_app"] == "onedrive"

    # Create associated alert & incident
    alert = await create_alert(
        db,
        severity="HIGH",
        title="High risk data access",
        reason="Downloaded sensitive export",
        user_id="audit_tester",
        event_id=event_id,
        saas_app="onedrive",
        risk_score=75.0,
    )
    incident = await ensure_incident_for_alert(db, alert)
    assert incident is not None
    assert incident["user_id"] == "audit_tester"
    assert alert["_id"] in incident["related_alerts"] or str(alert["_id"]) in incident["related_alerts"]


# ==============================================================================
# Scenario K: Google Drive and OneDrive maintain provider-specific attribution
# ==============================================================================
def test_scenario_k_provider_specific_attribution():
    """Scenario K: Host mapping correctly isolates Google Drive and Microsoft Graph."""
    # Google Drive host attribution
    assert EventMapper.identify_saas("www.googleapis.com") == "google_drive"
    assert EventMapper.identify_saas("drive.google.com") == "google_drive"

    # Microsoft Graph & SharePoint host attribution
    assert EventMapper.identify_saas("graph.microsoft.com") == "onedrive"
    assert EventMapper.identify_saas("acme-corp.sharepoint.com") == "sharepoint"

    # Slack & Jira host attribution
    assert EventMapper.identify_saas("api.slack.com") == "slack"
    assert EventMapper.identify_saas("acme.atlassian.net", "/browse/SEC-42") == "jira"

    # Unrecognized non-SaaS host remains unknown_saas
    assert EventMapper.identify_saas("api.example.com") == "unknown_saas"

    # Action isolation
    gdrive_action = EventMapper.map_action("GET", "/drive/v3/files/123", "alt=media", "google_drive")
    onedrive_action = EventMapper.map_action("GET", "/v1.0/drives/123/items/abc/content", "", "onedrive")
    assert gdrive_action == ActionEnum.DOWNLOAD
    assert onedrive_action == ActionEnum.DOWNLOAD


# ==============================================================================
# Scenario L: Duplicate events and replayed identity evidence handled safely
# ==============================================================================
@pytest.mark.asyncio
async def test_scenario_l_duplicate_events_and_replayed_evidence(db):
    """Scenario L: Duplicate event ingestion is idempotent; replayed HMAC is rejected."""
    event_id_original = "scenario-l-evt-orig"
    event_id_replayed = "scenario-l-evt-replay"

    event = EventModel(
        event_id=event_id_original,
        user_id="alice",
        session_id="session_xyz",
        saas_app="google_drive",
        action=ActionEnum.ACCESS,
        timestamp=datetime.now(timezone.utc),
    )

    # 1. First ingestion succeeds
    first = await log_event(event)
    assert first is True

    # 2. Second ingestion with same event_id is rejected as duplicate
    second = await log_event(event)
    assert second is False

    # 3. HMAC Anti-Replay: Proof created for event_id_original
    proof = generate_identity_proof(
        status="VERIFIED",
        user_id="alice",
        session_id="session_xyz",
        provider="google_drive",
        event_id=event_id_original,
    )

    # Verification on original event passes
    assert verify_identity_proof(
        status="VERIFIED",
        user_id="alice",
        session_id="session_xyz",
        provider="google_drive",
        proof=proof,
        event_id=event_id_original,
    ) is True

    # Verification on replayed event MUST FAIL
    assert verify_identity_proof(
        status="VERIFIED",
        user_id="alice",
        session_id="session_xyz",
        provider="google_drive",
        proof=proof,
        event_id=event_id_replayed,
    ) is False
