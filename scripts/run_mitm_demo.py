#!/usr/bin/env python3
"""Reproducible End-to-End MITM Proxy Security Demonstration (IEEE Figures 1 & 8).

Demonstrates all five real-time firewall-layer proxy behaviors against the actual
``APIMonitorProxy`` and FastAPI backend (``app.main.app`` via ASGI transport):
  1. Selective SNI bypass for personal/non-SaaS traffic (GDPR Art. 5).
  2. Allowed benign SaaS API traffic forwarded upstream.
  3. Inline 403 block for browser clients -> IEEE Figure 8 branded HTML page
     (with XSS escaping, security headers, and query-token stripping).
  4. Inline 403 block for API clients -> structured JSON response.
  5. Restricted-user inline block for subsequent cloud download attempts.

Records real measured latencies per scenario and saves a live HTML artifact of
the Figure 8 blocked page so it can be opened directly in a browser during demos.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
TESTS_DIR = ROOT / "tests"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from app.core.config import settings  # noqa: E402
import app.database.mongodb as mongodb  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402
from app.proxy.monitor import APIMonitorProxy  # noqa: E402
from app.services.inline_enforcement import InlineEnforcementEngine  # noqa: E402
from mock_database import MockDatabase  # noqa: E402


def _make_flow(method: str, url: str, headers: Dict[str, str]):
    parts = urlsplit(url)
    flow = MagicMock()
    flow.request = MagicMock()
    flow.request.method = method
    flow.request.url = url
    flow.request.host = parts.hostname or ""
    flow.request.pretty_host = parts.hostname or ""
    flow.request.path = parts.path + (f"?{parts.query}" if parts.query else "")
    flow.request.headers = headers
    flow.request.content = b""
    flow.client_conn = MagicMock()
    flow.client_conn.peername = ("127.0.0.1", 55100)
    flow.response = None
    flow.metadata = {}
    return flow


def _make_tls_clienthello(sni: str):
    data = MagicMock()
    data.ignore_connection = False
    data.client_hello = MagicMock()
    data.client_hello.sni = sni
    data.context = MagicMock()
    data.context.client = MagicMock(sni=sni)
    data.context.server = MagicMock(sni=sni, address=(sni, 443))
    return data


async def run_mitm_demonstration(output_dir: Path | None = None) -> Dict[str, Any]:
    original_db = mongodb.db_client.db
    original_key = settings.INGESTION_API_KEY
    original_auto_risk = settings.AUTO_RISK_ENABLED

    db = MockDatabase()
    mongodb.db_client.db = db
    settings.INGESTION_API_KEY = "demo-internal-ingestion-key"
    settings.AUTO_RISK_ENABLED = False

    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()

    scenarios: Dict[str, Any] = {}
    sample_html = ""

    try:
        transport = httpx.ASGITransport(app=fastapi_app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8000",
            headers={"X-Ingestion-Key": settings.INGESTION_API_KEY},
            timeout=10.0,
        ) as client:
            proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=client)

            # 1. SNI Selective Bypass (Personal Banking vs Sanctioned SaaS)
            t0 = time.perf_counter()
            banking_tls = _make_tls_clienthello("online.chase.com")
            saas_tls = _make_tls_clienthello("www.googleapis.com")
            proxy.tls_clienthello(banking_tls)
            proxy.tls_clienthello(saas_tls)
            scenarios["sni_selective_bypass"] = {
                "personal_banking_host": "online.chase.com",
                "personal_bypassed": bool(banking_tls.ignore_connection),
                "sanctioned_saas_host": "www.googleapis.com",
                "saas_intercepted": not bool(saas_tls.ignore_connection),
                "sni_bypassed_count": proxy.sni_bypassed_count,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

            # 2. Allowed Benign SaaS Traffic
            t0 = time.perf_counter()
            benign_flow = _make_flow(
                "GET",
                "https://www.googleapis.com/drive/v3/files/quarterly_plan_2026",
                {"Authorization": "Bearer ya29.opaque_benign_session", "Accept": "application/json"},
            )
            await proxy.request(benign_flow)
            scenarios["allowed_benign_saas"] = {
                "method": "GET",
                "saas_app": "google_drive",
                "forwarded_upstream": benign_flow.response is None,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

            # 3. High-Risk Inline Block — Browser Client (Figure 8 HTML 403)
            t0 = time.perf_counter()
            browser_flow = _make_flow(
                "DELETE",
                "https://www.googleapis.com/drive/v3/files/payroll_master_2026?access_token=leaked_query_secret",
                {
                    "Authorization": "Bearer invalid.jwt.token",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                },
            )
            await proxy.request(browser_flow)
            sample_html = browser_flow.response.text if browser_flow.response else ""
            scenarios["blocked_browser_html_fig8"] = {
                "status_code": browser_flow.response.status_code if browser_flow.response else None,
                "content_type": browser_flow.response.headers.get("Content-Type") if browser_flow.response else None,
                "x_frame_options": browser_flow.response.headers.get("X-Frame-Options") if browser_flow.response else None,
                "x_content_type_options": browser_flow.response.headers.get("X-Content-Type-Options") if browser_flow.response else None,
                "contains_branded_heading": "Google Drive Access Blocked" in sample_html,
                "query_secret_stripped": "leaked_query_secret" not in sample_html,
                "bearer_secret_stripped": "invalid.jwt.token" not in sample_html,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

            # 4. High-Risk Inline Block — API Client (Structured JSON 403)
            t0 = time.perf_counter()
            api_flow = _make_flow(
                "DELETE",
                "https://graph.microsoft.com/v1.0/me/drive/items/confidential_hr_file",
                {"Authorization": "Bearer invalid.jwt.token", "Accept": "application/json"},
            )
            await proxy.request(api_flow)
            api_payload = json.loads(api_flow.response.text) if api_flow.response else {}
            scenarios["blocked_api_json"] = {
                "status_code": api_flow.response.status_code if api_flow.response else None,
                "content_type": api_flow.response.headers.get("Content-Type") if api_flow.response else None,
                "policy_action": api_payload.get("policy_action"),
                "policy_id": api_payload.get("policy_id"),
                "status": api_payload.get("status"),
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

            # 5. Restricted User Inline Block
            InlineEnforcementEngine.register_restricted_user("compromised-user-1")
            t0 = time.perf_counter()
            from app.services.token_validator import IdentityValidationResult, IdentityValidationStatus
            decision = await InlineEnforcementEngine.evaluate_request(
                method="GET",
                host="graph.microsoft.com",
                path="/v1.0/me/drive/items/doc1/content",
                query="",
                headers={"Accept": "application/json"},
                saas_app="onedrive",
                action="DOWNLOAD",
                resource_id="doc1",
                validation_result=IdentityValidationResult(
                    status=IdentityValidationStatus.VERIFIED,
                    user_id="compromised-user-1",
                    session_id="sess-1",
                    provider="onedrive",
                    reason="verified",
                ),
            )
            scenarios["restricted_user_inline_block"] = {
                "decision": decision.decision.value,
                "status_code": decision.status_code,
                "policy_id": decision.policy_id,
                "reason": decision.reason,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

            ingested_events = await db.events.count_documents({})
    finally:
        mongodb.db_client.db = original_db
        settings.INGESTION_API_KEY = original_key
        settings.AUTO_RISK_ENABLED = original_auto_risk
        InlineEnforcementEngine.clear_restricted_users()
        InlineEnforcementEngine.clear_sensitive_resources()

    result: Dict[str, Any] = {
        "demonstration": "mitm_proxy_end_to_end_validation",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "ingested_blocked_events_in_db": ingested_events,
        "scenarios": scenarios,
        "limitations": [
            "Executed via real APIMonitorProxy + FastAPI ASGI transport with in-memory MockDatabase (no external WAN RTT or OS-level browser proxy certificate installation required).",
            "For live browser TLS interception on a laptop, run `python scripts/run_proxy.py`, install mitmproxy's local CA cert, and configure browser HTTP/HTTPS proxy to 127.0.0.1:8080.",
        ],
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        html_path = output_dir / "figure8_blocked_page_sample.html"
        json_path = output_dir / "mitm_demo_report.json"
        if sample_html:
            html_path.write_text(sample_html, encoding="utf-8")
        json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        result["artifacts"] = {
            "figure8_html": str(html_path),
            "demo_json": str(json_path),
        }

    return result


def main() -> None:
    report = asyncio.run(run_mitm_demonstration(output_dir=ROOT / "experiments" / "results"))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
