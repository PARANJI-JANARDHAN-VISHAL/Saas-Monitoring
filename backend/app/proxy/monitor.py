"""mitmproxy addon that forwards SaaS API metadata to the monitor backend
and enforces transparent inline request blocking for unauthorized or high-risk actions.

Only request/response metadata is forwarded. Authorization, cookie and API-key
headers are redacted before the event is created. The proxy authenticates to
the backend with ``INGESTION_API_KEY`` and never supplies a trusted user identity.

Transparent Inline Request Blocking:
- Intercepts requests in the ``request(flow)`` lifecycle hook before upstream transmission.
- Evaluates SaaS provider, mapped action, token identity claims, and security policy.
- If policy dictates BLOCK: sets ``flow.response = http.Response.make(403, ...)`` halting
  the request before it can reach the SaaS provider upstream.
- Emits blocked event telemetry to backend.
- Fails open gracefully for general traffic during backend outages to prevent SaaS DoS,
  while maintaining local fail-closed invariants for destructive actions with invalid tokens.
- Never recursively intercepts its own backend telemetry requests.
"""

from datetime import datetime, timezone
import json
import logging
import os
from typing import Dict, Optional, Set
from urllib.parse import urlparse
import uuid

import httpx
from mitmproxy import http, tls

from app.core.config import settings
from app.models.cloud_activity import CollectionMethod, EventOrigin
from app.models.event import EventModel
from app.proxy.event_mapper import EventMapper
from app.services.inline_enforcement import (
    EnforcementDecision,
    InlineEnforcementEngine,
)
from app.services.token_validator import (
    IdentityValidationStatus,
    SaaSTokenValidator,
)

logger = logging.getLogger(__name__)

BACKEND_URL = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")


def is_pfs_cipher(tls_version: Optional[str], cipher_name: Optional[str]) -> bool:
    """Return True if the negotiated TLS protocol/cipher provides Perfect Forward Secrecy (ECDHE/DHE/TLS 1.3)."""
    ver = str(tls_version or "").upper()
    cipher = str(cipher_name or "").upper()
    if "1.3" in ver or "TLS1_3" in ver or "TLSV1.3" in ver:
        return True
    return ("ECDHE" in cipher) or ("_DHE_" in cipher) or cipher.startswith("DHE-")


class APIMonitorProxy:
    def __init__(
        self,
        backend_url: Optional[str] = None,
        client: Optional[httpx.AsyncClient] = None,
        allowed_hosts: Optional[Set[str]] = None,
    ):
        self.backend_url = (backend_url or BACKEND_URL).rstrip("/")
        self.api_url = f"{self.backend_url}{settings.API_V1_STR}/events"
        self.headers = {}
        if settings.INGESTION_API_KEY:
            self.headers["X-Ingestion-Key"] = settings.INGESTION_API_KEY
        self.client = client or httpx.AsyncClient(timeout=10.0, verify=True, headers=self.headers)
        backend_parsed = urlparse(self.backend_url)
        self.backend_host = backend_parsed.hostname or "127.0.0.1"
        env_hosts = {
            h.strip().lower()
            for h in os.getenv("PROXY_ALLOWED_HOSTS", "").split(",")
            if h.strip()
        }
        self.allowed_hosts: Set[str] = (allowed_hosts or set()) | env_hosts
        self.sni_bypassed_count = 0
        self.tls_telemetry: Dict[str, Dict[str, object]] = {}

    def is_approved_host(self, host: Optional[str]) -> bool:
        """Selectively authorize enterprise SaaS domains and explicit test allowlist hosts."""
        if not host:
            return False
        clean = host.strip().lower().split(":", 1)[0]
        if clean in self.allowed_hosts:
            return True
        return EventMapper.identify_saas(clean) != "unknown_saas"

    @staticmethod
    def _extract_cipher_info(conn) -> tuple[Optional[str], Optional[str]]:
        if conn is None:
            return None, None
        tls_ver = getattr(conn, "tls_version", None)
        raw_cipher = getattr(conn, "cipher", None)
        if isinstance(raw_cipher, (tuple, list)) and raw_cipher:
            cipher_name = str(raw_cipher[0])
        else:
            cipher_name = str(raw_cipher) if raw_cipher else None
        return (str(tls_ver) if tls_ver else None), cipher_name

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Selective SNI interception: bypass non-SaaS personal/unapproved TLS hosts before MITM decryption."""
        sni = None
        client_hello = getattr(data, "client_hello", None)
        if client_hello is not None:
            sni = getattr(client_hello, "sni", None)
        ctx = getattr(data, "context", None)
        if not sni and ctx is not None:
            sni = getattr(getattr(ctx, "client", None), "sni", None) or getattr(getattr(ctx, "server", None), "sni", None)
        server_addr = None
        if ctx is not None and getattr(getattr(ctx, "server", None), "address", None):
            server_addr = ctx.server.address[0]

        target_host = str(sni or server_addr or "").strip().lower()
        # Never bypass loopback proxy backend unless explicit SNI denies non-SaaS host
        if target_host and not self.is_approved_host(target_host):
            data.ignore_connection = True
            self.sni_bypassed_count += 1
            logger.debug("SNI bypass: ignoring non-SaaS TLS connection to %s", target_host)

    def tls_established_client(self, data: tls.TlsData) -> None:
        """Capture negotiated TLS version & cipher suite on client->proxy leg."""
        ctx = getattr(data, "context", None)
        conn = getattr(data, "conn", None) or (getattr(ctx, "client", None) if ctx else None)
        tls_ver, cipher = self._extract_cipher_info(conn)
        conn_id = str(getattr(conn, "id", "client"))
        rec = self.tls_telemetry.setdefault(conn_id, {})
        rec.update({
            "client_tls_version": tls_ver,
            "client_cipher": cipher,
            "client_pfs": is_pfs_cipher(tls_ver, cipher),
        })

    def tls_established_server(self, data: tls.TlsData) -> None:
        """Capture negotiated TLS version & cipher suite on proxy->server upstream leg."""
        ctx = getattr(data, "context", None)
        conn = getattr(data, "conn", None) or (getattr(ctx, "server", None) if ctx else None)
        client_conn = getattr(ctx, "client", None) if ctx else None
        tls_ver, cipher = self._extract_cipher_info(conn)
        conn_id = str(getattr(client_conn, "id", getattr(conn, "id", "server")))
        rec = self.tls_telemetry.setdefault(conn_id, {})
        rec.update({
            "server_tls_version": tls_ver,
            "server_cipher": cipher,
            "server_pfs": is_pfs_cipher(tls_ver, cipher),
        })

    async def send_event(self, event_data: dict):
        try:
            response = await self.client.post(self.api_url, json=event_data)
            if response.status_code not in (200, 201):
                # Avoid logging response bodies: they may contain internal detail.
                logger.error(
                    "Failed to ingest event %s: HTTP %s",
                    event_data.get("event_id"),
                    response.status_code,
                )
            else:
                logger.info("Ingested event %s", event_data.get("event_id"))
        except httpx.HTTPError as exc:
            logger.error(
                "Error sending event %s to backend: %s",
                event_data.get("event_id"),
                type(exc).__name__,
            )

    async def request(self, flow: http.HTTPFlow):
        """Intercept requests before upstream forwarding and apply transparent enforcement."""
        raw_host = flow.request.host
        host = (flow.request.pretty_host or raw_host or "").split(":", 1)[0]
        path = flow.request.path

        # 1. Non-recursive loop prevention: never intercept our own backend calls
        backend_hosts = {"127.0.0.1", "localhost", self.backend_host}
        if host in backend_hosts and (
            "/api/" in path or settings.API_V1_STR in path
        ):
            return

        # 2. SaaS Host & Path Filter: only intercept recognized SaaS file platforms
        saas_platform = EventMapper.identify_saas(host, path)
        if saas_platform == "unknown_saas":
            return

        method = flow.request.method
        url = flow.request.url
        parsed_url = urlparse(url)
        # Keep query credentials out of paths and enforcement log fields; the
        # separately stored query is passed through the shared redactor.
        path = parsed_url.path
        query_str = parsed_url.query
        headers = dict(flow.request.headers)

        client_ip = (
            flow.client_conn.peername[0]
            if flow.client_conn and flow.client_conn.peername
            else "unknown"
        )

        action = EventMapper.map_action(method, path, query_str, saas_platform)
        action_name = action.value if hasattr(action, "value") else str(action)
        resource_id = EventMapper.extract_resource_info(path, saas_platform, query_str)
        resource_name = EventMapper.extract_resource_name(path, saas_platform, query_str)

        # 3. Real-time Identity Validation
        event_id = str(uuid.uuid4())
        validation = SaaSTokenValidator.validate_request_identity(
            headers=headers,
            provider=saas_platform,
            event_id=event_id,
        )

        # 4. Transparent Inline Enforcement Evaluation
        enforcement_result = await InlineEnforcementEngine.evaluate_request(
            method=method,
            host=host,
            path=path,
            query=query_str,
            headers=headers,
            saas_app=saas_platform,
            action=action_name,
            resource_id=resource_id,
            validation_result=validation,
            client_ip=client_ip,
            backend_client=self.client,
            backend_url=self.backend_url,
            timeout=1.5,
            evaluation_id=event_id,
        )

        # 5. Execute BLOCK Decision if triggered
        if enforcement_result.is_blocked:
            logger.warning(
                "INLINE ENFORCEMENT BLOCKED: saas=%s action=%s host=%s path=%s reason=%s policy=%s",
                saas_platform,
                action_name,
                host,
                path,
                enforcement_result.reason,
                enforcement_result.policy_id,
            )
            user_id = validation.user_id if validation.status == IdentityValidationStatus.VERIFIED else None
            if InlineEnforcementEngine.wants_html_response(headers):
                html_page = InlineEnforcementEngine.make_blocked_html_page(
                    reason=enforcement_result.reason,
                    saas_app=saas_platform,
                    action=action_name,
                    policy_id=enforcement_result.policy_id,
                    risk_score=enforcement_result.risk_score,
                    request_url=url,
                    user_label=user_id,
                )
                body_bytes = html_page.encode("utf-8")
                response_content_type = "text/html; charset=utf-8"
                response_headers = {
                    "Content-Type": response_content_type,
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "X-Enforcement-Action": "BLOCK",
                    "X-Enforcement-Reason": enforcement_result.reason,
                }
            else:
                safe_body = enforcement_result.safe_response_body or InlineEnforcementEngine.make_safe_response_body(
                    reason=enforcement_result.reason,
                    saas_app=saas_platform,
                    action=action_name,
                    policy_id=enforcement_result.policy_id,
                    risk_score=enforcement_result.risk_score,
                )
                body_bytes = json.dumps(safe_body).encode("utf-8")
                response_content_type = "application/json"
                response_headers = {
                    "Content-Type": response_content_type,
                    "X-Enforcement-Action": "BLOCK",
                    "X-Enforcement-Reason": enforcement_result.reason,
                }

            # Halts flow and returns HTTP 403 Forbidden directly to client.
            # Upstream SaaS destination is NEVER contacted.
            flow.response = http.Response.make(
                status_code=403,
                content=body_bytes,
                headers=response_headers,
            )
            flow.metadata["enforcement_blocked"] = True

            # Emit blocked event telemetry to backend
            session_id = validation.session_id or EventMapper.get_identity_from_headers(headers)
            blocked_event = EventModel(
                event_id=event_id,
                user_id=user_id,
                session_id=session_id,
                saas_app=saas_platform,
                action=action,
                resource_id=resource_id,
                resource_name=resource_name,
                device_info={"ip_address": client_ip},
                metadata={
                    "http_method": method,
                    "host": host,
                    "path": path,
                    "query": EventMapper.sanitize_query(query_str),
                    "status_code": 403,
                    "content_type": response_content_type,
                    "request_size": len(flow.request.content) if flow.request.content else 0,
                    "response_size": len(body_bytes),
                    "headers": EventMapper.sanitize_headers(headers),
                    "identity_status": validation.status.value,
                    "identity_reason": validation.reason,
                    "identity_verified": validation.status == IdentityValidationStatus.VERIFIED,
                    "identity_claims": validation.claims_summary,
                    "identity_proof": validation.evidence_proof,
                    "enforcement_decision": "BLOCK",
                    "enforcement_reason": enforcement_result.reason,
                    "enforcement_policy_id": enforcement_result.policy_id,
                    "blocked_before_upstream": True,
                    "collection_method": CollectionMethod.PROXY_OBSERVED_ACTION.value,
                    "event_origin": EventOrigin.PROXY_OBSERVED_ACTION.value,
                },
            )
            await self.send_event(blocked_event.model_dump(mode="json"))

    async def response(self, flow: http.HTTPFlow):
        """Intercept responses for allowed SaaS requests and emit response telemetry."""
        # If request was already short-circuited and blocked, skip duplicate telemetry
        if flow.metadata.get("enforcement_blocked"):
            return

        host = (flow.request.pretty_host or flow.request.host or "").split(":", 1)[0]
        saas_platform = EventMapper.identify_saas(host, flow.request.path)
        if saas_platform == "unknown_saas":
            return

        method = flow.request.method
        url = flow.request.url
        headers = dict(flow.request.headers)

        status_code = flow.response.status_code if flow.response else 0
        content_type = flow.response.headers.get("Content-Type", "") if flow.response else ""
        request_size = len(flow.request.content) if flow.request.content else 0
        response_size = len(flow.response.content) if flow.response and flow.response.content else 0

        client_ip = (
            flow.client_conn.peername[0]
            if flow.client_conn and flow.client_conn.peername
            else "unknown"
        )

        event = EventMapper.create_event_from_request(
            method=method,
            url=url,
            headers=headers,
            client_ip=client_ip,
            status_code=status_code,
            content_type=content_type,
            request_size=request_size,
            response_size=response_size,
        )

        logger.info(
            "SaaS=%s method=%s action=%s status=%s",
            event.saas_app,
            method,
            event.action,
            status_code,
        )
        conn_id = str(getattr(flow.client_conn, "id", ""))
        tls_info = self.tls_telemetry.get(conn_id) if conn_id else None
        if tls_info:
            event.metadata["tls"] = dict(tls_info)
        await self.send_event(event.model_dump(mode="json"))

    async def done(self):
        await self.client.aclose()


addons = [APIMonitorProxy()]
