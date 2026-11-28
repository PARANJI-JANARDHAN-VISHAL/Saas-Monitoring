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
from typing import Optional
from urllib.parse import urlparse
import uuid

import httpx
from mitmproxy import http

from app.core.config import settings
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


class APIMonitorProxy:
    def __init__(
        self,
        backend_url: Optional[str] = None,
        client: Optional[httpx.AsyncClient] = None,
    ):
        self.backend_url = (backend_url or BACKEND_URL).rstrip("/")
        self.api_url = f"{self.backend_url}{settings.API_V1_STR}/events"
        self.headers = {}
        if settings.INGESTION_API_KEY:
            self.headers["X-Ingestion-Key"] = settings.INGESTION_API_KEY
        self.client = client or httpx.AsyncClient(timeout=10.0, verify=True, headers=self.headers)
        backend_parsed = urlparse(self.backend_url)
        self.backend_host = backend_parsed.hostname or "127.0.0.1"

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
        host = flow.request.host
        path = flow.request.path

        # 1. Non-recursive loop prevention: never intercept our own backend calls
        backend_hosts = {"127.0.0.1", "localhost", self.backend_host}
        if host in backend_hosts and (
            "/api/" in path or settings.API_V1_STR in path
        ):
            return

        # 2. SaaS Host Filter: only intercept recognized SaaS platforms
        saas_platform = EventMapper.identify_saas(host)
        if saas_platform == "unknown_saas":
            return

        method = flow.request.method
        url = flow.request.url
        parsed_url = urlparse(url)
        query_str = parsed_url.query
        headers = dict(flow.request.headers)

        client_ip = (
            flow.client_conn.peername[0]
            if flow.client_conn and flow.client_conn.peername
            else "unknown"
        )

        action = EventMapper.map_action(method, path, query_str, saas_platform)
        action_name = action.value if hasattr(action, "value") else str(action)
        resource_id = EventMapper.extract_resource_info(path, saas_platform)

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
            safe_body = enforcement_result.safe_response_body or InlineEnforcementEngine.make_safe_response_body(
                reason=enforcement_result.reason,
                saas_app=saas_platform,
                action=action_name,
                policy_id=enforcement_result.policy_id,
                risk_score=enforcement_result.risk_score,
            )
            body_bytes = json.dumps(safe_body).encode("utf-8")
            response_headers = {
                "Content-Type": "application/json",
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
            user_id = validation.user_id if validation.status == IdentityValidationStatus.VERIFIED else None
            session_id = validation.session_id or EventMapper.get_identity_from_headers(headers)
            blocked_event = EventModel(
                event_id=event_id,
                user_id=user_id,
                session_id=session_id,
                saas_app=saas_platform,
                action=action,
                resource_id=resource_id,
                device_info={"ip_address": client_ip},
                metadata={
                    "http_method": method,
                    "host": host,
                    "path": path,
                    "query": query_str,
                    "status_code": 403,
                    "content_type": "application/json",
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
                },
            )
            await self.send_event(blocked_event.model_dump(mode="json"))

    async def response(self, flow: http.HTTPFlow):
        """Intercept responses for allowed SaaS requests and emit response telemetry."""
        # If request was already short-circuited and blocked, skip duplicate telemetry
        if flow.metadata.get("enforcement_blocked"):
            return

        host = flow.request.host
        saas_platform = EventMapper.identify_saas(host)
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
        await self.send_event(event.model_dump(mode="json"))

    async def done(self):
        await self.client.aclose()


addons = [APIMonitorProxy()]
