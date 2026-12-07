"""Inbound SaaS provider webhook endpoints (Slack Events API)."""

from __future__ import annotations

import hashlib
import json
import logging
import traceback
from typing import Any, Dict
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request

from app.core.config import settings
from app.database.mongodb import get_database
from app.services.audit import record_audit
from app.services.jira_webhook import (
    normalize_jira_webhook_payload,
    validate_jira_timestamp,
    verify_jira_signature,
)
from app.services.monitoring import log_event
from app.services.slack_webhook import (
    normalize_slack_event_callback,
    verify_slack_signature,
)

logger = logging.getLogger(__name__)
router = APIRouter()

MAX_WEBHOOK_BODY_BYTES = 262144  # 256 KB upper bound for webhook envelopes

_SLACK_DIAGNOSTIC_FIELDS = {
    "slack_event_id",
    "event_id",
    "event_type",
    "saas_app",
    "action",
    "source",
    "outcome",
    "reason_code",
    "failed_stage",
    "error_type",
}


def _safe_slack_diagnostic_value(value: Any, max_length: int = 128) -> str | None:
    """Keep diagnostic values to bounded identifier-like ASCII text."""
    if not isinstance(value, str):
        return None
    safe_value = "".join(
        char for char in value
        if char.isascii() and (char.isalnum() or char in "._:-")
    )[:max_length]
    return safe_value or None


def _log_slack_diagnostic(
    level: int,
    *,
    stage: str,
    correlation_id: str,
    **fields: Any,
) -> None:
    """Emit a single-line structured record containing only allowlisted metadata."""
    record = {
        "component": "slack_webhook",
        "stage": stage,
        "correlation_id": correlation_id,
    }
    for field, value in fields.items():
        if field not in _SLACK_DIAGNOSTIC_FIELDS:
            continue
        safe_value = _safe_slack_diagnostic_value(value)
        if safe_value is not None:
            record[field] = safe_value
    logger.log(
        level,
        "slack_webhook_diagnostic %s",
        json.dumps(record, sort_keys=True, separators=(",", ":")),
    )


def _log_slack_failure(
    correlation_id: str,
    *,
    failed_stage: str,
    reason_code: str,
    level: int = logging.ERROR,
    **fields: Any,
) -> None:
    _log_slack_diagnostic(
        level,
        stage="processing_failed",
        correlation_id=correlation_id,
        outcome="failed",
        reason_code=reason_code,
        failed_stage=failed_stage,
        **fields,
    )


@router.post("/slack")
async def receive_slack_webhook(request: Request):
    """Receive and verify Slack Events API callbacks and URL verification challenges.

    Security:
    - Verifies ``X-Slack-Signature`` and ``X-Slack-Request-Timestamp`` before
      inspecting or echoing any payload fields.
    - Never logs signing secrets, signatures, tokens, or raw request bodies.
    """
    correlation_id = uuid4().hex
    _log_slack_diagnostic(
        logging.INFO,
        stage="request_received",
        correlation_id=correlation_id,
    )
    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
        _log_slack_failure(
            correlation_id,
            failed_stage="request_body",
            reason_code="payload_too_large",
            level=logging.WARNING,
        )
        raise HTTPException(status_code=413, detail="Webhook payload exceeds maximum allowed size")

    is_valid, reason = verify_slack_signature(
        raw_body=raw_body,
        timestamp_header=request.headers.get("X-Slack-Request-Timestamp"),
        signature_header=request.headers.get("X-Slack-Signature"),
    )
    if not is_valid:
        if reason == "missing_signature_headers":
            # Unsigned traffic (e.g. health/diagnostic probes or manual requests)
            # is always rejected with HTTP 401, but logged at INFO to avoid
            # conflating expected unsigned probes with genuine Slack signature
            # mismatches or replay attacks.
            _log_slack_diagnostic(
                logging.INFO,
                stage="unsigned_request_rejected",
                correlation_id=correlation_id,
                outcome="rejected",
                reason_code=reason,
            )
        else:
            _log_slack_diagnostic(
                logging.WARNING,
                stage="signature_verification_failed",
                correlation_id=correlation_id,
                outcome="failed",
                reason_code=reason,
            )
        db = get_database()
        if reason == "signing_secret_not_configured":
            raise HTTPException(status_code=503, detail="Slack inbound webhook signing secret is not configured")
        if db is not None:
            await record_audit(
                db,
                "slack_webhook",
                "SERVICE",
                "slack.webhook.rejected",
                "webhook",
                "slack",
                "denied",
                reason=reason,
                client_ip=request.client.host if request.client else None,
            )
        raise HTTPException(status_code=401, detail=f"Slack webhook verification failed ({reason})")

    _log_slack_diagnostic(
        logging.INFO,
        stage="signature_verification_passed",
        correlation_id=correlation_id,
    )

    try:
        payload: Dict[str, Any] = json.loads(raw_body.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        _log_slack_failure(
            correlation_id,
            failed_stage="payload_decode",
            reason_code="invalid_json_payload",
            level=logging.WARNING,
        )
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    envelope_type = str(payload.get("type") or "").strip().lower()

    # 1. Slack Events API URL verification handshake
    if envelope_type == "url_verification":
        challenge = payload.get("challenge")
        if not isinstance(challenge, str) or not challenge.strip():
            _log_slack_failure(
                correlation_id,
                failed_stage="url_verification",
                reason_code="missing_url_verification_challenge",
                level=logging.WARNING,
            )
            raise HTTPException(status_code=400, detail="Missing challenge value")
        _log_slack_diagnostic(
            logging.INFO,
            stage="url_verification_handled",
            correlation_id=correlation_id,
        )
        return {"challenge": challenge}

    # 2. Slack Events API event_callback ingestion
    if envelope_type != "event_callback":
        _log_slack_diagnostic(
            logging.INFO,
            stage="event_ignored",
            correlation_id=correlation_id,
            outcome="ignored",
            reason_code="unsupported_envelope_type",
        )
        return {"status": "ignored", "reason": "unsupported_envelope_type"}

    event_obj = payload.get("event")
    slack_event_id = _safe_slack_diagnostic_value(payload.get("event_id"), max_length=96)
    event_type = _safe_slack_diagnostic_value(
        event_obj.get("type") if isinstance(event_obj, dict) else None,
        max_length=64,
    ) or "unknown"
    _log_slack_diagnostic(
        logging.INFO,
        stage="event_callback_received",
        correlation_id=correlation_id,
        slack_event_id=slack_event_id,
    )
    _log_slack_diagnostic(
        logging.INFO,
        stage="event_type_identified",
        correlation_id=correlation_id,
        slack_event_id=slack_event_id,
        event_type=event_type,
    )

    db = get_database()
    if db is None:
        _log_slack_failure(
            correlation_id,
            failed_stage="event_normalization",
            reason_code="database_not_connected",
            slack_event_id=slack_event_id,
            event_type=event_type,
        )
        raise HTTPException(status_code=503, detail="Database not connected")

    try:
        event = await normalize_slack_event_callback(payload, db=db)
    except Exception as exc:
        _log_slack_failure(
            correlation_id,
            failed_stage="event_normalization",
            reason_code="unexpected_processing_error",
            error_type=type(exc).__name__,
            slack_event_id=slack_event_id,
            event_type=event_type,
        )
        raise HTTPException(status_code=500, detail="Slack webhook processing failed") from exc
    if event is None:
        _log_slack_diagnostic(
            logging.INFO,
            stage="event_ignored",
            correlation_id=correlation_id,
            slack_event_id=slack_event_id,
            event_type=event_type,
            outcome="ignored",
            reason_code="unsupported_event_type",
        )
        return {"status": "ignored", "reason": "unsupported_event_type"}

    diagnostic_event_fields = {
        "slack_event_id": slack_event_id,
        "event_id": event.event_id,
        "event_type": event_type,
        "saas_app": event.saas_app,
        "action": event.action.value,
        "source": event.source,
    }
    _log_slack_diagnostic(
        logging.INFO,
        stage="event_normalized",
        correlation_id=correlation_id,
        **diagnostic_event_fields,
    )

    try:
        inserted = await log_event(event)
    except Exception as exc:
        _log_slack_failure(
            correlation_id,
            failed_stage="event_persistence",
            reason_code="event_persistence_failed",
            error_type=type(exc).__name__,
            **diagnostic_event_fields,
        )
        raise HTTPException(status_code=500, detail="Slack webhook processing failed") from exc

    outcome = "ingested" if inserted else "duplicate"
    _log_slack_diagnostic(
        logging.INFO,
        stage="event_persisted" if inserted else "event_duplicate",
        correlation_id=correlation_id,
        outcome=outcome,
        **diagnostic_event_fields,
    )

    await record_audit(
        db,
        "slack_webhook",
        "SERVICE",
        "slack.webhook.ingested",
        "event",
        event.event_id,
        "success" if inserted else "duplicate",
        client_ip=request.client.host if request.client else None,
        metadata={
            "provider": "slack",
            "source": "provider_webhook",
            "event_type": event.event_type,
            "identity_verified": bool((event.metadata or {}).get("identity_verified")),
        },
    )

    if inserted and event.user_id:
        try:
            from app.services.risk_pipeline import evaluate_persisted_endpoint_event

            ev_doc = await db.events.find_one({"event_id": event.event_id})
            if ev_doc:
                await evaluate_persisted_endpoint_event(db, ev_doc)
        except Exception as exc:
            _log_slack_diagnostic(
                logging.WARNING,
                stage="risk_evaluation_failed",
                correlation_id=correlation_id,
                outcome="ingested",
                error_type=type(exc).__name__,
                **diagnostic_event_fields,
            )

    return {
        "status": outcome,
        "event_id": event.event_id,
        "duplicate": not inserted,
        "provider": "slack",
        "source": "provider_webhook",
    }


def _is_https_request(request: Request) -> bool:
    forwarded_proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    if forwarded_proto:
        return forwarded_proto == "https"
    return (request.url.scheme or "").lower() == "https"


@router.post("/jira")
async def receive_jira_webhook(request: Request):
    """Receive and verify Jira Cloud webhook deliveries via X-Hub-Signature (HMAC-SHA256).

    Security:
    - Enforces HTTPS in production (APP_ENV=production).
    - Rejects secrets passed in query strings.
    - Verifies ``X-Hub-Signature: sha256=<hex>`` over the raw body with constant-time comparison.
    - Validates the signed payload ``timestamp`` within the replay window.
    - Persists metadata only and never logs secrets or raw signatures.
    """
    if (settings.APP_ENV or "").strip().lower() == "production" and not _is_https_request(request):
        raise HTTPException(status_code=403, detail="HTTPS is required for Jira webhooks in production")

    # Never allow secrets in query strings
    sensitive_query_keys = {"secret", "token", "signature", "api_key", "apikey", "password"}
    if any(k.lower() in sensitive_query_keys for k in request.query_params.keys()):
        raise HTTPException(status_code=400, detail="Webhook credentials must not be passed in query parameters")

    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Webhook payload exceeds maximum allowed size")

    is_valid, reason = verify_jira_signature(
        raw_body=raw_body,
        signature_header=request.headers.get("X-Hub-Signature"),
    )
    if not is_valid:
        db = get_database()
        if reason == "webhook_secret_not_configured":
            raise HTTPException(status_code=503, detail="Jira inbound webhook secret is not configured")
        if db is not None:
            await record_audit(
                db,
                "jira_webhook",
                "SERVICE",
                "jira.webhook.rejected",
                "webhook",
                "jira",
                "denied",
                reason=reason,
                client_ip=request.client.host if request.client else None,
            )
        logger.warning("Rejected inbound Jira webhook request: %s", reason)
        raise HTTPException(status_code=401, detail=f"Jira webhook verification failed ({reason})")

    try:
        payload: Dict[str, Any] = json.loads(raw_body.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    if not payload.get("webhookEvent"):
        raise HTTPException(status_code=400, detail="Missing webhookEvent field")

    ts_ok, event_ts, ts_reason = validate_jira_timestamp(payload)
    if not ts_ok or event_ts is None:
        db = get_database()
        if db is not None:
            await record_audit(
                db,
                "jira_webhook",
                "SERVICE",
                "jira.webhook.rejected",
                "webhook",
                "jira",
                "denied",
                reason=ts_reason,
                client_ip=request.client.host if request.client else None,
            )
        status_code = 401 if ts_reason == "stale_timestamp" else 400
        raise HTTPException(status_code=status_code, detail=f"Jira webhook timestamp rejected ({ts_reason})")

    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    webhook_identifier = request.headers.get("X-Atlassian-Webhook-Identifier")
    event = await normalize_jira_webhook_payload(
        payload,
        event_timestamp=event_ts,
        webhook_identifier=webhook_identifier,
        db=db,
    )
    if event is None:
        return {"status": "ignored", "reason": "unsupported_event_type"}

    inserted = await log_event(event)
    await record_audit(
        db,
        "jira_webhook",
        "SERVICE",
        "jira.webhook.ingested",
        "event",
        event.event_id,
        "success" if inserted else "duplicate",
        client_ip=request.client.host if request.client else None,
        metadata={
            "provider": "jira",
            "source": "provider_webhook",
            "event_type": event.event_type,
            "identity_verified": bool((event.metadata or {}).get("identity_verified")),
        },
    )

    if inserted and event.user_id:
        try:
            from app.services.risk_pipeline import evaluate_persisted_endpoint_event

            ev_doc = await db.events.find_one({"event_id": event.event_id})
            if ev_doc:
                await evaluate_persisted_endpoint_event(db, ev_doc)
        except Exception as exc:
            frames = traceback.extract_tb(exc.__traceback__)
            location = f"{frames[-1].name}:{frames[-1].lineno}" if frames else "unknown"
            logger.warning(
                "Auto risk evaluation failed for Jira webhook event digest %s (%s at %s)",
                hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()[:12],
                type(exc).__name__,
                location,
            )

    return {
        "status": "ingested" if inserted else "duplicate",
        "event_id": event.event_id,
        "duplicate": not inserted,
        "provider": "jira",
        "source": "provider_webhook",
    }
