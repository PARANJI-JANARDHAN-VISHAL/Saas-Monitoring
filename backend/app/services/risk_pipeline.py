"""Automatic risk evaluation for persisted endpoint and SaaS events.

Endpoint events use server ingestion time so an endpoint cannot move its own
baseline. Authenticated provider events use their occurrence time only when
fresh; delayed provider batches are excluded from rate baselines.
"""

import hashlib
import logging
import traceback
from datetime import datetime, timedelta, timezone
from typing import Any

from app.behavior.baseline import save_anomaly_finding
from app.behavior.role_analytics import assess_role_activity
from app.behavior.schemas import AnomalyFindingModel, BehaviorAnalysisRequest
from app.behavior.service import analyze_behavior
from app.core.config import settings
from app.risk.context import endpoint_signal_for_event, access_signal_for_event, recent_context_scores, find_scoped_file
from app.risk.schemas import RiskAssessmentRequest
from app.risk.service import analyze_risk
from app.services.alerts import create_alerts_from_risk

logger = logging.getLogger(__name__)

# Provider APIs can deliver activity in polling batches. Events older than this
# are still useful for role policy checks, but must not be treated as a live
# inter-arrival sample for EWMA or download-burst behavior.
MAX_PROVIDER_BEHAVIOR_LAG = timedelta(minutes=5)
MAX_PROVIDER_CLOCK_SKEW = timedelta(minutes=1)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _provider_behavior_state(event: dict[str, Any], metadata: dict[str, Any]) -> tuple[datetime, bool]:
    """Return the behavior timestamp and whether this event is baseline eligible.

    Only normalized, authenticated provider activity/webhook events use their
    provider occurrence time. Delayed or future-dated provider events remain
    eligible for role and content risk checks but do not distort rate baselines.
    Endpoint and app-mediated events continue to use server ingestion time.
    """
    ingestion_time = event.get("ingestion_timestamp") or event.get("timestamp")
    provider_source_origins = {
        "provider_api": {"provider_activity"},
        "provider_webhook": {"provider_webhook"},
    }
    expected_origins = provider_source_origins.get(event.get("source"), set())
    occurred_at = event.get("timestamp")
    if not expected_origins or metadata.get("event_origin") not in expected_origins:
        return ingestion_time, True
    if not isinstance(occurred_at, datetime) or not isinstance(ingestion_time, datetime):
        return ingestion_time, False

    delay = _utc(ingestion_time) - _utc(occurred_at)
    if delay > MAX_PROVIDER_BEHAVIOR_LAG or delay < -MAX_PROVIDER_CLOCK_SKEW:
        return ingestion_time, False
    return occurred_at, True


async def evaluate_persisted_endpoint_event(db, event: dict[str, Any]) -> None:
    if not settings.AUTO_RISK_ENABLED:
        return
    event_id = event.get("event_id")
    user_id = event.get("user_id")
    if not event_id or not user_id:
        return

    try:
        existing = await db.risk_assessments.find_one({"event_id": event_id})
        if existing:
            return

        user = await db.users.find_one({"user_id": user_id})
        file_doc = await find_scoped_file(db, event) if event.get("resource_id") else None
        analysis_event = {**event, "resource_name": event.get("resource_name") or (file_doc or {}).get("name")}
        metadata = event.get("metadata") or {}
        baseline_time, provider_behavior_eligible = _provider_behavior_state(event, metadata)
        is_delta_snapshot = (
            event.get("source") == "provider_api"
            and metadata.get("event_origin") == "delta_metadata_state_change"
        )
        if is_delta_snapshot or not provider_behavior_eligible:
            # Delta snapshots describe polled file state, and delayed provider
            # events describe earlier activity. Neither represents the current
            # inter-arrival rate. Still apply the verified user's role policy.
            role = assess_role_activity((user or {}).get("business_role", "GENERAL"), analysis_event)
            finding = None
            if role["role_mismatch"]:
                finding = AnomalyFindingModel(
                    user_id=user_id,
                    event_id=event_id,
                    timestamp=baseline_time,
                    activity_rate=0.0,
                    ewma={},
                    deviation=1.0,
                    is_anomaly=True,
                    reason=role["role_reason"] or "Activity conflicts with the user's business role.",
                    anomaly_type="ROLE_ACCESS_MISMATCH",
                    business_role=role["business_role"],
                    role_mismatch=True,
                    role_anomaly_score=role["role_anomaly_score"],
                    observed_resource_categories=role["observed_resource_categories"],
                    role_reason=role["role_reason"],
                )
                await save_anomaly_finding(finding)
        else:
            finding = await analyze_behavior(
                BehaviorAnalysisRequest(
                    user_id=user_id,
                    event_id=event_id,
                    timestamp=baseline_time,
                ),
                business_role=(user or {}).get("business_role", "GENERAL"),
                event=analysis_event,
            )

        endpoint_score = endpoint_signal_for_event(event)
        access_score = (
            access_signal_for_event(event)
            if event.get("source") == "saas_proxy"
            else None
        )
        recent_endpoint, recent_access = await recent_context_scores(db, user_id, event)
        if recent_endpoint is not None:
            endpoint_score = max(endpoint_score, recent_endpoint)
        if recent_access is not None:
            access_score = max(access_score, recent_access)

        sensitive_file = bool(file_doc and (file_doc.get("critical_credentials_detected")
                                           or (file_doc.get("sensitivity_score") or 0) >= 20))
        if file_doc and file_doc.get("finding_id") and not sensitive_file:
            file_finding = await db.pii_findings.find_one({"finding_id": file_doc["finding_id"]})
            sensitive_file = bool(file_finding and (file_finding.get("critical_credentials_detected")
                                                    or (file_finding.get("sensitivity_score") or 0) >= 20))
        significant = (
            bool(finding and finding.is_anomaly)
            or endpoint_score >= 20
            or (access_score or 0.0) >= 35
            or sensitive_file
            or event.get("event_type") == "failed_login.observed"
        )
        if not significant:
            return

        privacy = await db.pii_findings.find_one({"event_id": event_id})
        request = RiskAssessmentRequest(
            user_id=user_id,
            event_id=event_id,
            privacy_finding_id=privacy.get("finding_id") if privacy else None,
            anomaly_id=finding.anomaly_id if finding else None,
            timestamp=baseline_time,
        )
        assessment = await analyze_risk(
            request,
            endpoint_score=endpoint_score,
            access_score=access_score,
        )
        await create_alerts_from_risk(db, assessment.model_dump())
    except Exception as exc:
        # Ingestion must not fail because analytics failed; log safe digest
        # and failure class without raw event IDs or exception text.
        frames = traceback.extract_tb(exc.__traceback__)
        location = f"{frames[-1].name}:{frames[-1].lineno}" if frames else "unknown"
        digest = hashlib.sha256(str(event_id).encode("utf-8")).hexdigest()[:12]
        logger.error(
            "Risk pipeline failed for event digest %s (source=%s, %s at %s)",
            digest,
            str(event.get("source") or "unknown")[:32],
            type(exc).__name__,
            location,
        )
