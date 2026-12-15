"""Alert and incident generation with deduplication and evidence linkage."""

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from pymongo.errors import DuplicateKeyError

logger = logging.getLogger(__name__)

SEVERITY_BY_RISK = {
    "LOW": "LOW",
    "MEDIUM": "MEDIUM",
    "HIGH": "HIGH",
    "CRITICAL": "CRITICAL",
}


def _dedupe_key(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


async def create_alert(
    db,
    *,
    severity: str,
    title: str,
    reason: str,
    user_id: Optional[str] = None,
    device_id: Optional[str] = None,
    saas_app: Optional[str] = None,
    resource_id: Optional[str] = None,
    event_id: Optional[str] = None,
    risk_id: Optional[str] = None,
    risk_score: Optional[float] = None,
    privacy_signal: Optional[float] = None,
    behavior_signal: Optional[float] = None,
    endpoint_signal: Optional[float] = None,
    source: str = "risk_engine",
    evidence: Optional[list[dict[str, Any]]] = None,
    dedupe_scope: Optional[str] = None,
) -> dict[str, Any]:
    """Create an alert exactly once per (user, event, rule).

    Returns the existing alert when the same deterministic key already exists.
    """
    now = datetime.now(timezone.utc)
    scope = dedupe_scope or event_id or risk_id or f"{now.date().isoformat()}"
    key = _dedupe_key(user_id or "unknown", scope, title, source)

    document = {
        "severity": severity,
        "title": title[:200],
        "user_id": user_id,
        "device_id": device_id,
        "saas_app": saas_app,
        "resource_id": resource_id,
        "reason": reason[:2000],
        "privacy_signal": privacy_signal,
        "behavior_signal": behavior_signal,
        "endpoint_signal": endpoint_signal,
        "risk_score": risk_score,
        "status": "OPEN",
        "source": source,
        "event_id": event_id,
        "risk_id": risk_id,
        "dedupe_key": key,
        "evidence": evidence or [],
        "history": [{"timestamp": now, "actor": "system", "action": "created"}],
        "timestamp": now,
        "updated_at": now,
        "acknowledged_at": None,
        "acknowledged_by": None,
        "slack_delivery": None,
        "slack_sent_at": None,
    }
    try:
        result = await db.alerts.insert_one(document)
        document["_id"] = result.inserted_id
        return document
    except DuplicateKeyError:
        existing = await db.alerts.find_one({"dedupe_key": key})
        if existing:
            return existing
        raise


async def create_alerts_from_risk(db, assessment: dict[str, Any], *, notify_external: bool = True) -> list[dict[str, Any]]:
    """Generate high-risk alerts and explicit medium role-policy alerts."""
    category = (assessment.get("risk_category") or "LOW").upper()
    factors = assessment.get("risk_factors") or []
    role_mismatch = "ROLE_POLICY_MISMATCH" in factors
    if category not in {"HIGH", "CRITICAL"} and not (category == "MEDIUM" and role_mismatch):
        return []

    title = f"{category.title()} risk activity detected"
    if "CONTEXTUAL_LEAKAGE_RISK" in factors:
        title = "Contextual data leakage risk detected"
    elif role_mismatch:
        title = "Role-based access mismatch detected"
    elif "BEHAVIORAL_ANOMALY" in factors:
        title = f"{category.title()} behavioral anomaly detected"
    elif "HIGH_SENSITIVITY_PII" in factors:
        title = f"{category.title()} sensitive data exposure detected"

    explanation = assessment.get("explanation") or []
    reason = "; ".join(explanation) if explanation else "Combined risk threshold exceeded."

    evidence = [
        {
            "type": "risk_assessment",
            "risk_id": assessment.get("risk_id"),
            "event_id": assessment.get("event_id"),
            "combined_score": assessment.get("combined_score"),
            "risk_factors": factors,
        }
    ]

    alert = await create_alert(
        db,
        severity=SEVERITY_BY_RISK.get(category, "MEDIUM"),
        title=title,
        reason=reason,
        user_id=assessment.get("user_id"),
        saas_app=assessment.get("saas_app"),
        resource_id=assessment.get("resource_id"),
        event_id=assessment.get("event_id"),
        risk_id=assessment.get("risk_id"),
        risk_score=assessment.get("combined_score"),
        privacy_signal=assessment.get("privacy_score"),
        behavior_signal=assessment.get("behavioral_score"),
        endpoint_signal=assessment.get("endpoint_score"),
        source="risk_engine",
        evidence=evidence,
        dedupe_scope=assessment.get("event_id"),
    )

    # Dispatch Slack notification with deduplication (HIGH / CRITICAL only)
    if notify_external and alert.get("slack_delivery") != "sent":
        try:
            from app.services.slack import send_slack_notification
            slack_status = send_slack_notification(alert)
            slack_update: dict[str, Any] = {"slack_delivery": slack_status}
            if slack_status == "sent":
                slack_update["slack_sent_at"] = datetime.now(timezone.utc)
            if db is not None and alert.get("_id"):
                await db.alerts.update_one({"_id": alert["_id"]}, {"$set": slack_update})
            alert.update(slack_update)
        except Exception as exc:
            logger.warning("Slack notification dispatch failed safely: %s", exc)

    if category in {"HIGH", "CRITICAL"}:
        await ensure_incident_for_alert(db, alert, notify_external=notify_external)
    return [alert]


async def ensure_incident_for_alert(db, alert: dict[str, Any], *, notify_external: bool = True) -> Optional[dict[str, Any]]:
    """Attach a HIGH or CRITICAL alert to an open incident, creating one if needed.

    Correlation is limited to the same user and a 24 hour window. No unrelated
    accounts are grouped.
    """
    user_id = alert.get("user_id")
    if not user_id:
        return None
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    existing = await db.incidents.find_one(
        {
            "user_id": user_id,
            "status": {"$in": ["OPEN", "INVESTIGATING"]},
            "created_time": {"$gte": cutoff},
        },
        sort=[("created_time", -1)],
    )
    alert_id = str(alert.get("_id"))
    now = datetime.now(timezone.utc)
    if existing:
        await db.incidents.update_one(
            {"_id": existing["_id"]},
            {
                "$addToSet": {"related_alerts": alert_id},
                "$set": {"updated_at": now},
                "$push": {
                    "response_history": f"Linked alert {alert_id}",
                    "history": {
                        "timestamp": now,
                        "actor": "system",
                        "action": "alert_linked",
                        "detail": alert_id,
                    },
                },
            },
        )
        return existing

    severity = str(alert.get("severity") or "CRITICAL").upper()
    if severity not in {"HIGH", "CRITICAL"}:
        severity = "HIGH"

    document = {
        "title": f"{severity.title()} incident: {alert.get('title', 'security alert')}"[:200],
        "severity": severity,
        "status": "OPEN",
        "user_id": user_id,
        "saas_app": alert.get("saas_app"),
        "resource_id": alert.get("resource_id"),
        "reason": alert.get("reason", f"{severity} alert requires investigation.")[:4000],
        "risk_score": alert.get("risk_score"),
        "related_alerts": [alert_id],
        "related_events": [alert.get("event_id")] if alert.get("event_id") else [],
        "assigned_to": None,
        "evidence": alert.get("evidence", []),
        "notes": [],
        "jira_issue_key": None,
        "jira_issue_url": None,
        "jira_delivery": None,
        "jira_sent_at": None,
        "created_time": now,
        "updated_at": now,
        "response_history": [f"Incident auto-created from {severity.lower()} alert"],
        "history": [
            {
                "timestamp": now,
                "actor": "system",
                "action": "created",
                "detail": f"Created from alert {alert_id}",
            }
        ],
    }
    result = await db.incidents.insert_one(document)
    document["_id"] = result.inserted_id

    if not notify_external:
        return document

    # Dispatch Jira incident creation with deduplication
    try:
        from app.services.jira import create_jira_issue, get_jira_issue_url
        jira_status, issue_key = create_jira_issue(document)
        jira_update: dict[str, Any] = {"jira_delivery": jira_status}
        if jira_status == "sent":
            jira_update["jira_issue_key"] = issue_key
            issue_url = get_jira_issue_url(issue_key)
            if issue_url:
                jira_update["jira_issue_url"] = issue_url
            jira_update["jira_sent_at"] = now
            if issue_key:
                document["response_history"].append(f"Linked Jira issue {issue_key}")
                jira_update["response_history"] = document["response_history"]
        if db is not None and document.get("_id"):
            await db.incidents.update_one({"_id": document["_id"]}, {"$set": jira_update})
        document.update(jira_update)
    except Exception as exc:
        logger.warning("Jira incident creation failed safely: %s", exc)

    return document
