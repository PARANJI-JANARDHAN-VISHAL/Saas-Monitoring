"""Modular Jira Incident Integration Service.

Automatically provisions tracking incidents in Jira for HIGH and CRITICAL security events.
Supports both Atlassian Cloud (Basic Auth email + API token) and Bearer token auth.
Sanitizes all transmitted descriptions to exclude raw PII and payload data.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import logging
import os
from typing import Any, Dict, Optional, Tuple

import requests

from app.core.config import settings
from app.services.sanitizer import sanitize_for_external

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT_SECONDS = 5

_last_jira_status: str = "not_configured"
_last_jira_error: Optional[str] = None
_last_jira_delivery_at: Optional[datetime] = None
_last_jira_issue_key: Optional[str] = None
_last_jira_issue_url: Optional[str] = None


def get_jira_credentials() -> Dict[str, str]:
    """Retrieve Jira connection settings from environment or settings."""
    base_url = (
        os.environ.get("JIRA_BASE_URL")
        or os.environ.get("JIRA_API_URL")
        or getattr(settings, "JIRA_BASE_URL", "")
        or getattr(settings, "JIRA_API_URL", "")
    ).strip()

    email = (
        os.environ.get("JIRA_EMAIL")
        or getattr(settings, "JIRA_EMAIL", "")
    ).strip()

    token = (
        os.environ.get("JIRA_API_TOKEN")
        or os.environ.get("JIRA_AUTH_TOKEN")
        or getattr(settings, "JIRA_API_TOKEN", "")
        or getattr(settings, "JIRA_AUTH_TOKEN", "")
    ).strip()

    project_key = (
        os.environ.get("JIRA_PROJECT_KEY")
        or getattr(settings, "JIRA_PROJECT_KEY", "SEC")
    ).strip()

    issue_type = (
        os.environ.get("JIRA_ISSUE_TYPE")
        or getattr(settings, "JIRA_ISSUE_TYPE", "Incident")
    ).strip()

    return {
        "base_url": base_url,
        "email": email,
        "token": token,
        "project_key": project_key or "SEC",
        "issue_type": issue_type or "Incident",
    }


def is_jira_configured() -> bool:
    """Check if minimum Jira integration settings are present."""
    creds = get_jira_credentials()
    return bool(creds["base_url"] and creds["token"])


def get_jira_issue_url(issue_key: Optional[str]) -> Optional[str]:
    """Derive web browse URL for a Jira issue."""
    if not issue_key:
        return None
    creds = get_jira_credentials()
    base_url = creds.get("base_url", "").strip()
    if not base_url:
        return None
    root_url = base_url.split("/rest/api")[0].rstrip("/")
    return f"{root_url}/browse/{issue_key}"


def get_jira_status() -> Dict[str, Any]:
    """Return runtime Jira integration health, configured project, and delivery status.

    ``configured`` only means the base URL and token are present. ``connected``
    is only reported after a real ticket creation or a successful API probe.
    """
    creds = get_jira_credentials()
    if not (creds["base_url"] and creds["token"]):
        return {
            "status": "not_configured",
            "state": "NOT CONFIGURED",
            "configured": False,
            "credentials_present": False,
            "verified": False,
            "project_key": creds["project_key"],
            "last_delivery_at": _last_jira_delivery_at,
        }
    if _last_jira_status in {"failed", "error"}:
        return {
            "status": "error",
            "state": "ERROR",
            "configured": True,
            "credentials_present": True,
            "verified": False,
            "project_key": creds["project_key"],
            "error": _last_jira_error or "Ticket creation failed",
            "last_error": _last_jira_error or "Ticket creation failed",
            "last_delivery_at": _last_jira_delivery_at,
        }
    if _last_jira_status == "connected" or _last_jira_delivery_at is not None:
        return {
            "status": "connected",
            "state": "CONNECTED",
            "configured": True,
            "credentials_present": True,
            "verified": True,
            "project_key": creds["project_key"],
            "last_delivery_at": _last_jira_delivery_at,
            "last_issue_key": _last_jira_issue_key,
            "last_issue_url": _last_jira_issue_url,
        }
    return {
        "status": "configured",
        "state": "CONFIGURED",
        "configured": True,
        "credentials_present": True,
        "verified": False,
        "project_key": creds["project_key"],
        "last_delivery_at": _last_jira_delivery_at,
        "last_issue_key": _last_jira_issue_key,
        "last_issue_url": _last_jira_issue_url,
    }


def probe_jira_connection() -> Dict[str, Any]:
    """Verify Jira credentials against the read-only ``/myself`` endpoint.

    This does not create an issue and never returns the token or email address.
    """
    global _last_jira_status, _last_jira_error
    creds = get_jira_credentials()
    if not (creds["base_url"] and creds["token"]):
        return get_jira_status()

    base_url = creds["base_url"]
    root = base_url.split("/rest/api")[0].rstrip("/")
    endpoint = f"{root}/rest/api/2/myself"
    if not endpoint.startswith("https://"):
        _last_jira_status = "error"
        _last_jira_error = "Insecure HTTP URL"
        return get_jira_status()

    headers = {"Accept": "application/json"}
    if creds["email"]:
        auth_bytes = f"{creds['email']}:{creds['token']}".encode("utf-8")
        headers["Authorization"] = f"Basic {base64.b64encode(auth_bytes).decode('ascii')}"
    else:
        headers["Authorization"] = f"Bearer {creds['token']}"
    try:
        response = requests.get(endpoint, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS, verify=True)
        response.raise_for_status()
        _last_jira_status = "connected"
        _last_jira_error = None
        return get_jira_status()
    except Exception as exc:
        _last_jira_status = "error"
        _last_jira_error = str(type(exc).__name__)
        logger.error("Jira connectivity probe failed: %s", type(exc).__name__)
        return get_jira_status()


def create_jira_issue(
    data: Dict[str, Any],
    action_taken: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    """Create a Jira incident ticket for HIGH or CRITICAL security events.

    Accepts an alert document, incident document, or risk assessment.
    Returns:
      (status_string, issue_key)
      where status_string is one of:
      "sent" | "skipped_not_configured" | "skipped_insecure_url" | "skipped_low_severity" | "skipped_already_sent" | "failed"
    """
    global _last_jira_status, _last_jira_error, _last_jira_delivery_at, _last_jira_issue_key, _last_jira_issue_url

    # Deduplication check: prevent creating multiple Jira tickets for the same incident
    if data.get("jira_delivery") == "sent" or data.get("jira_issue_key"):
        return "skipped_already_sent", data.get("jira_issue_key")

    creds = get_jira_credentials()
    base_url = creds["base_url"]
    token = creds["token"]
    email = creds["email"]
    project_key = creds["project_key"]
    issue_type = creds["issue_type"]

    if not base_url or not token:
        _last_jira_status = "not_configured"
        return "skipped_not_configured", None

    # Resolve full Jira REST endpoint
    if "/rest/api/" in base_url:
        endpoint = base_url
    else:
        endpoint = f"{base_url.rstrip('/')}/rest/api/2/issue"

    if not endpoint.startswith("https://"):
        logger.warning("Jira URL must use HTTPS; ticket creation skipped.")
        _last_jira_status = "failed"
        _last_jira_error = "Insecure HTTP URL"
        return "skipped_insecure_url", None

    severity = str(
        data.get("severity") or data.get("risk_category") or "UNKNOWN"
    ).upper()

    # Filter: Send only for HIGH or CRITICAL security events
    if severity not in {"HIGH", "CRITICAL"}:
        return "skipped_low_severity", None

    user_id = sanitize_for_external(data.get("user_id") or "unknown_user", max_length=64)
    event_id = sanitize_for_external(data.get("event_id") or "none", max_length=64)
    incident_ref = str(data.get("_id") or data.get("id") or "")
    title = sanitize_for_external(data.get("title") or f"{severity} Security Incident", max_length=150)
    raw_reason = data.get("reason")
    if not raw_reason and isinstance(data.get("explanation"), list):
        raw_reason = "; ".join(data.get("explanation", []))
    reason = sanitize_for_external(raw_reason or "Critical security policy or anomaly threshold exceeded", max_length=1000)

    risk_score = data.get("risk_score") or data.get("combined_score")
    score_display = f"{risk_score:.1f}/100" if isinstance(risk_score, (int, float)) else "N/A"

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if email:
        # Atlassian Cloud standard Basic Auth with email and token
        auth_bytes = f"{email}:{token}".encode("utf-8")
        headers["Authorization"] = f"Basic {base64.b64encode(auth_bytes).decode('ascii')}"
    else:
        # Bearer token standard
        headers["Authorization"] = f"Bearer {token}"

    summary = f"[{severity}] {title}"[:250]
    description_lines = [
        "h3. SaaS Security Monitor Automated Incident",
        f"*Severity:* {severity}",
        f"*User:* {user_id}",
        f"*Event ID:* {event_id}",
    ]
    if incident_ref:
        description_lines.append(f"*Internal Incident Ref:* {incident_ref}")
    description_lines.extend([
        f"*Risk Score:* {score_display}",
        f"*Reason:* {reason}",
    ])
    if action_taken:
        clean_action = sanitize_for_external(action_taken, max_length=100)
        description_lines.append(f"*Enforcement Action:* {clean_action}")
    description_lines.append(
        f"*Detected:* {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )

    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": summary,
            "description": "\n".join(description_lines),
            "issuetype": {"name": issue_type},
        }
    }

    try:
        response = requests.post(
            endpoint,
            json=payload,
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
            verify=True,
        )
        response.raise_for_status()
        res_data = response.json() if response.content else {}
        issue_key = res_data.get("key")
        issue_url = get_jira_issue_url(issue_key)
        _last_jira_status = "connected"
        _last_jira_error = None
        _last_jira_delivery_at = datetime.now(timezone.utc)
        _last_jira_issue_key = issue_key
        _last_jira_issue_url = issue_url
        logger.info("Jira incident ticket created successfully: %s (%s)", issue_key or "created", issue_url or "")
        return "sent", issue_key
    except Exception as exc:
        _last_jira_status = "error"
        _last_jira_error = str(type(exc).__name__)
        logger.error("Jira ticket creation failed: %s", type(exc).__name__)
        return "failed", None
