"""Explainable business-role checks for trusted, attributed activity events.

This prototype uses role-specific resource vocabularies rather than a trained
classifier. It accepts events from the authenticated endpoint, proxy, provider
collector, webhook, and application-mediated download pipelines. Provider event
identity must have been resolved by the backend before role analysis runs.
"""

from __future__ import annotations

import re
from typing import Any


BUSINESS_ROLES = ("GENERAL", "DEVELOPER", "HR", "FINANCE")

# Terms are intentionally category-specific. Generic words such as "source"
# and "account" create too many false matches in filenames and API metadata.
# Payroll appears in both HR and Finance profiles, so either role may access it.
ROLE_RESOURCE_TERMS = {
    "DEVELOPER": (
        "source code", "repository", "repo", "git", "codebase", "build",
        "ci cd", "devops", "api", "package", "deployment", "software",
        "pull request", "commit", "developer", "engineering",
    ),
    "HR": (
        "human resources", "hr", "employee", "personnel", "recruit",
        "candidate", "benefit", "onboarding", "performance review",
        "compensation", "payroll",
    ),
    "FINANCE": (
        "finance", "invoice", "accounting", "tax", "budget", "billing",
        "payment", "expense", "financial", "ledger", "payroll",
        "accounts payable", "accounts receivable", "bank statement",
    ),
}

HIGH_IMPACT_ACTIONS = {"DELETE", "SHARE", "PERMISSION_CHANGE"}
ELEVATED_ACTIONS = {"DOWNLOAD", "UPLOAD", "MODIFY"}

# User IDs on these sources are assigned by authenticated backend paths. SaaS
# sources additionally require the backend's identity verification marker.
_PROVIDER_IDENTITY_SOURCES = {"saas_proxy", "provider_api", "provider_webhook"}


def _normalize(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        value = " ".join(str(item) for item in value if item is not None)
    return re.sub(r"[^a-z0-9]+", " ", str(value).casefold()).strip()


def _contains_term(context: str, term: str) -> bool:
    normalized_term = _normalize(term)
    if not normalized_term:
        return False
    # Match whole terms, including common plurals such as invoice/invoices.
    return bool(re.search(r"(?:^| )" + re.escape(normalized_term) + r"s?(?: |$)", context))


def _has_trusted_attribution(event: dict[str, Any], source: str, metadata: dict[str, Any]) -> bool:
    """Require a backend-attributed user before evaluating a business role."""
    if not event.get("user_id"):
        return False
    if source == "endpoint_agent":
        # The ingestion route replaces client user/device fields with the
        # authenticated device principal before persistence.
        return True
    if source in _PROVIDER_IDENTITY_SOURCES:
        return metadata.get("identity_verified") is True
    if source == "sensitive_files":
        return metadata.get("event_origin") == "app_mediated_action"
    if source == "application_action":
        return metadata.get("event_origin") == "app_mediated_action" and metadata.get("identity_verified") is True
    return False


def _resource_context(event: dict[str, Any], metadata: dict[str, Any]) -> str:
    """Build category evidence from safe, structured fields shared by providers."""
    application = event.get("application") or {}
    if not isinstance(application, dict):
        application = {}

    values: list[Any] = [
        event.get("resource_name"),
        event.get("resource_id"),
        event.get("event_type"),
        metadata.get("resource_name"),
        metadata.get("resource_category"),
        metadata.get("department_category"),
        metadata.get("data_category"),
        metadata.get("business_domain"),
        metadata.get("classification"),
        metadata.get("labels"),
        metadata.get("project_key"),
        metadata.get("issue_type"),
        application.get("name"),
        application.get("path"),
    ]
    return " ".join(text for text in (_normalize(value) for value in values) if text)


def assess_role_activity(business_role: str | None, event: dict[str, Any]) -> dict[str, Any]:
    """Compare attributed activity with explicit role resource profiles.

    A category shared by more than one role is expected for each matching role
    (for example, payroll for HR and Finance). Unattributed events and events
    without recognizable category evidence produce no mismatch signal.
    """
    role = (business_role or "GENERAL").strip().upper()
    if role not in BUSINESS_ROLES:
        role = "GENERAL"

    empty_result = {
        "business_role": role,
        "role_mismatch": False,
        "role_anomaly_score": 0.0,
        "observed_resource_categories": [],
        "role_reason": None,
    }
    if role == "GENERAL" or not isinstance(event, dict):
        return empty_result

    metadata = event.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    source = str(event.get("source") or "").strip().lower()
    if not _has_trusted_attribution(event, source, metadata):
        return empty_result

    context = _resource_context(event, metadata)
    if not context:
        return empty_result

    # A shared term (payroll) is permitted for every role that owns it.
    # A separate foreign term must still be evaluated on mixed documents.
    term_roles: dict[str, set[str]] = {}
    for candidate, terms in ROLE_RESOURCE_TERMS.items():
        for term in terms:
            term_roles.setdefault(term, set()).add(candidate)
    foreign_roles = set()
    for term, allowed_roles in term_roles.items():
        if role not in allowed_roles and _contains_term(context, term):
            foreign_roles.update(allowed_roles)
    observed_roles = sorted(foreign_roles)
    if not observed_roles:
        return empty_result

    raw_action = event.get("action", "")
    if hasattr(raw_action, "value"):
        raw_action = raw_action.value
    action = str(raw_action).rsplit(".", 1)[-1].upper()
    event_type = str(event.get("event_type", "")).casefold()
    if action in HIGH_IMPACT_ACTIONS or event_type.endswith((".deleted", ".shared", ".permission_changed")):
        score = 90.0
    elif action in ELEVATED_ACTIONS or event_type.endswith((".modified", ".download_observed")):
        score = 75.0
    else:
        score = 65.0

    category_names = {"DEVELOPER": "Developer", "HR": "HR", "FINANCE": "Finance"}
    role_name = category_names.get(role, "General")
    observed_labels = [category_names[item] for item in observed_roles]
    categories = ", ".join(observed_labels)
    return {
        "business_role": role,
        "role_mismatch": True,
        "role_anomaly_score": score,
        "observed_resource_categories": observed_labels,
        "role_reason": f"{role_name} profile activity matched a {categories} resource category.",
    }
