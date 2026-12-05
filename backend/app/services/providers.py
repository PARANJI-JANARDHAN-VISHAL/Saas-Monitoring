"""Canonical SaaS provider and event-source normalization helpers.

Provides deterministic provider identification, display labels, and consistent
event metadata normalization across Google Drive, OneDrive, SharePoint, Slack,
Jira, MITM Proxy, and Endpoint Agent telemetry.

Security invariants:
- Never guess a provider when source information is unknown (returns ``unknown_saas``).
- Never infer or fabricate ``user_id`` when identity is missing or unverified.
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from urllib.parse import urlparse

CANONICAL_PROVIDERS: Dict[str, str] = {
    "google_drive": "Google Drive",
    "onedrive": "OneDrive",
    "sharepoint": "SharePoint",
    "slack": "Slack",
    "jira": "Jira",
    "endpoint": "Endpoint Agent",
    "unknown_saas": "Unknown",
}

PROVIDER_ALIASES: Dict[str, str] = {
    "google_drive": "google_drive",
    "googledrive": "google_drive",
    "google-drive": "google_drive",
    "gdrive": "google_drive",
    "drive": "google_drive",
    "onedrive": "onedrive",
    "one_drive": "onedrive",
    "one-drive": "onedrive",
    "ms_onedrive": "onedrive",
    "sharepoint": "sharepoint",
    "share_point": "sharepoint",
    "share-point": "sharepoint",
    "ms_sharepoint": "sharepoint",
    "microsoft_sharepoint": "sharepoint",
    "slack": "slack",
    "jira": "jira",
    "atlassian_jira": "jira",
    "jira_cloud": "jira",
    "endpoint": "endpoint",
    "endpoint_agent": "endpoint",
    "unknown_saas": "unknown_saas",
    "unknown": "unknown_saas",
}

CANONICAL_SOURCES: Dict[str, str] = {
    "saas_proxy": "MITM Proxy",
    "endpoint_agent": "Endpoint Agent",
    "microsoft_graph": "Microsoft Graph",
    "offline_analysis": "Offline Analysis",
    "privacy_scan": "Privacy Scan",
    "provider_api": "Provider API",
    "provider_webhook": "Provider Webhook",
}


def normalize_provider(value: Optional[str]) -> str:
    """Map a provider identifier or known alias to its canonical key.

    Never guesses: unknown or empty inputs return ``unknown_saas``.
    """
    if not value or not isinstance(value, str):
        return "unknown_saas"
    cleaned = value.strip().lower().replace(" ", "_")
    return PROVIDER_ALIASES.get(cleaned, "unknown_saas")


def get_provider_label(provider: Optional[str]) -> str:
    """Return the human-readable display label for a canonical provider key."""
    canonical = normalize_provider(provider)
    return CANONICAL_PROVIDERS.get(canonical, "Unknown")


def get_source_label(source: Optional[str]) -> str:
    """Return the human-readable display label for an ingestion source."""
    if not source or not isinstance(source, str):
        return "Unknown"
    cleaned = source.strip().lower()
    return CANONICAL_SOURCES.get(cleaned, source.strip())


def resolve_microsoft_provider(
    *,
    site_id: Optional[str] = None,
    web_url: Optional[str] = None,
    host: Optional[str] = None,
    path: Optional[str] = None,
) -> str:
    """Distinguish SharePoint from OneDrive when actual source signals permit.

    Rules:
    - Non-empty ``site_id`` indicates a SharePoint site library.
    - ``*-my.sharepoint.com``, ``onedrive.live.com``, and ``api.onedrive.com`` are OneDrive.
    - ``sharepoint.com`` and other ``*.sharepoint.com`` hosts are SharePoint.
    - ``graph.microsoft.com`` paths containing ``/sites/`` are SharePoint.
    - Defaults to ``onedrive`` for Microsoft Graph drive items lacking SharePoint signals.
    """
    if site_id and str(site_id).strip():
        return "sharepoint"

    clean_host = (host or "").strip().lower().split(":", 1)[0]
    clean_path = (path or "").strip().lower().split("?", 1)[0]

    if not clean_host and web_url:
        parsed = urlparse(str(web_url))
        clean_host = (parsed.hostname or "").strip().lower()
        if not clean_path:
            clean_path = (parsed.path or "").strip().lower()

    if clean_host:
        if clean_host in {"onedrive.live.com", "api.onedrive.com"}:
            return "onedrive"
        if clean_host.endswith("-my.sharepoint.com"):
            return "onedrive"
        if clean_host == "sharepoint.com" or clean_host.endswith(".sharepoint.com"):
            return "sharepoint"
        if clean_host == "graph.microsoft.com" and "/sites/" in clean_path:
            return "sharepoint"

    if "/sites/" in clean_path:
        return "sharepoint"

    return "onedrive"


def normalize_event_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize provider and source metadata on a canonical event document.

    Preserves original timestamp, action, resource_id, resource_name, user_id,
    and risk_score. Never infers user_id when absent.
    """
    source = str(document.get("source") or "saas_proxy").strip().lower()
    raw_saas = document.get("saas_app")

    if source == "endpoint_agent" and (not raw_saas or str(raw_saas).strip().lower() in {"unknown_saas", "endpoint"}):
        canonical_provider = "endpoint"
    else:
        canonical_provider = normalize_provider(raw_saas)

    document["saas_app"] = canonical_provider

    meta = dict(document.get("metadata") or {})
    meta["provider"] = canonical_provider
    meta["provider_label"] = get_provider_label(canonical_provider)
    meta["source_label"] = get_source_label(source)

    # Preserve truthful identity verification metadata; never infer user_id
    user_id = document.get("user_id")
    if "identity_verified" not in meta or "identity_status" not in meta:
        if source == "endpoint_agent" and user_id:
            meta.setdefault("identity_verified", True)
            meta.setdefault("identity_status", "VERIFIED")
            meta.setdefault("identity_reason", "enrolled_device_token")
        elif user_id is None:
            meta["identity_verified"] = False
            meta.setdefault("identity_status", "UNVERIFIED")
        else:
            meta.setdefault("identity_verified", False)
            meta.setdefault("identity_status", "UNVERIFIED")
    elif user_id is None:
        # Invariant: an event without a bound user_id can never be marked identity_verified=True
        meta["identity_verified"] = False

    document["metadata"] = meta
    return document
