"""Opaque account namespaces and explicit provider-actor identity mappings."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Optional
from urllib.parse import urlsplit

from app.services.providers import normalize_provider


def safe_jira_display_name(value: object) -> Optional[str]:
    """Bound provider-reported names and reject markup, addresses and control characters."""
    if not isinstance(value, str) or len(value) > 80:
        return None
    value = unicodedata.normalize("NFC", value).strip()
    if not value or not any(ch.isalpha() for ch in value):
        return None
    if any(not (unicodedata.category(ch)[0] in {"L", "M", "N"} or ch in " .'-’") for ch in value):
        return None
    return " ".join(value.split())


def reported_actor_name(event: dict) -> Optional[str]:
    """Return a bounded provider name only for an attributable provider event."""
    meta = event.get("metadata") or {}
    if not isinstance(meta, dict):
        return None
    if (event.get("saas_app"), event.get("source")) == ("jira", "provider_webhook"):
        return safe_jira_display_name(meta.get("jira_actor_display_name")) if meta.get("jira_actor_account_id") else None
    if not meta.get("account_namespace") or not meta.get("actor_id"):
        return None
    fields = {
        ("jira", "provider_webhook"): "jira_actor_display_name",
        ("slack", "provider_webhook"): "slack_actor_display_name",
        ("google_drive", "provider_api"): "google_actor_display_name",
        ("onedrive", "provider_api"): "microsoft_actor_display_name",
        ("sharepoint", "provider_api"): "microsoft_actor_display_name",
    }
    field = fields.get((event.get("saas_app"), event.get("source")))
    return safe_jira_display_name(meta.get(field)) if field else None


def jira_site_identity(base_url: str) -> Optional[str]:
    """Use the configured HTTPS Jira site as the webhook identity boundary."""
    try:
        parsed = urlsplit(base_url or "")
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return None
        return f"https://{parsed.netloc.lower()}"
    except ValueError:
        return None


def jira_webhook_site(configured_url: str, payload: dict) -> Optional[str]:
    """Use the configured site or the signed Jira Cloud issue's site origin."""
    configured = jira_site_identity(configured_url)
    if configured:
        return configured
    issue = payload.get("issue") if isinstance(payload.get("issue"), dict) else {}
    candidate = jira_site_identity(str(issue.get("self") or ""))
    if candidate and (urlsplit(candidate).hostname or "").endswith(".atlassian.net"):
        return candidate
    return None


def account_namespace(provider: str, stable_account_id: str) -> str:
    """Return a stable opaque namespace without retaining the raw account ID."""
    if not isinstance(provider, str) or not isinstance(stable_account_id, str):
        raise ValueError("provider and stable account ID are required")
    provider_key = provider.strip().lower().replace(" ", "_")
    canonical = normalize_provider(provider_key)
    if canonical != "unknown_saas":
        provider_key = canonical
    elif not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", provider_key):
        raise ValueError("provider must be a bounded identifier")
    account_id = stable_account_id.strip()
    if not account_id or len(account_id) > 256 or any(ord(c) < 32 for c in account_id):
        raise ValueError("stable account ID must be bounded")
    digest = hashlib.sha256(f"{provider_key}\0{account_id}".encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


async def resolve_provider_identity(
    db,
    *,
    provider: str,
    account_namespace_value: str,
    provider_actor_id: Optional[str],
) -> Optional[str]:
    """Resolve only an explicit account-scoped mapping to an active app user."""
    if db is None or not provider_actor_id:
        return None
    mapping = await db.provider_identities.find_one({
        "provider": normalize_provider(provider),
        "account_namespace": account_namespace_value,
        "provider_actor_id": provider_actor_id,
        "active": {"$ne": False},
    })
    if not isinstance(mapping, dict) or not mapping.get("user_id"):
        return None
    user = await db.users.find_one({"user_id": mapping["user_id"], "is_active": {"$ne": False}})
    return str(user["user_id"]) if isinstance(user, dict) and user.get("user_id") else None
