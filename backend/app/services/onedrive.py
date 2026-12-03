"""Microsoft OneDrive / SharePoint integration service using Microsoft Graph API.

Supports multi-cloud SaaS security monitoring:
- OAuth2 Client Credentials authentication against Microsoft Entra ID (Azure AD).
- Read-only metadata discovery with pagination support.
- Safe in-memory content retrieval for offline content inspection.
- Provider-aware identity normalization preventing ID collisions with Google Drive.
- Never stores credentials or raw file payloads in persistent logs or vector representations.

Required Microsoft Entra ID Application Permission:
- Files.Read.All (Application type, requires Entra ID administrator consent).
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import io
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

import requests

from app.core.config import settings

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT_SECONDS = 15
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024  # 100MB bound
MAX_RATE_LIMIT_SLEEP_SECONDS = 2.0
MAX_GRAPH_RETRIES = 2


def _scrub_microsoft_secrets(text: str) -> str:
    """Redact client secrets or bearer tokens if ever present in exception strings."""
    cleaned = str(text or "")
    for candidate in (
        os.environ.get("ONEDRIVE_CLIENT_SECRET", ""),
        getattr(settings, "ONEDRIVE_CLIENT_SECRET", ""),
    ):
        val = (candidate or "").strip()
        if val:
            cleaned = cleaned.replace(val, "[REDACTED]")
    cleaned = re.sub(r"(?i)bearer\s+[A-Za-z0-9._-]+", "Bearer [REDACTED]", cleaned)
    return cleaned


class OneDriveService:
    """Modular Microsoft Graph API client for OneDrive / SharePoint document libraries."""

    def __init__(
        self,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        drive_id: Optional[str] = None,
        site_id: Optional[str] = None,
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._drive_id = drive_id
        self._site_id = site_id

        self._token: Optional[str] = None
        self._token_expires_at: float = 0.0
        self._last_status: str = "not_configured"
        self._last_error: Optional[str] = None
        self._last_sync_at: Optional[datetime] = None
        self._last_delivery_at: Optional[datetime] = None

    @property
    def tenant_id(self) -> str:
        return (self._tenant_id or os.environ.get("ONEDRIVE_TENANT_ID") or getattr(settings, "ONEDRIVE_TENANT_ID", "")).strip()

    @property
    def client_id(self) -> str:
        return (self._client_id or os.environ.get("ONEDRIVE_CLIENT_ID") or getattr(settings, "ONEDRIVE_CLIENT_ID", "")).strip()

    @property
    def client_secret(self) -> str:
        return (self._client_secret or os.environ.get("ONEDRIVE_CLIENT_SECRET") or getattr(settings, "ONEDRIVE_CLIENT_SECRET", "")).strip()

    @property
    def drive_id(self) -> str:
        return (self._drive_id or os.environ.get("ONEDRIVE_DRIVE_ID") or getattr(settings, "ONEDRIVE_DRIVE_ID", "")).strip()

    @property
    def site_id(self) -> str:
        return (self._site_id or os.environ.get("ONEDRIVE_SITE_ID") or getattr(settings, "ONEDRIVE_SITE_ID", "")).strip()

    def is_configured(self) -> bool:
        """Check if all required Microsoft Graph API credentials are configured."""
        return bool(self.tenant_id and self.client_id and self.client_secret and self.drive_id)

    def get_status(self) -> Dict[str, Any]:
        """Return non-sensitive configuration status and runtime health."""
        base_flags = {
            "drive_configured": bool(self.drive_id),
            "site_configured": bool(self.site_id),
            "credentials_present": bool(self.tenant_id and self.client_id and self.client_secret),
            "last_sync_at": self._last_sync_at,
            "last_delivery_at": self._last_delivery_at,
        }
        if not self.is_configured():
            return {
                "configured": False,
                "state": "NOT CONFIGURED",
                "status": "not_configured",
                "verified": False,
                **base_flags,
            }
        if self._last_status in {"failed", "error"}:
            return {
                "configured": True,
                "state": "ERROR",
                "status": "error",
                "verified": False,
                "error": self._last_error or "Microsoft Graph API failure",
                "last_error": self._last_error or "Microsoft Graph API failure",
                **base_flags,
            }
        if self._last_status == "connected" or self._last_sync_at is not None:
            return {
                "configured": True,
                "state": "CONNECTED",
                "status": "connected",
                "verified": True,
                **base_flags,
            }
        return {
            "configured": True,
            "state": "CONFIGURED",
            "status": "configured",
            "verified": False,
            **base_flags,
        }

    def get_access_token(self) -> str:
        """Retrieve or refresh Microsoft Graph OAuth2 application access token.

        Requires Microsoft Entra ID admin consent for Files.Read.All.
        """
        if not self.is_configured():
            raise RuntimeError("OneDrive integration is not configured")

        # Return cached token if valid (buffer of 60 seconds before expiration)
        if self._token and time.time() < (self._token_expires_at - 60):
            return self._token

        token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        payload = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }

        try:
            response = requests.post(
                token_url,
                data=payload,
                timeout=REQUEST_TIMEOUT_SECONDS,
                verify=True,
            )
            if response.status_code == 401:
                self._last_status = "failed"
                self._last_error = "Authentication failed (401 Unauthorized)"
                logger.error("Microsoft Graph authentication failed: Invalid client credentials")
                raise RuntimeError("OneDrive authentication failed: Invalid client credentials")
            elif response.status_code == 403:
                self._last_status = "failed"
                self._last_error = "Authorization failed (403 Forbidden)"
                logger.error("Microsoft Graph authorization failed: Entra ID admin consent required for Files.Read.All")
                raise RuntimeError("OneDrive authorization failed: Entra ID admin consent required for Files.Read.All")

            response.raise_for_status()
            data = response.json()
            token = data.get("access_token")
            expires_in = int(data.get("expires_in", 3600))
            if not token:
                raise RuntimeError("OAuth2 token endpoint returned no access token")

            self._token = token
            self._token_expires_at = time.time() + expires_in
            self._last_status = "configured"
            self._last_error = None
            return token
        except requests.RequestException as exc:
            self._token = None
            self._last_status = "failed"
            self._last_error = str(type(exc).__name__)
            logger.error("OneDrive token acquisition request failed: %s", type(exc).__name__)
            raise RuntimeError(f"OneDrive connection failed: {type(exc).__name__}") from exc

    def _graph_get(
        self,
        url: str,
        *,
        stream: bool = False,
        accept_json: bool = True,
    ):
        """Execute an authenticated Microsoft Graph GET request with 401 refresh, 429 backoff, and 403 handling."""
        token = self.get_access_token()
        refreshed = False
        for attempt in range(MAX_GRAPH_RETRIES + 1):
            headers = {"Authorization": f"Bearer {token}"}
            if accept_json:
                headers["Accept"] = "application/json"

            response = requests.get(
                url,
                headers=headers,
                timeout=REQUEST_TIMEOUT_SECONDS,
                verify=True,
                stream=stream,
            )

            if response.status_code == 401 and not refreshed:
                refreshed = True
                self._token = None
                token = self.get_access_token()
                continue

            if response.status_code == 401:
                self._last_status = "failed"
                self._last_error = "Authentication failed (401 Unauthorized)"
                raise RuntimeError("OneDrive authentication failed: Access token expired or rejected")

            if response.status_code == 403:
                self._last_status = "failed"
                self._last_error = "Authorization failed (403 Forbidden)"
                raise RuntimeError(
                    "OneDrive authorization failed: Entra ID admin consent required for Files.Read.All"
                )

            if response.status_code == 429:
                raw_retry = getattr(response, "headers", {}).get("Retry-After", "1")
                try:
                    delay = min(max(float(raw_retry), 0.01), MAX_RATE_LIMIT_SLEEP_SECONDS)
                except (TypeError, ValueError):
                    delay = 0.5
                logger.warning(
                    "Microsoft Graph API rate limited (429), attempt %d/%d (Retry-After: %s)",
                    attempt + 1,
                    MAX_GRAPH_RETRIES + 1,
                    raw_retry,
                )
                if attempt < MAX_GRAPH_RETRIES:
                    time.sleep(delay)
                    continue
                self._last_status = "failed"
                self._last_error = "Rate limit exceeded (429)"
                raise RuntimeError("OneDrive API rate limit exceeded")

            if response.status_code in {502, 503, 504} and attempt < MAX_GRAPH_RETRIES:
                time.sleep(0.1 * (attempt + 1))
                continue

            return response

        self._last_status = "failed"
        self._last_error = "Rate limit exceeded (429)"
        raise RuntimeError("OneDrive API rate limit exceeded")

    def _normalize_drive_item(
        self,
        item: Dict[str, Any],
        effective_drive_id: str,
    ) -> Dict[str, Any]:
        """Normalize a Microsoft Graph DriveItem preserving tenant, site, drive, container, and file lineage."""
        raw_id = str(item.get("id"))
        file_name = str(item.get("name", "untitled"))
        mime_type = item.get("file", {}).get("mimeType") or "application/octet-stream"
        size = item.get("size", 0)

        created_by_user = item.get("createdBy", {}).get("user", {})
        owner_email = created_by_user.get("email") or created_by_user.get("userPrincipalName")
        owner_name = created_by_user.get("displayName")

        created_dt = self._parse_iso_datetime(item.get("createdDateTime"))
        modified_dt = self._parse_iso_datetime(item.get("lastModifiedDateTime"))

        parent_ref = item.get("parentReference") or {}
        resolved_drive_id = str(parent_ref.get("driveId") or effective_drive_id or "").strip() or effective_drive_id
        resolved_site_id = str(parent_ref.get("siteId") or self.site_id or "").strip() or None
        parent_id = str(parent_ref.get("id") or "").strip() or None
        parent_path = str(parent_ref.get("path") or "").strip() or None
        container_id = parent_id or resolved_drive_id

        namespaced_id = f"onedrive_{raw_id}"
        return {
            "id": namespaced_id,
            "provider_file_id": raw_id,
            "name": file_name,
            "mimeType": mime_type,
            "size": size,
            "createdTime": created_dt,
            "modifiedTime": modified_dt,
            "source": "onedrive",
            "tenant_id": self.tenant_id or None,
            "site_id": resolved_site_id,
            "drive_id": resolved_drive_id,
            "parent_id": parent_id,
            "parent_path": parent_path,
            "container_id": container_id,
            "webUrl": item.get("webUrl"),
            "owners": [{"emailAddress": owner_email, "displayName": owner_name}] if owner_email else [],
        }

    def probe_connection(self) -> Dict[str, Any]:
        """Verify Microsoft Graph credentials with a read-only drive lookup.

        Performs one token request (cached when still valid) and one
        ``/drives/{id}`` metadata request. Never lists or downloads files and
        never returns the tenant, client, secret, token, or drive ID.
        """
        if not self.is_configured():
            return self.get_status()

        try:
            url = f"https://graph.microsoft.com/v1.0/drives/{self.drive_id}"
            response = self._graph_get(url)
            response.raise_for_status()
            if not isinstance(response.json(), dict):
                raise RuntimeError("Microsoft Graph returned an unexpected drive response")
        except Exception as exc:  # noqa: BLE001 - health probes must never raise
            self._last_status = "error"
            self._last_error = self._safe_probe_error(exc)
            logger.error("OneDrive connectivity probe failed: %s", self._last_error)
            return self.get_status()

        self._last_status = "connected"
        self._last_error = None
        self._last_delivery_at = datetime.now(timezone.utc)
        return self.get_status()

    @staticmethod
    def _safe_probe_error(exc: Exception) -> str:
        """Return a short, non-secret probe failure description."""
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status:
            return f"Microsoft Graph HTTP {status}"
        return _scrub_microsoft_secrets(str(type(exc).__name__))

    def list_site_drives(self, site_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """List SharePoint document libraries (drives) belonging to a configured site."""
        if not (self.tenant_id and self.client_id and self.client_secret):
            raise RuntimeError("OneDrive integration is not configured")
        resolved_site = (site_id or self.site_id).strip()
        if not resolved_site:
            raise RuntimeError("ONEDRIVE_SITE_ID is not configured")
        url: Optional[str] = f"https://graph.microsoft.com/v1.0/sites/{resolved_site}/drives"
        drives: List[Dict[str, Any]] = []
        while url:
            try:
                response = self._graph_get(url)
                response.raise_for_status()
                res_data = response.json()
                for entry in res_data.get("value", []):
                    if not entry.get("id"):
                        continue
                    drives.append({
                        "drive_id": entry.get("id"),
                        "name": entry.get("name") or "Documents",
                        "drive_type": entry.get("driveType") or "documentLibrary",
                        "site_id": resolved_site,
                        "tenant_id": self.tenant_id,
                    })
                url = res_data.get("@odata.nextLink")
            except requests.RequestException as exc:
                self._last_status = "failed"
                self._last_error = str(type(exc).__name__)
                logger.error("SharePoint site drives discovery failed: %s", type(exc).__name__)
                raise RuntimeError(f"SharePoint site discovery failed: {type(exc).__name__}") from exc
        return drives

    def _require_configured_drive(self, drive_id: Optional[str] = None) -> str:
        if drive_id:
            if not (self.tenant_id and self.client_id and self.client_secret):
                raise RuntimeError("OneDrive integration is not configured")
            return drive_id.strip()
        if not self.is_configured():
            raise RuntimeError("OneDrive integration is not configured")
        return self.drive_id

    def list_files(
        self,
        max_items: int = 500,
        recursive: bool = False,
        drive_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Discover read-only OneDrive/SharePoint file metadata with pagination and optional subfolder traversal."""
        effective_drive_id = self._require_configured_drive(drive_id)

        records: List[Dict[str, Any]] = []
        queue: deque[str] = deque([
            f"https://graph.microsoft.com/v1.0/drives/{effective_drive_id}/root/children?$top=100"
        ])
        visited_folders: set[str] = set()

        while queue and len(records) < max_items:
            url: Optional[str] = queue.popleft()
            while url and len(records) < max_items:
                try:
                    response = self._graph_get(url)
                    response.raise_for_status()
                    res_data = response.json()

                    items = res_data.get("value", [])
                    for item in items:
                        if "folder" in item:
                            folder_id = item.get("id")
                            if recursive and folder_id and folder_id not in visited_folders:
                                visited_folders.add(str(folder_id))
                                queue.append(
                                    f"https://graph.microsoft.com/v1.0/drives/{effective_drive_id}/items/{folder_id}/children?$top=100"
                                )
                            continue

                        if not item.get("id"):
                            continue
                        records.append(self._normalize_drive_item(item, effective_drive_id))
                        if len(records) >= max_items:
                            break

                    # Follow Graph API pagination
                    url = res_data.get("@odata.nextLink")
                except requests.RequestException as exc:
                    self._last_status = "failed"
                    self._last_error = str(type(exc).__name__)
                    logger.error("OneDrive metadata discovery failed: %s", type(exc).__name__)
                    raise RuntimeError(f"OneDrive metadata discovery failed: {type(exc).__name__}") from exc

        self._last_status = "connected"
        self._last_error = None
        self._last_sync_at = datetime.now(timezone.utc)
        return records

    def get_delta_events(
        self,
        delta_link: Optional[str] = None,
        max_items: int = 500,
        drive_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """Fetch incremental Microsoft Graph DriveItem changes/events via root/delta."""
        effective_drive_id = self._require_configured_drive(drive_id)

        url: Optional[str] = (
            delta_link
            or f"https://graph.microsoft.com/v1.0/drives/{effective_drive_id}/root/delta?$top=100"
        )
        changes: List[Dict[str, Any]] = []
        next_delta_link: Optional[str] = delta_link

        while url and len(changes) < max_items:
            try:
                response = self._graph_get(url)
                response.raise_for_status()
                res_data = response.json()
                for item in res_data.get("value", []):
                    if "folder" in item or not item.get("id"):
                        continue
                    normalized = self._normalize_drive_item(item, effective_drive_id)
                    mod_user = (item.get("lastModifiedBy") or {}).get("user") or {}
                    actor_email = (
                        mod_user.get("email")
                        or mod_user.get("userPrincipalName")
                        or ((normalized.get("owners") or [{}])[0].get("emailAddress"))
                    )
                    if item.get("deleted") is not None:
                        action = "DELETE"
                    elif item.get("shared") is not None:
                        action = "PERMISSION_CHANGE"
                    elif item.get("createdDateTime") and item.get("createdDateTime") == item.get("lastModifiedDateTime"):
                        action = "UPLOAD"
                    else:
                        action = "MODIFY"

                    changes.append({
                        "file_id": normalized["id"],
                        "provider_file_id": normalized["provider_file_id"],
                        "action": action,
                        "actor_email": actor_email,
                        "timestamp": normalized.get("modifiedTime") or datetime.now(timezone.utc),
                        "deleted": item.get("deleted") is not None,
                        "shared": bool(item.get("shared")),
                        "file_record": normalized,
                    })
                    if len(changes) >= max_items:
                        break

                if res_data.get("@odata.deltaLink"):
                    next_delta_link = res_data["@odata.deltaLink"]
                url = res_data.get("@odata.nextLink")
            except requests.RequestException as exc:
                self._last_status = "failed"
                self._last_error = str(type(exc).__name__)
                logger.error("Microsoft Graph delta query failed: %s", type(exc).__name__)
                raise RuntimeError(f"OneDrive delta event ingestion failed: {type(exc).__name__}") from exc

        self._last_status = "connected"
        self._last_error = None
        self._last_sync_at = datetime.now(timezone.utc)
        return changes, next_delta_link

    def download_file(self, file_id: str, drive_id: Optional[str] = None) -> Tuple[io.BytesIO, str]:
        """Download document content into memory from OneDrive using Microsoft Graph API.

        Accepts either namespaced ID (onedrive_...) or raw Graph item ID.
        Returns (BytesIO, content_type).
        """
        effective_drive_id = self._require_configured_drive(drive_id)

        raw_id = file_id.removeprefix("onedrive_") if file_id.startswith("onedrive_") else file_id
        download_url = f"https://graph.microsoft.com/v1.0/drives/{effective_drive_id}/items/{raw_id}/content"

        try:
            response = self._graph_get(download_url, stream=True, accept_json=False)
            if response.status_code == 404:
                raise ValueError("The requested OneDrive document was not found or has been deleted.")

            response.raise_for_status()

            content_type = response.headers.get("Content-Type", "application/octet-stream")
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > MAX_DOWNLOAD_BYTES:
                raise ValueError("The requested file exceeds the 100MB download limit.")

            buffer = io.BytesIO()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if buffer.tell() + len(chunk) > MAX_DOWNLOAD_BYTES:
                    buffer.close()
                    raise ValueError("The requested file exceeds the 100MB download limit.")
                buffer.write(chunk)

            buffer.seek(0)
            self._last_delivery_at = datetime.now(timezone.utc)
            return buffer, content_type
        except requests.RequestException as exc:
            self._last_status = "failed"
            self._last_error = str(type(exc).__name__)
            logger.error("OneDrive file download failed for %s: %s", raw_id, type(exc).__name__)
            raise RuntimeError(f"OneDrive content download failed: {type(exc).__name__}") from exc

    @staticmethod
    def _parse_iso_datetime(value: Optional[str]) -> Optional[datetime]:
        """Safely parse ISO 8601 timestamps returned by Microsoft Graph."""
        if not value:
            return None
        try:
            # Normalize trailing Z to UTC timezone
            clean_str = value.replace("Z", "+00:00")
            return datetime.fromisoformat(clean_str)
        except Exception:
            return None

    def get_file_permissions(
        self,
        file_id: str,
        internal_domain: Optional[str] = None,
        drive_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retrieve read-only sharing permissions & collaborators via Microsoft Graph."""
        effective_drive_id = self._require_configured_drive(drive_id)

        raw_id = file_id.removeprefix("onedrive_") if file_id.startswith("onedrive_") else file_id
        url = f"https://graph.microsoft.com/v1.0/drives/{effective_drive_id}/items/{raw_id}/permissions"

        try:
            response = self._graph_get(url)
            response.raise_for_status()
        except requests.RequestException as exc:
            self._last_status = "failed"
            self._last_error = str(type(exc).__name__)
            logger.error("OneDrive permissions query failed for %s: %s", raw_id, type(exc).__name__)
            raise RuntimeError(f"OneDrive permissions retrieval failed: {type(exc).__name__}") from exc

        entries = response.json().get("value", [])
        collaborators: List[Dict[str, Any]] = []
        external_recipients: List[str] = []
        sharing_scope = "private"

        for perm in entries:
            roles = [str(r) for r in (perm.get("roles") or ["read"])]
            link = perm.get("link") or {}
            scope = str(link.get("scope") or "").lower()
            if scope == "anonymous":
                sharing_scope = "public"
            elif scope == "organization" and sharing_scope != "public":
                sharing_scope = "domain"

            identities: List[Dict[str, Any]] = []
            for key in ("grantedToV2", "grantedTo"):
                holder = perm.get(key)
                if isinstance(holder, dict) and holder:
                    identities.append(holder)
            for holder in perm.get("grantedToIdentitiesV2") or perm.get("grantedToIdentities") or []:
                if isinstance(holder, dict) and holder:
                    identities.append(holder)

            for holder in identities:
                user_obj = holder.get("user") or holder.get("siteUser") or {}
                email = user_obj.get("email") or user_obj.get("userPrincipalName")
                name = user_obj.get("displayName") or email
                if not (email or name):
                    continue
                is_external = bool(
                    internal_domain
                    and email
                    and "@" in email
                    and email.rsplit("@", 1)[-1].lower() != internal_domain.lower()
                )
                collaborators.append({
                    "principal": email or name,
                    "display_name": name,
                    "roles": roles,
                    "external": is_external,
                    "permission_id": perm.get("id"),
                })
                if is_external and email and email not in external_recipients:
                    external_recipients.append(email)
                    if sharing_scope == "private":
                        sharing_scope = "external"

            if collaborators and sharing_scope == "private":
                sharing_scope = "shared"

        return {
            "file_id": f"onedrive_{raw_id}",
            "sharing_scope": sharing_scope,
            "collaborators": collaborators,
            "external_recipients": external_recipients,
            "permission_count": len(entries),
        }


onedrive_service = OneDriveService()
