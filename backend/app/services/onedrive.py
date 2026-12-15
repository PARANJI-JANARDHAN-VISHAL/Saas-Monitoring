"""Microsoft OneDrive / SharePoint integration service using Microsoft Graph API.

Supports multi-cloud SaaS security monitoring:
- Delegated OAuth 2.0 Authorization Code flow with PKCE (S256) for personal
  Microsoft OneDrive accounts (`common` / `consumers` authority, `/me/drive`).
- OAuth2 Client Credentials authentication against Microsoft Entra ID for
  organizational SharePoint / OneDrive for Business libraries.
- Encrypted MongoDB storage of OAuth access/refresh tokens (Fernet) with
  refresh-token rotation, expiration, revocation, and disconnect handling.
- Read-only metadata discovery, delta event ingestion, permission inspection,
  and in-memory content retrieval for offline inspection.
"""

from __future__ import annotations

import base64
from collections import deque
from datetime import datetime, timezone
import hashlib
import io
import logging
import os
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import requests

from app.core.config import settings
from app.core.security import decrypt_oauth_secret, encrypt_oauth_secret
from app.services.provider_identity import account_namespace as make_account_namespace

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT_SECONDS = 15
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024  # Match the content extraction limit.
MAX_RATE_LIMIT_SLEEP_SECONDS = 2.0
MAX_GRAPH_RETRIES = 2
DEFAULT_DELEGATED_SCOPES = "Files.Read offline_access User.Read"
ONEDRIVE_TOKEN_CONFIG_KEY = "onedrive_oauth_tokens"


def _scrub_microsoft_secrets(text: str, extra_secrets: Tuple[Optional[str], ...] = ()) -> str:
    """Redact client secrets or bearer/refresh tokens if ever present in exception strings."""
    cleaned = str(text or "")
    candidates = [
        os.environ.get("ONEDRIVE_CLIENT_SECRET", ""),
        getattr(settings, "ONEDRIVE_CLIENT_SECRET", ""),
        *extra_secrets,
    ]
    for candidate in candidates:
        val = (candidate or "").strip()
        if val:
            cleaned = cleaned.replace(val, "[REDACTED]")
    cleaned = re.sub(r"(?i)bearer\s+[A-Za-z0-9._-]+", "Bearer [REDACTED]", cleaned)
    cleaned = re.sub(
        r"(?i)(refresh_token|access_token|client_secret|code_verifier)=[^\s&'\"]+",
        r"\1=[REDACTED]",
        cleaned,
    )
    return cleaned


def _mask_account_label(raw: Optional[str]) -> Optional[str]:
    val = (raw or "").strip()
    if not val:
        return None
    if "@" in val:
        local, domain = val.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"
    return val[:64]


class OneDriveService:
    """Modular Microsoft Graph API client for personal OneDrive and SharePoint libraries."""

    def __init__(
        self,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        drive_id: Optional[str] = None,
        site_id: Optional[str] = None,
        auth_mode: Optional[str] = None,
        authority: Optional[str] = None,
        redirect_uri: Optional[str] = None,
        scopes: Optional[str] = None,
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._drive_id = drive_id
        self._site_id = site_id
        self._auth_mode = auth_mode
        self._authority = authority
        self._redirect_uri = redirect_uri
        self._scopes = scopes

        self._token: Optional[str] = None
        self._refresh_token: Optional[str] = None
        self._token_expires_at: float = 0.0
        self._token_scope: Optional[str] = None
        self._discovered_drive_id: Optional[str] = None
        self._drive_type: Optional[str] = None
        self._account_label: Optional[str] = None
        self._account_namespace: Optional[str] = None
        self._account_namespace_version: int = 0
        self._tokens_dirty: bool = False
        self._tokens_revoked: bool = False
        self._token_lock = threading.RLock()

        self._last_status: str = "not_configured"
        self._last_error: Optional[str] = None
        self._last_sync_at: Optional[datetime] = None
        self._last_delivery_at: Optional[datetime] = None
        self._delta_resync_lock = threading.Lock()
        self._delta_resync_by_drive: Dict[str, bool] = {}

    def _resync_scope_key(self, drive_id: Optional[str] = None) -> str:
        return (drive_id or self.drive_id or "default").strip() or "default"

    def _set_delta_resynced(self, drive_id: Optional[str], resynced: bool) -> None:
        key = self._resync_scope_key(drive_id)
        with self._delta_resync_lock:
            self._delta_resync_by_drive[key] = bool(resynced)

    def consume_delta_resynced(self, drive_id: Optional[str] = None) -> bool:
        """Atomically read and clear per-drive delta resynchronization state."""
        key = self._resync_scope_key(drive_id)
        with self._delta_resync_lock:
            return bool(self._delta_resync_by_drive.pop(key, False))

    def _raw_drive_id_setting(self) -> str:
        return (self._drive_id or os.environ.get("ONEDRIVE_DRIVE_ID") or getattr(settings, "ONEDRIVE_DRIVE_ID", "")).strip()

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
        return (self._raw_drive_id_setting() or self._discovered_drive_id or "").strip()

    @property
    def account_namespace(self) -> Optional[str]:
        """Stable opaque account scope derived strictly from immutable Microsoft IDs.

        Organizational (app-only) accounts use the immutable tenant_id.
        Personal/delegated accounts use only the immutable Microsoft Graph user id
        (version >= 2). Legacy mutable v1 delegated namespaces fail closed (None).
        Never derives a namespace from email, UPN, site_id, or hostname.
        """
        if self.is_delegated_mode():
            if self._account_namespace and self._account_namespace_version >= 2:
                return self._account_namespace
            return None
        if self._account_namespace:
            return self._account_namespace
        if self.tenant_id.lower() not in {"", "common", "consumers", "organizations"}:
            return make_account_namespace("microsoft_graph", f"tenant:{self.tenant_id.lower()}")
        return None

    @property
    def site_id(self) -> str:
        return (self._site_id or os.environ.get("ONEDRIVE_SITE_ID") or getattr(settings, "ONEDRIVE_SITE_ID", "")).strip()

    @property
    def auth_mode(self) -> str:
        val = (self._auth_mode or os.environ.get("ONEDRIVE_AUTH_MODE") or getattr(settings, "ONEDRIVE_AUTH_MODE", "auto")).strip().lower()
        return val if val in {"auto", "delegated", "app_only"} else "auto"

    @property
    def authority(self) -> str:
        explicit = (self._authority or os.environ.get("ONEDRIVE_AUTHORITY") or getattr(settings, "ONEDRIVE_AUTHORITY", "")).strip()
        if explicit:
            return explicit
        if self.tenant_id.lower() in {"common", "consumers", "organizations"}:
            return self.tenant_id.lower()
        return "common"

    @property
    def redirect_uri(self) -> str:
        return (
            self._redirect_uri
            or os.environ.get("ONEDRIVE_REDIRECT_URI")
            or getattr(settings, "ONEDRIVE_REDIRECT_URI", "http://localhost:5173/api/files/onedrive/oauth/callback")
        ).strip()

    @property
    def scopes(self) -> str:
        raw = (
            self._scopes
            or os.environ.get("ONEDRIVE_SCOPES")
            or getattr(settings, "ONEDRIVE_SCOPES", DEFAULT_DELEGATED_SCOPES)
        ).strip()
        return raw or DEFAULT_DELEGATED_SCOPES

    def is_delegated_mode(self) -> bool:
        """Return True when delegated OAuth 2.0 (personal/user OneDrive) should be used."""
        mode = self.auth_mode
        if mode == "delegated":
            return True
        if mode == "app_only":
            return False
        if self._refresh_token or self._drive_type == "personal":
            return True
        if self.tenant_id.lower() in {"common", "consumers"}:
            return True
        if self.tenant_id and self.client_id and self.client_secret and self._raw_drive_id_setting():
            return False
        return True

    def is_oauth_app_configured(self) -> bool:
        """Return True when the Entra client ID and client secret are present."""
        return bool(self.client_id and self.client_secret)

    def is_oauth_connected(self) -> bool:
        """Return True when a delegated refresh token or valid access token is active."""
        with self._token_lock:
            return bool(self._refresh_token or (self._token and time.time() < self._token_expires_at))

    def has_dirty_tokens(self) -> bool:
        return self._tokens_dirty or self._tokens_revoked

    def is_configured(self) -> bool:
        """Check if required Microsoft Graph credentials (and delegated auth, if applicable) are ready."""
        if not self.is_delegated_mode():
            return bool(self.tenant_id and self.client_id and self.client_secret and self._raw_drive_id_setting())
        return bool(self.is_oauth_app_configured() and self.is_oauth_connected())

    def get_status(self) -> Dict[str, Any]:
        """Return non-sensitive configuration status and runtime health."""
        delegated = self.is_delegated_mode()
        oauth_app_configured = self.is_oauth_app_configured()
        oauth_connected = self.is_oauth_connected() if delegated else False
        creds_present = oauth_app_configured if delegated else bool(self.tenant_id and self.client_id and self.client_secret)
        base_flags = {
            "auth_mode": "delegated" if delegated else "app_only",
            "oauth_app_configured": oauth_app_configured,
            "oauth_connected": oauth_connected,
            "drive_type": self._drive_type,
            "account_label": self._account_label,
            "drive_configured": bool(self.drive_id),
            "site_configured": bool(self.site_id),
            "credentials_present": creds_present,
            "needs_reconnect": bool(delegated and self._tokens_revoked),
            "last_sync_at": self._last_sync_at,
            "last_delivery_at": self._last_delivery_at,
        }
        if delegated:
            if not oauth_app_configured:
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
            if not oauth_connected:
                return {
                    "configured": True,
                    "state": "CONFIGURED",
                    "status": "configured",
                    "verified": False,
                    **base_flags,
                }
            if self._last_status == "connected" or self._last_sync_at is not None or self._last_delivery_at is not None:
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

    @staticmethod
    def _generate_pkce_pair() -> Tuple[str, str]:
        """Generate RFC 7636 PKCE verifier and S256 challenge."""
        verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        return verifier, challenge

    def build_authorization_url(self, redirect_uri: Optional[str] = None) -> Dict[str, str]:
        """Construct delegated Microsoft OAuth 2.0 authorization URL with PKCE S256 & state."""
        if not self.is_oauth_app_configured():
            raise RuntimeError("OneDrive OAuth app credentials (client ID/secret) are not configured")
        resolved_redirect = (redirect_uri or self.redirect_uri).strip()
        if not resolved_redirect:
            raise RuntimeError("ONEDRIVE_REDIRECT_URI is not configured")

        state = secrets.token_urlsafe(32)
        verifier, challenge = self._generate_pkce_pair()
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": resolved_redirect,
            "response_mode": "query",
            "scope": self.scopes,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        auth_url = f"https://login.microsoftonline.com/{self.authority}/oauth2/v2.0/authorize?{urlencode(params)}"
        return {
            "authorization_url": auth_url,
            "state": state,
            "code_verifier": verifier,
            "redirect_uri": resolved_redirect,
        }

    def _discover_personal_drive(self, access_token: str) -> Dict[str, Optional[str]]:
        """Discover personal OneDrive metadata via /v1.0/me/drive (and optional /v1.0/me)."""
        headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
        drive_resp = requests.get(
            "https://graph.microsoft.com/v1.0/me/drive",
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
            verify=True,
        )
        drive_resp.raise_for_status()
        drive_data = drive_resp.json() if hasattr(drive_resp, "json") else {}
        if not isinstance(drive_data, dict) or not drive_data.get("id"):
            raise RuntimeError("Microsoft Graph /me/drive returned no drive ID")

        discovered_id = str(drive_data["id"]).strip()
        drive_type = str(drive_data.get("driveType") or "personal").strip()
        owner_user = (drive_data.get("owner") or {}).get("user") or {}
        # Immutable Graph user ID ONLY for account namespace (never email/UPN/displayName)
        immutable_user_id = str(owner_user.get("id") or "").strip() or None
        account_label = _mask_account_label(
            owner_user.get("email") or owner_user.get("userPrincipalName") or owner_user.get("displayName")
        )

        if not immutable_user_id or not account_label:
            try:
                me_resp = requests.get(
                    "https://graph.microsoft.com/v1.0/me",
                    headers=headers,
                    timeout=REQUEST_TIMEOUT_SECONDS,
                    verify=True,
                )
                if me_resp.status_code == 200:
                    me_data = me_resp.json()
                    if not immutable_user_id:
                        immutable_user_id = str(me_data.get("id") or "").strip() or None
                    if not account_label:
                        account_label = _mask_account_label(
                            me_data.get("mail") or me_data.get("userPrincipalName") or me_data.get("displayName")
                        )
            except Exception:
                pass

        self._discovered_drive_id = discovered_id
        self._drive_type = drive_type
        if immutable_user_id:
            new_namespace = make_account_namespace("microsoft_graph", f"user:{immutable_user_id.lower()}")
            if self._account_namespace != new_namespace:
                self._account_namespace = new_namespace
            self._account_namespace_version = 2
            self._tokens_dirty = True
        else:
            # Fail closed: clear stale namespace if immutable user ID is unavailable
            self._account_namespace = None
            self._account_namespace_version = 0
        if account_label:
            self._account_label = account_label
        return {
            "drive_id": discovered_id,
            "drive_type": drive_type,
            "account_label": self._account_label,
        }

    def exchange_code_for_tokens(
        self,
        code: str,
        code_verifier: str,
        redirect_uri: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Exchange OAuth authorization code + PKCE verifier for delegated tokens and discover /me/drive."""
        if not self.is_oauth_app_configured():
            raise RuntimeError("OneDrive OAuth app credentials are not configured")
        resolved_redirect = (redirect_uri or self.redirect_uri).strip()
        token_url = f"https://login.microsoftonline.com/{self.authority}/oauth2/v2.0/token"
        payload = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": resolved_redirect,
            "code_verifier": code_verifier,
            "scope": self.scopes,
        }
        try:
            response = requests.post(
                token_url,
                data=payload,
                timeout=REQUEST_TIMEOUT_SECONDS,
                verify=True,
            )
            if response.status_code >= 400:
                err_code = "oauth_exchange_failed"
                try:
                    err_body = response.json()
                    if isinstance(err_body, dict) and err_body.get("error"):
                        err_code = str(err_body["error"])[:64]
                except Exception:
                    pass
                self._last_status = "error"
                self._last_error = f"OAuth exchange rejected ({err_code})"
                logger.error("OneDrive delegated OAuth code exchange failed: %s (HTTP %s)", err_code, response.status_code)
                raise RuntimeError(f"OneDrive OAuth exchange failed ({err_code})")

            data = response.json()
            access_token = data.get("access_token")
            refresh_token = data.get("refresh_token")
            expires_in = int(data.get("expires_in", 3600))
            if not access_token:
                raise RuntimeError("Microsoft token endpoint returned no access token")

            # A newly authorized account must never inherit the preceding
            # account's in-memory namespace or drive identity.
            with self._token_lock:
                self._clear_delegated_session_locked(revoked=False)
                self._token = access_token
                if refresh_token:
                    self._refresh_token = refresh_token
                self._token_expires_at = time.time() + expires_in
                self._token_scope = data.get("scope") or self.scopes
                self._tokens_dirty = True
                self._tokens_revoked = False

            discovery = self._discover_personal_drive(access_token)
            if not self.account_namespace:
                raise RuntimeError("Immutable Microsoft Graph user identity is unavailable; reconnect OneDrive")
            self._last_status = "connected"
            self._last_error = None
            self._last_delivery_at = datetime.now(timezone.utc)
            return {
                "status": "connected",
                "drive_type": discovery.get("drive_type"),
                "account_label": discovery.get("account_label"),
            }
        except Exception as exc:
            with self._token_lock:
                self._clear_delegated_session_locked(revoked=True)
            self._last_status = "error"
            self._last_error = str(type(exc).__name__)
            logger.error("OneDrive OAuth code exchange request failed: %s", type(exc).__name__)
            if isinstance(exc, RuntimeError):
                raise
            raise RuntimeError(f"OneDrive OAuth connection failed: {type(exc).__name__}") from exc

    def _verify_delegated_graph_user_id(self, access_token: str) -> str:
        """Independently verify immutable user identity with Graph /me after token rotation."""
        response = requests.get(
            "https://graph.microsoft.com/v1.0/me",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=REQUEST_TIMEOUT_SECONDS,
            verify=True,
        )
        response.raise_for_status()
        payload = response.json() if hasattr(response, "json") else {}
        user_id = str(payload.get("id") or "").strip() if isinstance(payload, dict) else ""
        if not user_id:
            raise RuntimeError("Microsoft Graph /me did not provide an immutable user id")
        return user_id.lower()

    def _clear_delegated_session_locked(self, *, revoked: bool) -> None:
        """Clear every account-specific in-memory auth and identity field."""
        self._token = None
        self._refresh_token = None
        self._token_expires_at = 0.0
        self._token_scope = None
        self._discovered_drive_id = None
        self._drive_type = None
        self._account_label = None
        self._account_namespace = None
        self._account_namespace_version = 0
        self._tokens_dirty = False
        self._tokens_revoked = revoked
        self._last_sync_at = None
        self._last_delivery_at = None

    def _refresh_delegated_token(self) -> str:
        """Refresh delegated access token using the stored refresh token, handling rotation and revocation."""
        with self._token_lock:
            refresh_tok = self._refresh_token
            if not refresh_tok:
                self._last_status = "configured" if self.is_oauth_app_configured() else "not_configured"
                raise RuntimeError("OneDrive is not connected; administrator OAuth authorization required")

            token_url = f"https://login.microsoftonline.com/{self.authority}/oauth2/v2.0/token"
            payload = {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "scope": self.scopes,
            }
            previous_namespace = self._account_namespace
            previous_namespace_version = self._account_namespace_version
            try:
                response = requests.post(
                    token_url,
                    data=payload,
                    timeout=REQUEST_TIMEOUT_SECONDS,
                    verify=True,
                )
                if response.status_code in {400, 401}:
                    err_code = "invalid_grant"
                    try:
                        body = response.json()
                        if isinstance(body, dict) and body.get("error"):
                            err_code = str(body["error"])[:64]
                    except Exception:
                        pass
                    self._clear_delegated_session_locked(revoked=True)
                    self._last_status = "error"
                    self._last_error = f"OAuth token expired or revoked ({err_code}); reconnect OneDrive"
                    logger.error("OneDrive delegated refresh token rejected (%s); reconnect required", err_code)
                    raise RuntimeError("OneDrive authentication expired or revoked; please reconnect OneDrive")

                response.raise_for_status()
                data = response.json()
                new_access = data.get("access_token")
                if not new_access:
                    raise RuntimeError("OAuth2 refresh response returned no access token")
                expires_in = int(data.get("expires_in", 3600))
                new_refresh = data.get("refresh_token")
                immutable_user_id = self._verify_delegated_graph_user_id(new_access)
                verified_namespace = make_account_namespace("microsoft_graph", f"user:{immutable_user_id}")
                # A v2 namespace is already based on immutable Graph identity;
                # mismatch means the refresh token changed accounts. Legacy v1
                # namespaces are deliberately replaced only after /me verifies ID.
                if previous_namespace_version >= 2 and previous_namespace != verified_namespace:
                    raise RuntimeError("Microsoft Graph account identity changed during token refresh")

                # Commit rotated credentials and verified identity together only
                # after every response and identity check succeeds.
                if previous_namespace_version < 2:
                    # A legacy mutable namespace cannot prove that cached drive
                    # metadata belongs to the newly verified immutable user.
                    self._discovered_drive_id = None
                    self._drive_type = None
                    self._account_label = None
                self._token = new_access
                if new_refresh:
                    self._refresh_token = new_refresh
                self._token_expires_at = time.time() + expires_in
                if data.get("scope"):
                    self._token_scope = data.get("scope")
                self._account_namespace = verified_namespace
                self._account_namespace_version = 2
                self._tokens_dirty = True
                self._tokens_revoked = False
                self._last_error = None
                return new_access
            except Exception as exc:
                self._clear_delegated_session_locked(revoked=True)
                self._last_status = "error"
                self._last_error = str(type(exc).__name__)
                logger.error("OneDrive token refresh request failed: %s", type(exc).__name__)
                if isinstance(exc, RuntimeError):
                    raise
                raise RuntimeError(f"OneDrive token refresh failed: {type(exc).__name__}") from exc

    def disconnect(self) -> None:
        """Clear delegated OAuth tokens and reset connected state without touching cloud files."""
        with self._token_lock:
            self._clear_delegated_session_locked(revoked=False)
            self._last_error = None
            self._last_status = "configured" if self.is_oauth_app_configured() else "not_configured"

    async def hydrate_from_mongodb(self, db) -> bool:
        """Load encrypted delegated OneDrive OAuth tokens from MongoDB on startup."""
        if db is None:
            return False
        try:
            doc = await db.system_config.find_one({"key": ONEDRIVE_TOKEN_CONFIG_KEY})
        except Exception as exc:
            logger.warning("Unable to load OneDrive OAuth tokens from MongoDB: %s", type(exc).__name__)
            return False
        if not isinstance(doc, dict):
            return False

        access_tok = decrypt_oauth_secret(doc.get("access_token_enc"))
        refresh_tok = decrypt_oauth_secret(doc.get("refresh_token_enc"))
        stored_namespace = doc.get("account_namespace") or None
        try:
            namespace_version = int(doc.get("account_namespace_version") or (1 if stored_namespace else 0))
        except (TypeError, ValueError):
            namespace_version = 1 if stored_namespace else 0
        if namespace_version not in {0, 1, 2}:
            namespace_version = 1 if stored_namespace else 0
        if doc.get("refresh_token_enc") and not refresh_tok:
            with self._token_lock:
                self._last_status = "error"
                self._last_error = "Stored OAuth tokens could not be decrypted; reconnect OneDrive"
                self._tokens_revoked = True
            return False

        with self._token_lock:
            self._token = access_tok
            self._refresh_token = refresh_tok
            self._token_expires_at = float(doc.get("expires_at") or 0.0)
            self._token_scope = doc.get("scope")
            self._discovered_drive_id = doc.get("drive_id") or None
            self._drive_type = doc.get("drive_type") or None
            self._account_label = doc.get("account_label") or None
            self._account_namespace = stored_namespace
            self._account_namespace_version = namespace_version
            self._tokens_dirty = False
            self._tokens_revoked = False
            if self._refresh_token or self._token:
                self._last_status = "configured"
                self._last_error = None
        return bool(self._refresh_token or self._token)

    async def persist_tokens_to_db(self, db, connected_by: Optional[str] = None) -> None:
        """Persist Fernet-encrypted delegated OAuth tokens in MongoDB."""
        if db is None:
            return
        with self._token_lock:
            access_enc = encrypt_oauth_secret(self._token) if self._token else None
            refresh_enc = encrypt_oauth_secret(self._refresh_token) if self._refresh_token else None
            payload = {
                "key": ONEDRIVE_TOKEN_CONFIG_KEY,
                "auth_mode": "delegated",
                "access_token_enc": access_enc,
                "refresh_token_enc": refresh_enc,
                "expires_at": self._token_expires_at,
                "scope": self._token_scope,
                "drive_id": self._discovered_drive_id,
                "drive_type": self._drive_type,
                "account_label": self._account_label,
                "account_namespace": self.account_namespace,
                "account_namespace_version": self._account_namespace_version if self.account_namespace else 0,
                "updated_at": datetime.now(timezone.utc),
            }
            if connected_by:
                payload["connected_by"] = connected_by
            self._tokens_dirty = False
        await db.system_config.update_one(
            {"key": ONEDRIVE_TOKEN_CONFIG_KEY},
            {"$set": payload},
            upsert=True,
        )

    async def clear_tokens_in_db(self, db) -> None:
        """Remove stored OneDrive OAuth tokens from MongoDB."""
        if db is None:
            return
        with self._token_lock:
            self._tokens_revoked = False
            self._tokens_dirty = False
        await db.system_config.delete_one({"key": ONEDRIVE_TOKEN_CONFIG_KEY})

    async def sync_token_state_to_db(self, db) -> None:
        """Flush rotated OAuth tokens or delete revoked OAuth tokens in MongoDB."""
        if db is None:
            return
        if self._tokens_revoked:
            await self.clear_tokens_in_db(db)
        elif self._tokens_dirty:
            await self.persist_tokens_to_db(db)

    def get_access_token(self) -> str:
        """Retrieve or refresh Microsoft Graph access token (delegated OAuth or client credentials)."""
        if self.is_delegated_mode():
            if not self.is_oauth_app_configured():
                raise RuntimeError("OneDrive integration is not configured")
            with self._token_lock:
                if self._token and time.time() < (self._token_expires_at - 60):
                    return self._token
                if not self._refresh_token:
                    raise RuntimeError("OneDrive integration is not connected; authorize Microsoft account first")
                return self._refresh_delegated_token()

        if not self.is_configured():
            raise RuntimeError("OneDrive integration is not configured")

        # App-only client credentials flow (Work/School / SharePoint)
        with self._token_lock:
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

            try:
                response = requests.get(
                    url,
                    headers=headers,
                    timeout=REQUEST_TIMEOUT_SECONDS,
                    verify=True,
                    stream=stream,
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                if attempt < MAX_GRAPH_RETRIES:
                    time.sleep(0.1 * (attempt + 1))
                    continue
                raise exc

            if response.status_code == 401 and not refreshed:
                refreshed = True
                with self._token_lock:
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
                if self.is_delegated_mode():
                    raise RuntimeError(
                        "OneDrive authorization failed: Delegated Graph permission Files.Read required"
                    )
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

    @staticmethod
    def _is_downloadable_file_item(item: Dict[str, Any]) -> bool:
        """Return True only for real downloadable Microsoft Graph file DriveItems.

        Excludes folders, OneNote/other packages, and remoteItem folder shortcuts
        (which have no ``file`` facet, size 0, and return HTTP 404 on ``/content``).
        """
        if not isinstance(item, dict) or not item.get("id"):
            return False
        if "folder" in item or "package" in item:
            return False
        if "remoteItem" in item and not isinstance(item.get("file"), dict):
            return False
        return isinstance(item.get("file"), dict)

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
        resolved_drive_id = str(
            parent_ref.get("driveId") or self._discovered_drive_id or effective_drive_id or ""
        ).strip() or effective_drive_id
        resolved_site_id = str(parent_ref.get("siteId") or self.site_id or "").strip() or None
        parent_id = str(parent_ref.get("id") or "").strip() or None
        parent_path = str(parent_ref.get("path") or "").strip() or None
        container_id = parent_id or resolved_drive_id
        tenant_value = (
            None
            if (self.is_delegated_mode() and self.tenant_id.lower() in {"", "common", "consumers"})
            else (self.tenant_id or None)
        )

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
            "tenant_id": tenant_value,
            "site_id": resolved_site_id,
            "drive_id": resolved_drive_id,
            "parent_id": parent_id,
            "parent_path": parent_path,
            "container_id": container_id,
            "webUrl": item.get("webUrl"),
            "owners": [{"emailAddress": owner_email, "displayName": owner_name}] if owner_email else [],
        }

    def _drive_base_url(self, effective_drive_id: str, explicit_drive_id: Optional[str] = None) -> str:
        """Resolve Graph drive root URL: `/me/drive` for personal delegated OAuth or `/drives/{id}`."""
        if (
            self.is_delegated_mode()
            and not explicit_drive_id
            and (
                effective_drive_id == "me"
                or self._drive_type == "personal"
                or effective_drive_id == self._discovered_drive_id
            )
        ):
            return "https://graph.microsoft.com/v1.0/me/drive"
        return f"https://graph.microsoft.com/v1.0/drives/{effective_drive_id}"

    def probe_connection(self) -> Dict[str, Any]:
        """Verify Microsoft Graph credentials with a read-only drive lookup.

        Performs one token lookup/refresh (if needed) and one `/me/drive` or
        `/drives/{id}` metadata request. Never lists or downloads files and never
        returns tokens, client secrets, or raw IDs.
        """
        if not self.is_configured():
            return self.get_status()

        try:
            url = self._drive_base_url(self.drive_id or "me")
            response = self._graph_get(url)
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict):
                raise RuntimeError("Microsoft Graph returned an unexpected drive response")
            if self.is_delegated_mode() and payload.get("id"):
                self._discovered_drive_id = str(payload["id"]).strip()
                if payload.get("driveType"):
                    self._drive_type = str(payload["driveType"]).strip()
                self._tokens_dirty = True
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
        if not self.is_delegated_mode() and not (self.tenant_id and self.client_id and self.client_secret):
            raise RuntimeError("OneDrive integration is not configured")
        if self.is_delegated_mode() and not self.is_configured():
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
            if self.is_delegated_mode():
                if not self.is_configured():
                    raise RuntimeError("OneDrive integration is not configured")
            elif not (self.tenant_id and self.client_id and self.client_secret):
                raise RuntimeError("OneDrive integration is not configured")
            return drive_id.strip()
        if not self.is_configured():
            raise RuntimeError("OneDrive integration is not configured")
        return self.drive_id or ("me" if self.is_delegated_mode() else "")

    def list_files(
        self,
        max_items: int = 500,
        recursive: bool = False,
        drive_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Discover read-only OneDrive/SharePoint file metadata with pagination and optional subfolder traversal."""
        effective_drive_id = self._require_configured_drive(drive_id)
        base_drive_url = self._drive_base_url(effective_drive_id, explicit_drive_id=drive_id)

        records: List[Dict[str, Any]] = []
        queue: deque[str] = deque([
            f"{base_drive_url}/root/children?$top=100"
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
                                    f"{base_drive_url}/items/{folder_id}/children?$top=100"
                                )
                            continue

                        if not self._is_downloadable_file_item(item):
                            logger.debug(
                                "Skipping non-file OneDrive item %s (package=%s, remoteItem=%s)",
                                item.get("id"),
                                "package" in item,
                                "remoteItem" in item,
                            )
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
        """Fetch incremental Microsoft Graph DriveItem changes/events via root/delta.

        Handles pagination (``@odata.nextLink``), expired/invalid delta tokens
        (HTTP 410 Gone / ``resyncRequired`` -> automatic clean baseline reset),
        and strict actor attribution (``lastModifiedBy.user`` only; never fabricates
        actors from file owners).
        """
        effective_drive_id = self._require_configured_drive(drive_id)
        base_drive_url = self._drive_base_url(effective_drive_id, explicit_drive_id=drive_id)
        fresh_delta_url = f"{base_drive_url}/root/delta?$top=100"

        url: Optional[str] = delta_link or fresh_delta_url
        changes: List[Dict[str, Any]] = []
        next_delta_link: Optional[str] = delta_link
        reset_attempted = False
        self._set_delta_resynced(effective_drive_id, False)

        while url and len(changes) < max_items:
            try:
                response = self._graph_get(url)
                if response.status_code in {400, 410} and delta_link and not reset_attempted:
                    err_code = ""
                    try:
                        err_code = str(((response.json() or {}).get("error") or {}).get("code") or "").lower()
                    except Exception:
                        err_code = ""
                    if response.status_code == 410 or "resyncrequired" in err_code or "invalid" in err_code:
                        logger.warning(
                            "Microsoft Graph delta token expired or invalid (HTTP %s); resetting to fresh baseline.",
                            response.status_code,
                        )
                        reset_attempted = True
                        changes.clear()
                        next_delta_link = None
                        url = fresh_delta_url
                        continue

                response.raise_for_status()
                res_data = response.json()
                for item in res_data.get("value", []):
                    if "folder" in item or not item.get("id"):
                        continue
                    if item.get("deleted") is None and not self._is_downloadable_file_item(item):
                        continue
                    normalized = self._normalize_drive_item(item, effective_drive_id)
                    mod_user = (item.get("lastModifiedBy") or {}).get("user") or {}
                    # Strict actor attribution: use explicit lastModifiedBy.user only;
                    # never fabricate an actor from file owners when absent.
                    actor_email = (
                        mod_user.get("email")
                        or mod_user.get("userPrincipalName")
                        or None
                    )
                    actor_id = str(mod_user.get("id") or "").strip() or None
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
                        "actor_id": actor_id,
                        "actor_display_name": mod_user.get("displayName") if actor_id else None,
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
        self._set_delta_resynced(effective_drive_id, reset_attempted)
        return changes, next_delta_link

    def download_file(self, file_id: str, drive_id: Optional[str] = None) -> Tuple[io.BytesIO, str]:
        """Download document content into memory from OneDrive using Microsoft Graph API.

        Accepts either namespaced ID (onedrive_...) or raw Graph item ID.
        Returns (BytesIO, content_type).
        """
        effective_drive_id = self._require_configured_drive(drive_id)
        base_drive_url = self._drive_base_url(effective_drive_id, explicit_drive_id=drive_id)

        raw_id = file_id.removeprefix("onedrive_") if file_id.startswith("onedrive_") else file_id
        download_url = f"{base_drive_url}/items/{raw_id}/content"

        try:
            response = self._graph_get(download_url, stream=True, accept_json=False)
            if response.status_code == 404:
                raise ValueError(
                    "The requested OneDrive item is not downloadable or was not found (HTTP 404)."
                )
            if response.status_code in {400, 406}:
                raise ValueError(
                    f"The requested OneDrive item does not support content download (HTTP {response.status_code})."
                )

            response.raise_for_status()

            content_type = response.headers.get("Content-Type", "application/octet-stream")
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > MAX_DOWNLOAD_BYTES:
                raise ValueError("The requested file exceeds the 10 MiB download limit.")

            buffer = io.BytesIO()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if buffer.tell() + len(chunk) > MAX_DOWNLOAD_BYTES:
                    buffer.close()
                    raise ValueError("The requested file exceeds the 10 MiB download limit.")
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
        base_drive_url = self._drive_base_url(effective_drive_id, explicit_drive_id=drive_id)

        raw_id = file_id.removeprefix("onedrive_") if file_id.startswith("onedrive_") else file_id
        url = f"{base_drive_url}/items/{raw_id}/permissions"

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
