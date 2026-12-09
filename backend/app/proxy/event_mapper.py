import uuid
from pathlib import PurePosixPath
from typing import Dict, Any, Optional
from app.models.cloud_activity import CollectionMethod, EventOrigin
from app.models.event import EventModel, ActionEnum
from app.services.token_validator import IdentityValidationStatus, SaaSTokenValidator
from urllib.parse import parse_qsl, unquote, urlencode, urlparse
from urllib.parse import urlsplit, urlunsplit
import logging
import hashlib
import re

logger = logging.getLogger(__name__)

class EventMapper:
    """Maps intercepted HTTP requests to standardized EventModel."""

    SENSITIVE_HEADERS = ['authorization', 'cookie', 'set-cookie', 'x-api-key']

    # Query parameters whose values must never be persisted in event metadata
    SENSITIVE_QUERY_PARAMS = frozenset({
        "access_token",
        "authkey",
        "sig",
        "key",
        "code",
        "resourcekey",
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "signature",
        "tempauth",
    })

    _SENSITIVE_NAME_EXACT = frozenset({
        "auth", "authcode", "code", "key", "sig", "token", "secret",
        "password", "passwd", "credential", "cookie", "session",
    })
    _SENSITIVE_NAME_MARKERS = (
        "authorization", "proxyauthorization", "authentication", "xauth", "authtoken",
        "accesstoken",
        "refreshtoken", "token", "apikey", "accesskey", "secret",
        "password", "passwd", "credential", "signature", "cookie",
        "session", "privatekey", "securitytoken", "resourcekey", "tempauth",
        "authkey", "authcode",
    )

    # Dedicated Google Drive / Workspace file hosts
    GOOGLE_DRIVE_DEDICATED_HOSTS = frozenset({
        "drive.google.com",
        "drive.usercontent.google.com",
        "docs.google.com",
        "sheets.google.com",
        "slides.google.com",
        "drive.googleapis.com",
    })

    # Shared Google API gateway hosts that carry Drive API traffic ONLY on Drive paths
    GOOGLE_DRIVE_GATEWAY_HOSTS = frozenset({
        "www.googleapis.com",
        "googleapis.com",
        "content.googleapis.com",
    })

    # Path prefixes that indicate genuine Google Drive API requests on shared gateway hosts
    GOOGLE_DRIVE_API_PATH_PREFIXES = (
        "/drive/",
        "/upload/drive/",
        "/batch/drive/",
        "/files",
    )

    # Explicit browser/background sync & UI avatar paths that must never be classified as cloud file activity
    EXCLUDED_BACKGROUND_PATH_PREFIXES = (
        "/chrome-sync",
        "/safebrowsing",
        "/service/update",
        "/complete/",
        "/async/",
        "/generate_204",
        "/_layouts/15/userphoto.aspx",
        "/_layouts/userphoto.aspx",
    )

    # Path markers that indicate OneDrive/SharePoint file operations on graph.microsoft.com
    ONEDRIVE_GRAPH_PATH_MARKERS = (
        "/drive",
        "/drives/",
        "/sites/",
        "/shares/",
        "/items/",
    )

    # Dedicated Slack application & API hosts
    SLACK_HOSTS = frozenset({
        "slack.com",
        "app.slack.com",
        "api.slack.com",
        "files.slack.com",
    })

    # Path prefixes that indicate genuine Jira endpoints on *.atlassian.net
    JIRA_PATH_PREFIXES = (
        "/rest/api/",
        "/browse/",
        "/jira/",
        "/secure/",
        "/plugins/servlet/",
    )

    @classmethod
    def sanitize_headers(cls, headers: Dict[str, str]) -> Dict[str, str]:
        """Redact common credential header names independent of case/separators."""
        sanitized = {}
        for k, v in headers.items():
            if cls._is_sensitive_name(k):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = v
        return sanitized

    @classmethod
    def _is_sensitive_name(cls, name: str) -> bool:
        normalized = re.sub(r"[^a-z0-9]", "", str(name).casefold())
        if normalized in cls._SENSITIVE_NAME_EXACT:
            return True
        return any(marker in normalized for marker in cls._SENSITIVE_NAME_MARKERS)

    @classmethod
    def identify_saas(cls, host: str, path: Optional[str] = None) -> str:
        """Identify SaaS file platform from host (and optional HTTP path).

        When ``path`` is omitted (e.g. during TLS SNI inspection), matches only
        explicit sanctioned SaaS file/API hosts — never wildcard ``*.google.com``
        or ``*.googleapis.com`` background/Chrome Sync domains.
        When ``path`` is provided (HTTP request/response inspection), also verifies
        that shared API gateways (``www.googleapis.com``, ``graph.microsoft.com``)
        target actual file/drive endpoints rather than unrelated services.
        """
        if not host or not isinstance(host, str):
            return "unknown_saas"

        clean_host = host.strip().lower()
        if ":" in clean_host:
            # Strip port if present
            clean_host = clean_host.split(":", 1)[0]

        clean_path = (path or "").strip().lower().split("?", 1)[0]
        if clean_path and any(clean_path.startswith(prefix) for prefix in cls.EXCLUDED_BACKGROUND_PATH_PREFIXES):
            return "unknown_saas"

        # 1. Dedicated Google Drive / Docs / Sheets / Slides hosts
        if clean_host in cls.GOOGLE_DRIVE_DEDICATED_HOSTS:
            return "google_drive"

        # 2. Shared Google API gateway hosts (require Drive API path when path is known)
        if clean_host in cls.GOOGLE_DRIVE_GATEWAY_HOSTS:
            if not clean_path:
                return "google_drive"
            if any(clean_path.startswith(prefix) for prefix in cls.GOOGLE_DRIVE_API_PATH_PREFIXES):
                return "google_drive"
            return "unknown_saas"

        # 3. Microsoft Graph / OneDrive / SharePoint matching
        if clean_host == "graph.microsoft.com":
            if not clean_path:
                return "onedrive"
            if "/sites/" in clean_path:
                return "sharepoint"
            if any(marker in clean_path for marker in cls.ONEDRIVE_GRAPH_PATH_MARKERS):
                return "onedrive"
            return "unknown_saas"

        if clean_host in {"onedrive.live.com", "api.onedrive.com"} or clean_host.endswith("-my.sharepoint.com"):
            return "onedrive"

        if clean_host == "sharepoint.com" or clean_host.endswith(".sharepoint.com"):
            return "sharepoint"

        # 4. Slack workspace / API / file hosts
        if clean_host in cls.SLACK_HOSTS or clean_host.endswith(".slack.com"):
            return "slack"

        # 5. Jira Cloud hosts (*.atlassian.net Jira paths & api.atlassian.com/ex/jira/)
        if clean_host == "api.atlassian.com":
            if not clean_path or clean_path.startswith("/ex/jira/"):
                return "jira"
            return "unknown_saas"

        if clean_host.endswith(".atlassian.net") and len(clean_host) > len(".atlassian.net"):
            if not clean_path:
                return "jira"
            if any(clean_path.startswith(prefix) for prefix in cls.JIRA_PATH_PREFIXES):
                return "jira"
            return "unknown_saas"

        return "unknown_saas"

    @classmethod
    def map_action(cls, method: str, path: str, query: str, saas: str) -> ActionEnum:
        """Attempts to map HTTP method and path/query to a standardized action."""
        method = method.upper()
        path_query = (path + "?" + query).lower()
        
        # Simple heuristic mapping
        if method == "GET":
            if (
                "download" in path_query
                or "alt=media" in path_query
                or "/content" in path_query
                or (saas == "google_drive" and "/export" in path_query and "format=" in path_query)
                or (saas == "slack" and "/files-pri/" in path_query)
                or (saas == "jira" and "/secure/attachment/" in path_query)
            ):
                return ActionEnum.DOWNLOAD
            if saas == "google_drive" and (
                re.search(r"/(?:file|document|spreadsheets|presentation)/d/[a-z0-9_-]{10,128}(?:/(?:view|preview|edit))?(?:$|\?)", path_query)
                or "/open?" in path_query
            ):
                return ActionEnum.VIEW
            return ActionEnum.ACCESS
        elif method == "POST":
            if (
                "permissions" in path_query
                or "acl" in path_query
                or "share" in path_query
                or "invite" in path_query
                or (saas == "slack" and "files.sharedpublicurl" in path_query)
            ):
                return ActionEnum.PERMISSION_CHANGE
            if (
                "upload" in path_query
                or "createuploadsession" in path_query
                or (saas == "jira" and "/attachments" in path_query)
            ):
                return ActionEnum.UPLOAD
            if saas == "slack" and "files.delete" in path_query:
                return ActionEnum.DELETE
            return ActionEnum.MODIFY
        elif method in ["PUT", "PATCH"]:
            if "permissions" in path_query or "acl" in path_query:
                return ActionEnum.PERMISSION_CHANGE
            if "upload" in path_query or "/content" in path_query:
                return ActionEnum.UPLOAD
            return ActionEnum.MODIFY
        elif method == "DELETE":
            return ActionEnum.DELETE
            
        return ActionEnum.ACCESS

    @classmethod
    def sanitize_query(cls, query: str, *, _nested: bool = False) -> str:
        """Redact sensitive query parameters and strip personal account slugs from SourceUrl."""
        if not query or not isinstance(query, str):
            return ""
        sanitized_pairs = []
        for k, v in parse_qsl(query, keep_blank_values=True):
            lower_k = k.casefold()
            if (
                cls._is_sensitive_name(k)
                or lower_k in cls.SENSITIVE_QUERY_PARAMS
                or "resourcekey" in re.sub(r"[^a-z0-9]", "", lower_k)
            ):
                sanitized_pairs.append((k, "[REDACTED]"))
            elif lower_k == "sourceurl" and not _nested:
                decoded = unquote(v)
                parsed = urlsplit(decoded)
                safe_path = re.sub(r"(?i)/personal/[^/]+/", "/personal/[REDACTED]/", parsed.path)
                safe_query = cls.sanitize_query(parsed.query, _nested=True) if parsed.query else ""
                cleaned = urlunsplit((parsed.scheme, parsed.netloc, safe_path, safe_query, parsed.fragment))
                sanitized_pairs.append((k, cleaned))
            else:
                sanitized_pairs.append((k, v))
        return urlencode(sanitized_pairs)

    @classmethod
    def extract_resource_info(cls, path: str, saas: str, query: str = "") -> Optional[str]:
        """Extract canonical resource ID from path or query if available."""
        if saas == "google_drive":
            # Typical Drive API path: /drive/v3/files/1A2B3C...
            match = re.search(r'/files/([a-zA-Z0-9_-]+)', path)
            if match:
                return match.group(1)
            # Browser Drive/Docs/Sheets/Slides URLs: /file/d/<id>, /document/d/<id>, /spreadsheets/d/<id>
            d_match = re.search(r'/d/([a-zA-Z0-9_-]{10,128})(?:/|$)', path)
            if d_match:
                return d_match.group(1)
            # Browser download/open query: /uc?id=<id>&export=download or /open?id=<id>
            if query:
                for k, v in parse_qsl(query, keep_blank_values=False):
                    if k.lower() == "id" and re.fullmatch(r'[a-zA-Z0-9_-]{10,128}', v.strip()):
                        return v.strip()
        elif saas in {"onedrive", "sharepoint"}:
            # Microsoft Graph API item path: /v1.0/drives/{drive-id}/items/{item-id}...
            match = re.search(r'/items/([a-zA-Z0-9!_-]+)', path)
            if match:
                return match.group(1)
            # SharePoint REST / query identifier (e.g. sourcedoc={uuid}, UniqueId={uuid})
            if query:
                sp_match = re.search(r'(?:sourcedoc|uniqueid)=(?:\{|%7B)?([a-zA-Z0-9_-]{8,64})(?:\}|%7D)?', query, re.IGNORECASE)
                if sp_match:
                    return sp_match.group(1)
                for k, v in parse_qsl(query, keep_blank_values=False):
                    if k.lower() == "resid" and re.fullmatch(r'[a-zA-Z0-9!_-]{6,128}', v.strip()):
                        return v.strip()
            # SharePoint / Graph path-addressed file (/root:/Folder/File.xlsx:/content)
            path_match = re.search(r'/root:/([^:]+?)(?::/|$)', path)
            if path_match:
                return path_match.group(1).strip("/")
        elif saas == "slack":
            # Slack file IDs (F...) or channel IDs (C.../G...) in path or query
            file_match = re.search(r'/(?:files|files-pri)/[A-Z0-9-]+-(F[A-Z0-9]{8,})', path)
            if file_match:
                return file_match.group(1)
            direct_file = re.search(r'/files/(F[A-Z0-9]{8,})(?:/|$)', path)
            if direct_file:
                return direct_file.group(1)
            if query:
                for k, v in parse_qsl(query, keep_blank_values=False):
                    if k.lower() in {"file", "channel"} and re.fullmatch(r'[A-Z0-9]{8,32}', v.strip()):
                        return v.strip()
        elif saas == "jira":
            # Jira issue key (/browse/SEC-42 or /rest/api/2/issue/SEC-42) or attachment ID
            issue_match = re.search(r'/(?:browse|issue)/([A-Z][A-Z0-9_]+-\d+)(?:/|$)', path)
            if issue_match:
                return issue_match.group(1)
            att_match = re.search(r'/secure/attachment/(\d+)(?:/|$)', path)
            if att_match:
                return f"attachment_{att_match.group(1)}"
        return None

    @classmethod
    def extract_resource_name(cls, path: str, saas: str, query: str = "") -> Optional[str]:
        """Extract a safe, non-PII filename from browser download URLs."""
        if saas in {"onedrive", "sharepoint"}:
            if query:
                for k, v in parse_qsl(query, keep_blank_values=False):
                    if k.lower() == "sourceurl" and v:
                        decoded = unquote(v).strip()
                        # Take only the basename; never expose /personal/<account_slug>/ segments
                        basename = PurePosixPath(decoded.replace("\\", "/")).name.strip()
                        if basename and basename not in {".", ".."} and "/" not in basename:
                            return basename[:256]
            path_match = re.search(r'/root:/([^:]+?)(?::/|$)', path)
            if path_match:
                decoded = unquote(path_match.group(1)).strip()
                basename = PurePosixPath(decoded.replace("\\", "/")).name.strip()
                if basename and basename not in {".", ".."}:
                    return basename[:256]
        elif saas == "slack":
            # Slack private file download URL: /files-pri/T123-F123/download/<filename>
            pri_match = re.search(r'/files-pri/[^/]+/(?:download/)?([^/?#]+)$', path)
            if pri_match:
                decoded = unquote(pri_match.group(1)).strip()
                basename = PurePosixPath(decoded.replace("\\", "/")).name.strip()
                if basename and basename not in {".", ".."}:
                    return basename[:256]
        elif saas == "jira":
            # Jira attachment download URL: /secure/attachment/<id>/<filename>
            att_match = re.search(r'/secure/attachment/\d+/([^/?#]+)$', path)
            if att_match:
                decoded = unquote(att_match.group(1)).strip()
                basename = PurePosixPath(decoded.replace("\\", "/")).name.strip()
                if basename and basename not in {".", ".."}:
                    return basename[:256]
        return None

    @classmethod
    def get_identity_from_headers(cls, headers: Dict[str, str]) -> Optional[str]:
        """Hash the authorization token to use as a session fallback identity."""
        for k, v in headers.items():
            if k.lower() == 'authorization' and v.lower().startswith('bearer '):
                token = v[7:].strip()
                # Hash the token so we don't expose it
                return "session_" + hashlib.sha256(token.encode()).hexdigest()[:12]
        return None

    @classmethod
    def create_event_from_request(
        cls, 
        method: str, 
        url: str, 
        headers: Dict[str, str],
        client_ip: str = "unknown",
        status_code: int = 0,
        content_type: str = "",
        request_size: int = 0,
        response_size: int = 0
    ) -> EventModel:
        """Converts HTTP metadata to a standardized event."""
        parsed_url = urlparse(url)
        host = parsed_url.hostname or ""
        path = parsed_url.path
        
        saas = cls.identify_saas(host, path)
        action = cls.map_action(method, path, parsed_url.query, saas)
        resource_id = cls.extract_resource_info(path, saas, parsed_url.query)
        resource_name = cls.extract_resource_name(path, saas, parsed_url.query)
        
        event_id = str(uuid.uuid4())
        session_id = cls.get_identity_from_headers(headers)
        validation = SaaSTokenValidator.validate_request_identity(headers, saas, event_id=event_id)
        if validation.session_id:
            session_id = validation.session_id
        
        user_id = validation.user_id if validation.status == IdentityValidationStatus.VERIFIED else None
        
        metadata = {
            "http_method": method,
            "host": host,
            "path": path,
            "query": cls.sanitize_query(parsed_url.query),
            "status_code": status_code,
            "content_type": content_type,
            "request_size": request_size,
            "response_size": response_size,
            "headers": cls.sanitize_headers(headers),
            "identity_status": validation.status.value,
            "identity_reason": validation.reason,
            "identity_verified": validation.status == IdentityValidationStatus.VERIFIED,
            "identity_claims": validation.claims_summary,
            "identity_proof": validation.evidence_proof,
            "collection_method": CollectionMethod.PROXY_OBSERVED_ACTION.value,
            "event_origin": EventOrigin.PROXY_OBSERVED_ACTION.value,
        }
        
        device_info = {
            "ip_address": client_ip
        }
        
        event_type = "saas.activity"
        if saas == "google_drive":
            if action == ActionEnum.DOWNLOAD:
                event_type = "google_drive.file_downloaded"
            elif action == ActionEnum.VIEW:
                event_type = "google_drive.file_viewed"

        return EventModel(
            event_id=event_id,
            event_type=event_type,
            user_id=user_id,
            session_id=session_id,
            saas_app=saas,
            action=action,
            resource_id=resource_id,
            resource_name=resource_name,
            device_info=device_info,
            metadata=metadata
        )
