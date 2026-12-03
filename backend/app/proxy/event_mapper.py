import uuid
from typing import Dict, Any, Optional
from app.models.event import EventModel, ActionEnum
from app.services.token_validator import IdentityValidationStatus, SaaSTokenValidator
from urllib.parse import urlparse
import logging
import hashlib
import re

logger = logging.getLogger(__name__)

class EventMapper:
    """Maps intercepted HTTP requests to standardized EventModel."""

    SENSITIVE_HEADERS = ['authorization', 'cookie', 'set-cookie', 'x-api-key']

    @classmethod
    def sanitize_headers(cls, headers: Dict[str, str]) -> Dict[str, str]:
        """Redacts sensitive headers."""
        sanitized = {}
        for k, v in headers.items():
            if k.lower() in cls.SENSITIVE_HEADERS:
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = v
        return sanitized

    @classmethod
    def identify_saas(cls, host: str) -> str:
        """Identifies SaaS platform from host safely without lookalike matching."""
        if not host or not isinstance(host, str):
            return "unknown_saas"

        clean_host = host.strip().lower()
        if ":" in clean_host:
            # Strip port if present
            clean_host = clean_host.split(":", 1)[0]

        # Google Drive matching (Google APIs and Drive domains)
        if (
            clean_host == "googleapis.com"
            or clean_host.endswith(".googleapis.com")
            or clean_host == "google.com"
            or clean_host.endswith(".google.com")
        ):
            return "google_drive"

        # Microsoft Graph / OneDrive / SharePoint matching
        if clean_host == "graph.microsoft.com":
            return "onedrive"
        if clean_host == "sharepoint.com" or clean_host.endswith(".sharepoint.com"):
            return "onedrive"

        return "unknown_saas"

    @classmethod
    def map_action(cls, method: str, path: str, query: str, saas: str) -> ActionEnum:
        """Attempts to map HTTP method and path/query to a standardized action."""
        method = method.upper()
        path_query = (path + "?" + query).lower()
        
        # Simple heuristic mapping
        if method == "GET":
            if "download" in path_query or "alt=media" in path_query or "/content" in path_query:
                return ActionEnum.DOWNLOAD
            return ActionEnum.ACCESS
        elif method == "POST":
            if "permissions" in path_query or "acl" in path_query or "share" in path_query or "invite" in path_query:
                return ActionEnum.PERMISSION_CHANGE
            if "upload" in path_query or "createuploadsession" in path_query:
                return ActionEnum.UPLOAD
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
    def extract_resource_info(cls, path: str, saas: str, query: str = "") -> Optional[str]:
        """Extract resource ID from path or query if available."""
        if saas == "google_drive":
            # Typical Drive API path: /drive/v3/files/1A2B3C...
            match = re.search(r'/files/([a-zA-Z0-9_-]+)', path)
            if match:
                return match.group(1)
        elif saas == "onedrive":
            # Microsoft Graph API item path: /v1.0/drives/{drive-id}/items/{item-id}...
            match = re.search(r'/items/([a-zA-Z0-9!_-]+)', path)
            if match:
                return match.group(1)
            # SharePoint REST / query identifier (e.g. sourcedoc={uuid}, UniqueId={uuid})
            if query:
                sp_match = re.search(r'(?:sourcedoc|uniqueid)=(?:\{|%7B)?([a-zA-Z0-9_-]{8,64})(?:\}|%7D)?', query, re.IGNORECASE)
                if sp_match:
                    return sp_match.group(1)
            # SharePoint / Graph path-addressed file (/root:/Folder/File.xlsx:/content)
            path_match = re.search(r'/root:/([^:]+?)(?::/|$)', path)
            if path_match:
                return path_match.group(1).strip("/")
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
        
        saas = cls.identify_saas(host)
        action = cls.map_action(method, path, parsed_url.query, saas)
        resource_id = cls.extract_resource_info(path, saas, parsed_url.query)
        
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
            "query": parsed_url.query,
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
        }
        
        device_info = {
            "ip_address": client_ip
        }
        
        return EventModel(
            event_id=event_id,
            user_id=user_id,
            session_id=session_id,
            saas_app=saas,
            action=action,
            resource_id=resource_id,
            device_info=device_info,
            metadata=metadata
        )
