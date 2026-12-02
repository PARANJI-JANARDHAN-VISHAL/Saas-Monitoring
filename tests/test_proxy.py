"""SaaS proxy event-mapping tests (no network interception)."""

from app.models.event import ActionEnum
from app.proxy.event_mapper import EventMapper


def test_identify_saas_google_drive():
    """Verify Google Drive host identification."""
    assert EventMapper.identify_saas("www.googleapis.com") == "google_drive"
    assert EventMapper.identify_saas("api.google.com") == "google_drive"
    assert EventMapper.identify_saas("drive.google.com") == "google_drive"
    assert EventMapper.identify_saas("googleapis.com") == "google_drive"
    assert EventMapper.identify_saas("google.com") == "google_drive"


def test_identify_saas_microsoft_graph():
    """Verify graph.microsoft.com identification."""
    assert EventMapper.identify_saas("graph.microsoft.com") == "onedrive"


def test_identify_saas_sharepoint_root():
    """Verify SharePoint root domain identification."""
    assert EventMapper.identify_saas("sharepoint.com") == "onedrive"


def test_identify_saas_sharepoint_subdomains():
    """Verify valid SharePoint subdomain identification."""
    assert EventMapper.identify_saas("company.sharepoint.com") == "onedrive"
    assert EventMapper.identify_saas("corp-my.sharepoint.com") == "onedrive"
    assert EventMapper.identify_saas("apac.sales.sharepoint.com") == "onedrive"


def test_identify_saas_uppercase_handling():
    """Verify case-insensitive hostname normalization."""
    assert EventMapper.identify_saas("GRAPH.MICROSOFT.COM") == "onedrive"
    assert EventMapper.identify_saas("COMPANY.SHAREPOINT.COM") == "onedrive"
    assert EventMapper.identify_saas("DRIVE.GOOGLE.COM") == "google_drive"


def test_identify_saas_hostname_with_port():
    """Verify port stripping during host identification."""
    assert EventMapper.identify_saas("graph.microsoft.com:443") == "onedrive"
    assert EventMapper.identify_saas("company.sharepoint.com:8443") == "onedrive"
    assert EventMapper.identify_saas("www.googleapis.com:443") == "google_drive"


def test_identify_saas_rejects_lookalike_domains():
    """Verify malicious lookalike and suffix attacks are rejected."""
    assert EventMapper.identify_saas("graph.microsoft.com.attacker.com") == "unknown_saas"
    assert EventMapper.identify_saas("evil-sharepoint.com") == "unknown_saas"
    assert EventMapper.identify_saas("notsharepoint.com") == "unknown_saas"
    assert EventMapper.identify_saas("sharepoint.com.phishing.io") == "unknown_saas"
    assert EventMapper.identify_saas("google.com.attacker.net") == "unknown_saas"
    assert EventMapper.identify_saas("fakegoogleapis.com") == "unknown_saas"


def test_identify_saas_unrecognized_domains():
    """Verify arbitrary or empty domains are classified as unknown_saas."""
    assert EventMapper.identify_saas("example.com") == "unknown_saas"
    assert EventMapper.identify_saas("internal.network.local") == "unknown_saas"
    assert EventMapper.identify_saas("") == "unknown_saas"
    assert EventMapper.identify_saas(None) == "unknown_saas"


def test_map_action():
    assert EventMapper.map_action("GET", "/files/123/download", "", "google_drive") == ActionEnum.DOWNLOAD
    assert EventMapper.map_action("GET", "/files", "", "google_drive") == ActionEnum.ACCESS
    assert EventMapper.map_action("POST", "/upload/drive/v3/files", "", "google_drive") == ActionEnum.UPLOAD
    assert EventMapper.map_action("DELETE", "/files/123", "", "google_drive") == ActionEnum.DELETE
    assert EventMapper.map_action("PATCH", "/files/123/permissions", "", "google_drive") == ActionEnum.PERMISSION_CHANGE
    # Microsoft Graph actions
    assert EventMapper.map_action("GET", "/v1.0/drives/123/items/abc/content", "", "onedrive") == ActionEnum.DOWNLOAD
    assert EventMapper.map_action("POST", "/v1.0/drives/123/items/abc/invite", "", "onedrive") == ActionEnum.PERMISSION_CHANGE
    assert EventMapper.map_action("DELETE", "/v1.0/drives/123/items/abc", "", "onedrive") == ActionEnum.DELETE


def test_sanitize_headers_redacts_credentials():
    headers = {
        "Authorization": "Bearer token123",
        "Cookie": "session=secret",
        "X-Api-Key": "key",
        "Set-Cookie": "a=b",
        "Content-Type": "application/json",
        "Accept": "*/*",
    }
    sanitized = EventMapper.sanitize_headers(headers)
    assert sanitized["Authorization"] == "[REDACTED]"
    assert sanitized["Cookie"] == "[REDACTED]"
    assert sanitized["X-Api-Key"] == "[REDACTED]"
    assert sanitized["Set-Cookie"] == "[REDACTED]"
    assert sanitized["Content-Type"] == "application/json"
    assert sanitized["Accept"] == "*/*"


def test_create_event_from_request_google_drive():
    headers = {"Authorization": "Bearer test-token"}
    event = EventMapper.create_event_from_request(
        method="GET",
        url="https://www.googleapis.com/drive/v3/files/123?alt=media",
        headers=headers,
        client_ip="203.0.113.9",
        status_code=200,
        content_type="application/pdf",
        request_size=0,
        response_size=1024,
    )

    assert event.saas_app == "google_drive"
    assert event.action == ActionEnum.DOWNLOAD
    assert event.resource_id == "123"
    assert event.user_id is None
    assert event.device_id is None
    assert event.session_id.startswith("session_")
    assert event.metadata["status_code"] == 200
    assert event.metadata["response_size"] == 1024
    assert event.metadata["headers"]["Authorization"] == "[REDACTED]"
    assert event.metadata["identity_verified"] is False
    assert "test-token" not in str(event.model_dump())


def test_create_event_from_request_microsoft_onedrive():
    """Verify Microsoft Graph traffic produces properly normalized OneDrive events."""
    headers = {
        "Authorization": "Bearer ms-graph-secret-token",
        "Accept": "application/json",
    }
    event = EventMapper.create_event_from_request(
        method="GET",
        url="https://graph.microsoft.com:443/v1.0/drives/drive-999/items/item_abc123/content",
        headers=headers,
        client_ip="198.51.100.25",
        status_code=200,
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        request_size=0,
        response_size=45000,
    )

    assert event.saas_app == "onedrive"
    assert event.action == ActionEnum.DOWNLOAD
    assert event.resource_id == "item_abc123"
    assert event.user_id is None
    assert event.device_id is None
    assert event.session_id.startswith("session_")
    assert event.metadata["host"] == "graph.microsoft.com"
    assert event.metadata["status_code"] == 200
    assert event.metadata["response_size"] == 45000
    assert event.metadata["headers"]["Authorization"] == "[REDACTED]"
    assert event.metadata["identity_verified"] is False
    assert "ms-graph-secret-token" not in str(event.model_dump())


def test_create_event_from_request_sharepoint_subdomain():
    """Verify SharePoint subdomain traffic produces normalized OneDrive events."""
    headers = {"Authorization": "Bearer sp-token-xyz"}
    event = EventMapper.create_event_from_request(
        method="POST",
        url="https://corp.sharepoint.com/_api/v2.0/drives/d1/items/doc_xyz/invite",
        headers=headers,
        client_ip="198.51.100.40",
        status_code=200,
        content_type="application/json",
        request_size=120,
        response_size=200,
    )

    assert event.saas_app == "onedrive"
    assert event.action == ActionEnum.PERMISSION_CHANGE
    assert event.resource_id == "doc_xyz"
    assert event.user_id is None
    assert event.metadata["headers"]["Authorization"] == "[REDACTED]"


def test_session_identity_is_stable_and_opaque():
    first = EventMapper.get_identity_from_headers({"Authorization": "Bearer abc"})
    second = EventMapper.get_identity_from_headers({"authorization": "bearer abc"})
    third = EventMapper.get_identity_from_headers({"Authorization": "Bearer xyz"})
    assert first == second
    assert first != third
    assert "abc" not in first


def test_selective_sni_interception_and_pfs_verification():
    from types import SimpleNamespace
    from app.proxy.monitor import APIMonitorProxy, is_pfs_cipher

    proxy = APIMonitorProxy(allowed_hosts={"mock.saas.local"})

    # Unapproved personal site -> ignored via SNI before MITM decryption
    personal = SimpleNamespace(
        client_hello=SimpleNamespace(sni="banking.personal.example"),
        context=SimpleNamespace(client=SimpleNamespace(sni="banking.personal.example"), server=SimpleNamespace(address=("93.184.216.34", 443))),
        ignore_connection=False,
    )
    proxy.tls_clienthello(personal)
    assert personal.ignore_connection is True
    assert proxy.sni_bypassed_count == 1

    # Approved SaaS domains & allowlisted mock host -> intercepted
    for saas_host in ("www.googleapis.com", "graph.microsoft.com", "mock.saas.local"):
        saas_hello = SimpleNamespace(
            client_hello=SimpleNamespace(sni=saas_host),
            context=SimpleNamespace(client=SimpleNamespace(sni=saas_host), server=SimpleNamespace(address=("127.0.0.1", 443))),
            ignore_connection=False,
        )
        proxy.tls_clienthello(saas_hello)
        assert saas_hello.ignore_connection is False

    # PFS cipher suite checks (TLS 1.3 + TLS 1.2 ECDHE) vs non-PFS RSA
    assert is_pfs_cipher("TLSv1.3", "TLS_AES_256_GCM_SHA384") is True
    assert is_pfs_cipher("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256") is True
    assert is_pfs_cipher("TLSv1.2", "AES128-GCM-SHA256") is False

    # Capture client & server TLS leg metadata
    c_conn = SimpleNamespace(id="conn-tls-1", tls_version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384")
    s_conn = SimpleNamespace(id="conn-tls-srv-1", tls_version="TLSv1.2", cipher="ECDHE-RSA-AES256-GCM-SHA384")
    ctx = SimpleNamespace(client=c_conn, server=s_conn)
    proxy.tls_established_client(SimpleNamespace(conn=c_conn, context=ctx))
    proxy.tls_established_server(SimpleNamespace(conn=s_conn, context=ctx))
    rec = proxy.tls_telemetry["conn-tls-1"]
    assert rec["client_pfs"] is True
    assert rec["server_pfs"] is True
    assert rec["client_tls_version"] == "TLSv1.3"
    assert rec["server_cipher"] == "ECDHE-RSA-AES256-GCM-SHA384"
