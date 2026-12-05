"""SaaS proxy event-mapping tests (no network interception)."""

import pytest

from app.models.event import ActionEnum
from app.proxy.event_mapper import EventMapper


def test_identify_saas_google_drive():
    """Verify genuine Google Drive & Workspace file host identification."""
    assert EventMapper.identify_saas("www.googleapis.com") == "google_drive"
    assert EventMapper.identify_saas("www.googleapis.com", "/drive/v3/files/123") == "google_drive"
    assert EventMapper.identify_saas("www.googleapis.com", "/upload/drive/v3/files") == "google_drive"
    assert EventMapper.identify_saas("drive.google.com") == "google_drive"
    assert EventMapper.identify_saas("docs.google.com") == "google_drive"
    assert EventMapper.identify_saas("sheets.google.com") == "google_drive"
    assert EventMapper.identify_saas("slides.google.com") == "google_drive"
    assert EventMapper.identify_saas("drive.googleapis.com") == "google_drive"
    assert EventMapper.identify_saas("content.googleapis.com", "/drive/v3/files") == "google_drive"
    assert EventMapper.identify_saas("googleapis.com") == "google_drive"


def test_identify_saas_excludes_chrome_sync_and_non_drive_google_hosts():
    """Regression: Chrome Sync and non-Drive Google/Microsoft background traffic must not map to cloud drives."""
    # Exact observed false positive: Chrome Sync
    assert EventMapper.identify_saas("clients4.google.com") == "unknown_saas"
    assert EventMapper.identify_saas("clients4.google.com", "/chrome-sync/command/") == "unknown_saas"
    # Other Chrome / Google background & non-Drive domains
    for non_drive_host in (
        "clients2.google.com",
        "clients6.google.com",
        "google.com",
        "www.google.com",
        "accounts.google.com",
        "mail.google.com",
        "play.google.com",
        "safebrowsing.googleapis.com",
        "update.googleapis.com",
        "fonts.googleapis.com",
        "chromesync.googleapis.com",
        "optimizationguide-pa.googleapis.com",
    ):
        assert EventMapper.identify_saas(non_drive_host) == "unknown_saas", non_drive_host

    # Non-Drive paths on shared Google API gateway
    assert EventMapper.identify_saas("www.googleapis.com", "/oauth2/v3/userinfo") == "unknown_saas"
    assert EventMapper.identify_saas("www.googleapis.com", "/youtube/v3/videos") == "unknown_saas"
    assert EventMapper.identify_saas("www.googleapis.com", "/chrome-sync/command/") == "unknown_saas"

    # Non-OneDrive paths on shared Microsoft Graph gateway
    assert EventMapper.identify_saas("graph.microsoft.com", "/v1.0/me/messages") == "unknown_saas"
    assert EventMapper.identify_saas("graph.microsoft.com", "/v1.0/me/calendar/events") == "unknown_saas"
    # Genuine OneDrive / SharePoint Graph paths remain matched & distinguished
    assert EventMapper.identify_saas("graph.microsoft.com", "/v1.0/me/drive/items/abc") == "onedrive"
    assert EventMapper.identify_saas("graph.microsoft.com", "/v1.0/drives/d1/items/abc/content") == "onedrive"
    assert EventMapper.identify_saas("graph.microsoft.com", "/v1.0/sites/s1/drives") == "sharepoint"


def test_identify_saas_microsoft_graph():
    """Verify graph.microsoft.com identification."""
    assert EventMapper.identify_saas("graph.microsoft.com") == "onedrive"


def test_identify_saas_sharepoint_root():
    """Verify SharePoint root domain identification."""
    assert EventMapper.identify_saas("sharepoint.com") == "sharepoint"


def test_identify_saas_sharepoint_subdomains():
    """Verify valid SharePoint vs OneDrive-for-Business (-my) subdomain identification."""
    assert EventMapper.identify_saas("company.sharepoint.com") == "sharepoint"
    assert EventMapper.identify_saas("corp-my.sharepoint.com") == "onedrive"
    assert EventMapper.identify_saas("apac.sales.sharepoint.com") == "sharepoint"


def test_identify_saas_uppercase_handling():
    """Verify case-insensitive hostname normalization."""
    assert EventMapper.identify_saas("GRAPH.MICROSOFT.COM") == "onedrive"
    assert EventMapper.identify_saas("COMPANY.SHAREPOINT.COM") == "sharepoint"
    assert EventMapper.identify_saas("DRIVE.GOOGLE.COM") == "google_drive"


def test_identify_saas_hostname_with_port():
    """Verify port stripping during host identification."""
    assert EventMapper.identify_saas("graph.microsoft.com:443") == "onedrive"
    assert EventMapper.identify_saas("company.sharepoint.com:8443") == "sharepoint"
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

    assert event.saas_app == "sharepoint"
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


@pytest.mark.asyncio
async def test_proxy_ignores_chrome_sync_and_records_genuine_google_drive():
    """End-to-end proxy regression: clients4.google.com /chrome-sync/command/ is ignored; Drive API is recorded."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock
    from app.proxy.monitor import APIMonitorProxy

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    # 1. SNI check bypasses clients4.google.com before TLS decryption
    chrome_sni = SimpleNamespace(
        client_hello=SimpleNamespace(sni="clients4.google.com"),
        context=SimpleNamespace(
            client=SimpleNamespace(sni="clients4.google.com"),
            server=SimpleNamespace(address=("142.250.190.14", 443)),
        ),
        ignore_connection=False,
    )
    proxy.tls_clienthello(chrome_sni)
    assert chrome_sni.ignore_connection is True

    # 2. HTTP request/response hooks ignore clients4.google.com POST /chrome-sync/command/
    chrome_flow = MagicMock()
    chrome_flow.request = MagicMock(
        method="POST",
        url="https://clients4.google.com/chrome-sync/command/",
        host="clients4.google.com",
        pretty_host="clients4.google.com",
        path="/chrome-sync/command/",
        headers={},
        content=b"sync-payload",
    )
    chrome_flow.response = MagicMock(status_code=200, headers={"Content-Type": "application/octet-stream"}, content=b"ok")
    chrome_flow.client_conn = MagicMock(peername=("127.0.0.1", 55000))
    chrome_flow.metadata = {}

    await proxy.request(chrome_flow)
    await proxy.response(chrome_flow)
    proxy.send_event.assert_not_awaited()

    # 3. Genuine Google Drive operation IS recorded, preserving unverified user_id=None and null/parsed resource
    drive_flow = MagicMock()
    drive_flow.request = MagicMock(
        method="POST",
        url="https://www.googleapis.com/drive/v3/files/1AbC_doc99/permissions",
        host="www.googleapis.com",
        pretty_host="www.googleapis.com",
        path="/drive/v3/files/1AbC_doc99/permissions",
        headers={"Content-Type": "application/json"},
        content=b"{}",
    )
    drive_flow.response = MagicMock(status_code=200, headers={"Content-Type": "application/json"}, content=b"{}")
    drive_flow.client_conn = MagicMock(peername=("127.0.0.1", 55001))
    drive_flow.metadata = {}

    await proxy.response(drive_flow)
    assert proxy.send_event.await_count == 1
    sent = proxy.send_event.call_args.args[0]
    assert sent["saas_app"] == "google_drive"
    assert sent["action"] == "PERMISSION_CHANGE"
    assert sent["resource_id"] == "1AbC_doc99"
    assert sent["user_id"] is None
    assert sent["metadata"]["identity_verified"] is False


@pytest.mark.asyncio
async def test_proxy_excludes_www_google_search_and_chrome_background_requests():
    """Regression: www.google.com Search/New-Tab/autocomplete and Google telemetry hosts are never google_drive."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock
    from app.proxy.monitor import APIMonitorProxy

    # 1. Exact observed www.google.com paths and Google browser telemetry domains
    for host, path in (
        ("www.google.com", "/complete/s"),
        ("www.google.com", "/async/newtab_ogb"),
        ("www.google.com", "/async/ddljson"),
        ("www.google.com", "/search"),
        ("www.google.com", "/"),
        ("content-autofill.googleapis.com", "/v1/forms:vote"),
        ("clientservices.googleapis.com", "/uma/v2"),
        ("oauthaccountmanager.googleapis.com", "/v1/issuetoken"),
        ("safebrowsing.google.com", "/safebrowsing/clientreport/crx-telemetry"),
    ):
        assert EventMapper.identify_saas(host) == "unknown_saas", host
        assert EventMapper.identify_saas(host, path) == "unknown_saas", (host, path)

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    # 2. SNI check bypasses www.google.com before TLS decryption
    google_sni = SimpleNamespace(
        client_hello=SimpleNamespace(sni="www.google.com"),
        context=SimpleNamespace(
            client=SimpleNamespace(sni="www.google.com"),
            server=SimpleNamespace(address=("142.250.190.68", 443)),
        ),
        ignore_connection=False,
    )
    proxy.tls_clienthello(google_sni)
    assert google_sni.ignore_connection is True

    # 3. HTTP GET www.google.com/complete/s emits zero events
    search_flow = MagicMock()
    search_flow.request = MagicMock(
        method="GET",
        url="https://www.google.com/complete/s?q=test",
        host="www.google.com",
        pretty_host="www.google.com",
        path="/complete/s?q=test",
        headers={},
        content=b"",
    )
    search_flow.response = MagicMock(status_code=200, headers={"Content-Type": "application/json"}, content=b"[]")
    search_flow.client_conn = MagicMock(peername=("127.0.0.1", 55002))
    search_flow.metadata = {}

    await proxy.request(search_flow)
    await proxy.response(search_flow)
    proxy.send_event.assert_not_awaited()

    # 4. Genuine Google Drive access remains detectable (preserving user_id=None when unverified)
    drive_access = MagicMock()
    drive_access.request = MagicMock(
        method="GET",
        url="https://www.googleapis.com/drive/v3/files/1RealDriveFile?alt=media",
        host="www.googleapis.com",
        pretty_host="www.googleapis.com",
        path="/drive/v3/files/1RealDriveFile?alt=media",
        headers={},
        content=b"",
    )
    drive_access.response = MagicMock(status_code=200, headers={"Content-Type": "application/pdf"}, content=b"%PDF-1.4")
    drive_access.client_conn = MagicMock(peername=("127.0.0.1", 55003))
    drive_access.metadata = {}

    await proxy.response(drive_access)
    assert proxy.send_event.await_count == 1
    sent = proxy.send_event.call_args.args[0]
    assert sent["saas_app"] == "google_drive"
    assert sent["action"] == "DOWNLOAD"
    assert sent["resource_id"] == "1RealDriveFile"
    assert sent["user_id"] is None


@pytest.mark.asyncio
async def test_proxy_excludes_onedrive_userphoto_and_captures_real_onedrive_files():
    """Regression: OneDrive /_layouts/15/userphoto.aspx is ignored; real OneDrive file ops remain captured."""
    from unittest.mock import AsyncMock, MagicMock
    from app.proxy.monitor import APIMonitorProxy

    # 1. Profile photo endpoints on OneDrive & SharePoint must be excluded
    assert EventMapper.identify_saas("onedrive.live.com", "/_layouts/15/userphoto.aspx") == "unknown_saas"
    assert EventMapper.identify_saas("onedrive.live.com", "/_layouts/15/userphoto.aspx?size=S") == "unknown_saas"
    assert EventMapper.identify_saas("corp.sharepoint.com", "/_layouts/15/userphoto.aspx?accountname=a@b.com") == "unknown_saas"

    # 2. Genuine OneDrive / SharePoint file operations remain classified accurately
    assert EventMapper.identify_saas("onedrive.live.com", "/download?resid=ABC123") == "onedrive"
    assert EventMapper.identify_saas("graph.microsoft.com", "/v1.0/me/drive/items/item_1/content") == "onedrive"
    assert EventMapper.identify_saas("graph.microsoft.com", "/v1.0/me/drive/items/item_1/createUploadSession") == "onedrive"
    assert EventMapper.identify_saas("corp.sharepoint.com", "/_layouts/15/download.aspx?SourceUrl=/doc.pdf") == "sharepoint"

    proxy = APIMonitorProxy()
    proxy.send_event = AsyncMock()

    # 3. Profile photo HTTP flow emits zero events
    photo_flow = MagicMock()
    photo_flow.request = MagicMock(
        method="GET",
        url="https://onedrive.live.com/_layouts/15/userphoto.aspx?size=S",
        host="onedrive.live.com",
        pretty_host="onedrive.live.com",
        path="/_layouts/15/userphoto.aspx?size=S",
        headers={},
        content=b"",
    )
    photo_flow.response = MagicMock(status_code=404, headers={"Content-Type": "text/html"}, content=b"")
    photo_flow.client_conn = MagicMock(peername=("127.0.0.1", 55010))
    photo_flow.metadata = {}

    await proxy.request(photo_flow)
    await proxy.response(photo_flow)
    proxy.send_event.assert_not_awaited()

    # 4. Real OneDrive file DOWNLOAD, UPLOAD, MODIFY, ACCESS remain captured
    for method, url, path, expected_action in (
        ("GET", "https://graph.microsoft.com/v1.0/me/drive/items/od_doc1/content", "/v1.0/me/drive/items/od_doc1/content", "DOWNLOAD"),
        ("POST", "https://graph.microsoft.com/v1.0/me/drive/items/od_doc1/createUploadSession", "/v1.0/me/drive/items/od_doc1/createUploadSession", "UPLOAD"),
        ("PATCH", "https://graph.microsoft.com/v1.0/me/drive/items/od_doc1", "/v1.0/me/drive/items/od_doc1", "MODIFY"),
        ("GET", "https://graph.microsoft.com/v1.0/me/drive/items/od_doc1", "/v1.0/me/drive/items/od_doc1", "ACCESS"),
    ):
        proxy.send_event.reset_mock()
        file_flow = MagicMock()
        file_flow.request = MagicMock(
            method=method,
            url=url,
            host="graph.microsoft.com",
            pretty_host="graph.microsoft.com",
            path=path,
            headers={},
            content=b"",
        )
        file_flow.response = MagicMock(status_code=200, headers={"Content-Type": "application/json"}, content=b"{}")
        file_flow.client_conn = MagicMock(peername=("127.0.0.1", 55011))
        file_flow.metadata = {}

        await proxy.response(file_flow)
        assert proxy.send_event.await_count == 1
        sent = proxy.send_event.call_args.args[0]
        assert sent["saas_app"] == "onedrive"
        assert sent["action"] == expected_action
        assert sent["resource_id"] == "od_doc1"


def test_onedrive_sourceurl_extraction_sanitization_and_cookie_unverified():
    """OneDrive download.aspx SourceUrl extracts safe filename, scrubs secrets/account slug, and keeps cookie auth unverified."""
    url = (
        "https://onedrive.live.com/personal/alice_example_com/_layouts/15/download.aspx"
        "?SourceUrl=%2Fpersonal%2Falice_example_com%2FDocuments%2FQ4_Report.pdf"
        "&authkey=secretAuthVal&sig=secretSigVal&access_token=secretTokVal"
    )
    event = EventMapper.create_event_from_request(
        method="GET",
        url=url,
        headers={"Cookie": "FedAuth=super_secret_cookie_value", "Accept": "text/html"},
        client_ip="127.0.0.1",
        status_code=200,
        content_type="application/pdf",
        response_size=1151898,
    )
    dumped = str(event.model_dump())

    assert event.saas_app == "onedrive"
    assert event.action == ActionEnum.DOWNLOAD
    assert event.resource_name == "Q4_Report.pdf"
    assert event.resource_id is None
    assert event.user_id is None
    assert event.metadata["identity_status"] == "MISSING"
    assert event.metadata["identity_verified"] is False
    assert event.metadata["headers"]["Cookie"] == "[REDACTED]"
    assert "super_secret_cookie_value" not in dumped
    assert "secretAuthVal" not in dumped
    assert "secretSigVal" not in dumped
    assert "secretTokVal" not in dumped
    assert "alice_example_com" not in event.metadata["query"]


def test_google_drive_browser_url_extraction_and_query_sanitization():
    """Google Drive browser URLs extract file IDs and redact sensitive query parameters."""
    assert (
        EventMapper.extract_resource_info("/file/d/1AbCdEfGhIjKlMnOp/view", "google_drive")
        == "1AbCdEfGhIjKlMnOp"
    )
    assert (
        EventMapper.extract_resource_info("/document/d/2XyZaBcDeFgHiJkLm/edit", "google_drive")
        == "2XyZaBcDeFgHiJkLm"
    )
    assert (
        EventMapper.extract_resource_info("/uc", "google_drive", "id=3QrStUvWxYz012345&export=download")
        == "3QrStUvWxYz012345"
    )

    event = EventMapper.create_event_from_request(
        method="GET",
        url=(
            "https://drive.google.com/uc?id=3QrStUvWxYz012345&export=download"
            "&access_token=gtok999&resourcekey=rk888&key=gk777&code=gc666"
        ),
        headers={"Cookie": "SID=google_cookie_secret"},
        status_code=200,
    )
    assert event.saas_app == "google_drive"
    assert event.action == ActionEnum.DOWNLOAD
    assert event.resource_id == "3QrStUvWxYz012345"
    assert event.user_id is None
    assert event.metadata["identity_verified"] is False
    for leaked in ("gtok999", "rk888", "gk777", "gc666", "google_cookie_secret"):
        assert leaked not in str(event.model_dump())




