"""Regression tests for unified SaaS provider identification, normalization, and Live Activity filters."""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from app.models.event import ActionEnum, EventModel
from app.proxy.event_mapper import EventMapper
from app.services.monitoring import log_event
from app.services.graph_delta_sync import resolve_graph_item_provider
from app.services.providers import (
    get_provider_label,
    get_source_label,
    normalize_provider,
    resolve_microsoft_provider,
)


def test_provider_normalization_and_labels_never_guess():
    """Known aliases normalize cleanly; unknown values stay unknown_saas."""
    assert normalize_provider("google_drive") == "google_drive"
    assert normalize_provider("gdrive") == "google_drive"
    assert normalize_provider("OneDrive") == "onedrive"
    assert normalize_provider("SharePoint") == "sharepoint"
    assert normalize_provider("slack") == "slack"
    assert normalize_provider("atlassian_jira") == "jira"
    assert normalize_provider("endpoint_agent") == "endpoint"
    assert normalize_provider("mystery_cloud_app") == "unknown_saas"
    assert normalize_provider("") == "unknown_saas"
    assert normalize_provider(None) == "unknown_saas"

    assert get_provider_label("google_drive") == "Google Drive"
    assert get_provider_label("onedrive") == "OneDrive"
    assert get_provider_label("sharepoint") == "SharePoint"
    assert get_provider_label("slack") == "Slack"
    assert get_provider_label("jira") == "Jira"
    assert get_provider_label("endpoint") == "Endpoint Agent"
    assert get_provider_label("unknown_saas") == "Unknown"

    assert get_source_label("saas_proxy") == "MITM Proxy"
    assert get_source_label("endpoint_agent") == "Endpoint Agent"
    assert get_source_label("microsoft_graph") == "Microsoft Graph"


def test_microsoft_provider_distinguishes_sharepoint_from_onedrive():
    """SharePoint site libraries and hosts separate cleanly from OneDrive personal/business drives."""
    assert resolve_microsoft_provider(site_id="contoso.sharepoint.com,s1,w1") == "sharepoint"
    assert resolve_microsoft_provider(web_url="https://contoso.sharepoint.com/sites/Finance/Shared%20Documents/Q4.xlsx") == "sharepoint"
    assert resolve_microsoft_provider(web_url="https://contoso-my.sharepoint.com/personal/alice/Documents/notes.docx") == "onedrive"
    assert resolve_microsoft_provider(host="onedrive.live.com", path="/download") == "onedrive"
    assert resolve_microsoft_provider(host="graph.microsoft.com", path="/v1.0/sites/s1/drive/items/1") == "sharepoint"
    assert resolve_microsoft_provider(host="graph.microsoft.com", path="/v1.0/me/drive/items/1") == "onedrive"


@pytest.mark.parametrize(
    ("record", "site_id", "drive_type", "expected"),
    [
        ({"site_id": "graph-site", "webUrl": "https://onedrive.live.com/file/1"}, None, "personal", "onedrive"),
        ({"site_id": "graph-site", "webUrl": "https://contoso-my.sharepoint.com/personal/a/file"}, None, "personal", "onedrive"),
        ({"site_id": "graph-site"}, None, "personal", "onedrive"),
        ({"site_id": "site", "webUrl": "https://contoso.sharepoint.com/sites/Finance/file"}, "site", "personal", "sharepoint"),
        ({"site_id": "site"}, None, "documentLibrary", "sharepoint"),
    ],
)
def test_graph_item_provider_distinguishes_personal_site_metadata(record, site_id, drive_type, expected):
    assert resolve_graph_item_provider(record, site_id=site_id, drive_type=drive_type) == expected


def test_event_mapper_identifies_slack_and_jira_and_rejects_lookalikes():
    """Slack and Jira requests map accurately; spoofed or non-Jira paths stay unknown_saas."""
    # Slack
    assert EventMapper.identify_saas("api.slack.com", "/api/files.upload") == "slack"
    assert EventMapper.identify_saas("files.slack.com", "/files-pri/T01-F0123456789/download/payroll.csv") == "slack"
    assert EventMapper.identify_saas("acme.slack.com", "/archives/C01234567") == "slack"
    assert EventMapper.identify_saas("evil-slack.com", "/api/files.upload") == "unknown_saas"
    assert EventMapper.identify_saas("slack.com.attacker.io", "/api/files.upload") == "unknown_saas"

    slack_ev = EventMapper.create_event_from_request(
        method="GET",
        url="https://files.slack.com/files-pri/T01-F0123456789/download/Q4_Payroll.csv?token=xoxb-secret",
        headers={"Cookie": "d=supersecret"},
    )
    assert slack_ev.saas_app == "slack"
    assert slack_ev.action == ActionEnum.DOWNLOAD
    assert slack_ev.resource_id == "F0123456789"
    assert slack_ev.resource_name == "Q4_Payroll.csv"
    assert slack_ev.user_id is None
    assert slack_ev.metadata["identity_verified"] is False
    assert "xoxb-secret" not in str(slack_ev.model_dump())
    assert "supersecret" not in str(slack_ev.model_dump())

    # Jira
    assert EventMapper.identify_saas("acme.atlassian.net", "/browse/SEC-104") == "jira"
    assert EventMapper.identify_saas("acme.atlassian.net", "/rest/api/2/issue/SEC-104/attachments") == "jira"
    assert EventMapper.identify_saas("acme.atlassian.net", "/secure/attachment/9988/evidence.pdf") == "jira"
    assert EventMapper.identify_saas("api.atlassian.com", "/ex/jira/cloud-id/rest/api/3/issue/SEC-1") == "jira"
    # Non-Jira Atlassian paths and lookalikes are not guessed as Jira
    assert EventMapper.identify_saas("acme.atlassian.net", "/wiki/spaces/ENG/pages/123") == "unknown_saas"
    assert EventMapper.identify_saas("evil-atlassian.net", "/browse/SEC-1") == "unknown_saas"

    jira_ev = EventMapper.create_event_from_request(
        method="GET",
        url="https://acme.atlassian.net/secure/attachment/9988/evidence.pdf?access_token=secret123",
        headers={"Authorization": "Bearer secret-jira-token"},
    )
    assert jira_ev.saas_app == "jira"
    assert jira_ev.action == ActionEnum.DOWNLOAD
    assert jira_ev.resource_id == "attachment_9988"
    assert jira_ev.resource_name == "evidence.pdf"
    assert jira_ev.user_id is None
    assert "secret123" not in str(jira_ev.model_dump())
    assert "secret-jira-token" not in str(jira_ev.model_dump())


@pytest.mark.asyncio
async def test_log_event_normalizes_and_deduplicates_without_inferring_identity(db):
    """log_event preserves timestamps/resources/risk, normalizes provider metadata, deduplicates, and never infers user_id."""
    original_ts = datetime(2026, 12, 1, 10, 30, 0, tzinfo=timezone.utc)
    event = EventModel(
        event_id="evt-unified-norm-001",
        event_type="saas.activity",
        user_id=None,
        source="saas_proxy",
        saas_app="SharePoint",
        action=ActionEnum.DOWNLOAD,
        resource_id="sp_file_1",
        resource_name="Board_Deck.pptx",
        timestamp=original_ts,
        metadata={"risk_score": 72.5, "cookie": "raw-cookie-should-redact"},
    )

    first = await log_event(event)
    second = await log_event(event)
    assert first is True
    assert second is False  # Duplicate event_id ignored

    stored = await db.events.find_one({"event_id": "evt-unified-norm-001"})
    assert stored is not None
    assert stored["saas_app"] == "sharepoint"
    assert stored["timestamp"] == original_ts
    assert stored["action"] == "DOWNLOAD"
    assert stored["resource_id"] == "sp_file_1"
    assert stored["resource_name"] == "Board_Deck.pptx"
    assert stored["user_id"] is None
    assert stored["metadata"]["provider"] == "sharepoint"
    assert stored["metadata"]["provider_label"] == "SharePoint"
    assert stored["metadata"]["source_label"] == "MITM Proxy"
    assert stored["metadata"]["identity_verified"] is False
    assert stored["metadata"]["risk_score"] == 72.5
    assert stored["metadata"]["cookie"] == "[REDACTED]"


@pytest.mark.asyncio
async def test_live_activity_events_endpoint_filters_by_provider_and_preserves_existing_filters(client, db):
    """GET /api/events supports saas_app filter alongside source, action, user_id, and search q."""
    from conftest import create_user, login

    await create_user("soc-admin-providers", role="ADMIN")
    token = (await login(client, "soc-admin-providers"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    now = datetime.now(timezone.utc)
    fixtures = [
        EventModel(event_id="evt-prov-gd-001", saas_app="google_drive", source="saas_proxy", action=ActionEnum.DOWNLOAD, resource_name="tax_2026.pdf", timestamp=now),
        EventModel(event_id="evt-prov-od-001", saas_app="onedrive", source="microsoft_graph", action=ActionEnum.MODIFY, resource_name="roadmap.docx", timestamp=now),
        EventModel(event_id="evt-prov-sp-001", saas_app="sharepoint", source="saas_proxy", action=ActionEnum.DOWNLOAD, resource_name="hr_salaries.xlsx", timestamp=now),
        EventModel(event_id="evt-prov-sl-001", saas_app="slack", source="saas_proxy", action=ActionEnum.UPLOAD, resource_name="dump.csv", timestamp=now),
        EventModel(event_id="evt-prov-jr-001", saas_app="jira", source="saas_proxy", action=ActionEnum.ACCESS, resource_id="SEC-99", timestamp=now),
        EventModel(event_id="evt-prov-ep-001", saas_app="endpoint", source="endpoint_agent", user_id="soc-admin-providers", action=ActionEnum.EXECUTE, resource_name="powershell.exe", timestamp=now),
    ]
    for ev in fixtures:
        assert await log_event(ev) is True

    # Filter by SharePoint only (must not return OneDrive) and verify no-store caching headers
    sp_resp = await client.get("/api/events", params={"saas_app": "sharepoint"}, headers=headers)
    assert sp_resp.status_code == 200
    assert sp_resp.headers.get("cache-control") == "no-store, no-cache, must-revalidate"
    assert sp_resp.headers.get("pragma") == "no-cache"
    sp_ids = [item["event_id"] for item in sp_resp.json()]
    assert sp_ids == ["evt-prov-sp-001"]

    # Filter by Slack
    sl_resp = await client.get("/api/events", params={"saas_app": "slack"}, headers=headers)
    assert sl_resp.status_code == 200
    assert [item["event_id"] for item in sl_resp.json()] == ["evt-prov-sl-001"]

    # Filter by Jira + action
    jr_resp = await client.get("/api/events", params={"saas_app": "jira", "action": "ACCESS"}, headers=headers)
    assert jr_resp.status_code == 200
    assert [item["event_id"] for item in jr_resp.json()] == ["evt-prov-jr-001"]

    # Existing search + source filter still works
    ep_resp = await client.get("/api/events", params={"source": "endpoint_agent", "q": "powershell"}, headers=headers)
    assert ep_resp.status_code == 200
    assert [item["event_id"] for item in ep_resp.json()] == ["evt-prov-ep-001"]


@pytest.mark.asyncio
async def test_graph_delta_distinguishes_sharepoint_and_preserves_unverified_missing_actor(client, db):
    """Microsoft Graph delta ingestion tags SharePoint site items as sharepoint and leaves missing actor unverified."""
    from conftest import create_user, login

    await create_user("delta-admin-sp", role="ADMIN")
    token = (await login(client, "delta-admin-sp"))["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    now = datetime.now(timezone.utc)
    delta_changes = [
        {
            "file_id": "sp_site_file_1",
            "provider_file_id": "sp_item_1",
            "action": "MODIFY",
            "actor_email": None,  # Missing actor must stay unverified
            "timestamp": now,
            "deleted": False,
            "shared": True,
            "file_record": {
                "id": "sp_site_file_1",
                "name": "Board_Minutes.docx",
                "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "size": 2048,
                "source": "onedrive",
                "site_id": "contoso.sharepoint.com,site-1,web-1",
                "drive_id": "drive-sp-1",
                "webUrl": "https://contoso.sharepoint.com/sites/Board/Shared%20Documents/Board_Minutes.docx",
            },
        }
    ]

    from app.services.provider_identity import account_namespace as make_ns

    with patch("app.api.files.onedrive_service._account_namespace", make_ns("microsoft_graph", "tenant:sp-tenant")), \
         patch("app.api.files.onedrive_service._account_namespace_version", 2), \
         patch("app.api.files.onedrive_service.get_delta_events", return_value=(delta_changes, "https://graph.microsoft.com/delta?token=next")), \
         patch("app.api.files.onedrive_service.sync_token_state_to_db"):
        resp = await client.post("/api/files/onedrive/ingest-events", headers=headers)

    assert resp.status_code == 200
    ev_resp = await client.get("/api/events", params={"saas_app": "sharepoint"}, headers=headers)
    assert ev_resp.status_code == 200
    items = ev_resp.json()
    assert len(items) == 1
    assert items[0]["saas_app"] == "sharepoint"
    assert items[0]["source"] == "provider_api"
    assert items[0]["user_id"] is None
    assert items[0]["metadata"]["identity_verified"] is False
    assert items[0]["metadata"]["provider_label"] == "SharePoint"
