from unittest.mock import AsyncMock, MagicMock

import pytest

from app.api.events import event_views
from app.services.provider_identity import jira_site_identity, jira_webhook_site


@pytest.mark.asyncio
async def test_event_views_resolve_names_once_without_changing_identity():
    db = MagicMock()
    db.users.find.return_value.to_list = AsyncMock(return_value=[
        {"user_id": "user1", "display_name": "User One"}
    ])
    events = [{"user_id": "user1"}, {"user_id": "user1"}, {"user_id": None}]
    result = await event_views(db, events)
    assert [e["user_display_name"] for e in result] == ["User One", "User One", None]
    assert "user_display_name" not in events[0]
    db.users.find.assert_called_once()


def test_jira_site_identity_requires_https_and_uses_origin():
    assert jira_site_identity("https://Example.atlassian.net/rest/api/3") == "https://example.atlassian.net"
    assert jira_site_identity("http://example.atlassian.net") is None
    assert jira_site_identity("https://user:pass@example.atlassian.net") is None


def test_jira_webhook_uses_signed_cloud_issue_origin_when_unconfigured():
    assert jira_webhook_site("", {"issue": {"self": "https://example.atlassian.net/rest/api/3/issue/12"}}) == "https://example.atlassian.net"
    assert jira_webhook_site("", {"issue": {"self": "https://evil.example/rest/api/3/issue/12"}}) is None
    assert jira_webhook_site("https://configured.atlassian.net", {"issue": {"self": "https://other.atlassian.net/issue/12"}}) == "https://configured.atlassian.net"


@pytest.mark.asyncio
async def test_current_mapping_labels_history_without_rewriting_evidence():
    db = MagicMock()
    db.provider_identities.find.return_value.to_list = AsyncMock(return_value=[{
        "provider": "google_drive", "account_namespace": "scope", "provider_actor_id": "actor",
        "user_id": "user2",
    }])
    db.users.find.return_value.to_list = AsyncMock(return_value=[{"user_id": "user2", "display_name": "user2"}])
    event = {"source": "provider_api", "saas_app": "google_drive", "user_id": None,
             "metadata": {"account_namespace": "scope", "actor_id": "actor", "identity_status": "UNVERIFIED"}}
    result = (await event_views(db, [event]))[0]
    assert result["user_display_name"] == "user2"
    assert result["display_identity_status"] == "CURRENT_MAPPING"
    assert result["user_id"] is None
    assert event["metadata"]["identity_status"] == "UNVERIFIED"
