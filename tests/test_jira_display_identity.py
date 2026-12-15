from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.api.events import event_views
from app.services.case_display import case_display_names
from app.services.jira_webhook import normalize_jira_webhook_payload
from app.services.provider_identity import safe_jira_display_name


@pytest.mark.parametrize('value', [None, '', 'a@example.com', '<script>', 'A\u202eB', 'A\nB', 'x' * 81])
def test_reject_unsafe_provider_names(value):
    assert safe_jira_display_name(value) is None


@pytest.mark.asyncio
async def test_jira_name_is_reported_without_claiming_internal_identity():
    payload = {'webhookEvent': 'comment_created', 'timestamp': 1765000000000,
               'comment': {'author': {'accountId': 'actor-1', 'displayName': 'Vishal Kumar',
                                      'emailAddress': 'private@example.com'}},
               'issue': {'key': 'KAN-1'}}
    event = await normalize_jira_webhook_payload(payload, event_timestamp=datetime.now(timezone.utc))
    assert event.user_id is None
    assert event.metadata['identity_verified'] is False
    assert event.metadata['jira_actor_display_name'] == 'Vishal Kumar'
    assert 'private@example.com' not in str(event.metadata)
    db = MagicMock()
    db.provider_identities.find.return_value.to_list = AsyncMock(return_value=[])
    view = (await event_views(db, [event.model_dump()]))[0]
    assert view['user_display_name'] == 'Vishal Kumar'
    assert view['display_identity_status'] == 'PROVIDER_REPORTED'
    assert view['user_id'] is None


@pytest.mark.asyncio
async def test_case_names_require_unambiguous_linked_jira_actor():
    db = MagicMock()
    db.events.find.return_value.to_list = AsyncMock(return_value=[
        {'event_id': 'e1', 'source': 'provider_webhook', 'saas_app': 'jira',
         'metadata': {'account_namespace': 'scope', 'jira_actor_account_id': 'a',
                      'jira_actor_display_name': 'Alice'}},
        {'event_id': 'e2', 'source': 'provider_webhook', 'saas_app': 'jira',
         'metadata': {'account_namespace': 'scope', 'jira_actor_account_id': 'b',
                      'jira_actor_display_name': 'Bob'}},
    ])
    result = await case_display_names(db, [{'event_id': 'e1'}, {'related_events': ['e1', 'e2']}])
    assert result[0]['user_display_name'] == 'Alice'
    assert result[0]['display_identity_status'] == 'PROVIDER_REPORTED'
    assert result[1]['user_display_name'] is None
