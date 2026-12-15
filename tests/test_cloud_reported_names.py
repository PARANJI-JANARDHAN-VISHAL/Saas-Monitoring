from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.api.events import event_views
from app.services.google_drive_collector import _google_actor_names
from app.services.google_drive_collector import _google_current_actor_name, _is_current_google_actor
from app.services.provider_identity import reported_actor_name
from app.services.slack_webhook import _slack_actor_name


@pytest.mark.parametrize('provider,source,field', [
    ('slack', 'provider_webhook', 'slack_actor_display_name'),
    ('google_drive', 'provider_api', 'google_actor_display_name'),
    ('onedrive', 'provider_api', 'microsoft_actor_display_name'),
    ('sharepoint', 'provider_api', 'microsoft_actor_display_name'),
])
@pytest.mark.asyncio
async def test_provider_name_is_visible_without_verifying_monitor_identity(provider, source, field):
    event = {'saas_app': provider, 'source': source, 'metadata': {
        'account_namespace': 'scope', 'actor_id': 'actor', field: 'Alice Example'}}
    db = MagicMock()
    db.provider_identities.find.return_value.to_list = AsyncMock(return_value=[])
    view = (await event_views(db, [event]))[0]
    assert view['user_display_name'] == 'Alice Example'
    assert view['display_identity_status'] == 'PROVIDER_REPORTED'
    assert not view.get('user_id')
    assert reported_actor_name({**event, 'source': 'saas_proxy'}) is None
    assert reported_actor_name({**event, 'metadata': {**event['metadata'], field: '<script>'}}) is None
    assert reported_actor_name({**event, 'metadata': {**event['metadata'], 'actor_id': None}}) is None


@pytest.mark.asyncio
async def test_slack_rejects_mismatched_workspace_and_actor():
    response = MagicMock()
    response.json.return_value = {'ok': True, 'user': {'id': 'U1', 'team_id': 'T2', 'real_name': 'Alice'}}
    client = AsyncMock()
    client.get.return_value = response
    with patch('app.services.slack_webhook.settings.SLACK_BOT_TOKEN', 'test-token'), \
         patch('app.services.slack_webhook.httpx.AsyncClient') as factory:
        factory.return_value.__aenter__.return_value = client
        assert await _slack_actor_name('T1', 'U1') is None
        response.json.return_value['user']['team_id'] = 'T1'
        assert await _slack_actor_name('T1', 'U1') == 'Alice'


@pytest.mark.asyncio
async def test_google_only_accepts_requested_people():
    response = MagicMock()
    response.json.return_value = {'responses': [
        {'requestedResourceName': 'people/123', 'person': {'resourceName': 'people/123',
            'names': [{'displayName': 'Alice'}]}},
        {'requestedResourceName': 'people/999', 'person': {'resourceName': 'people/999',
            'names': [{'displayName': 'Unrelated'}]}},
    ]}
    client = AsyncMock()
    client.get.return_value = response
    with patch('app.services.google_drive_collector.httpx.AsyncClient') as factory:
        factory.return_value.__aenter__.return_value = client
        assert await _google_actor_names('token', {'people/123', '../bad'}) == {'people/123': 'Alice'}


@pytest.mark.asyncio
async def test_google_current_name_requires_authenticated_drive_user():
    response = MagicMock()
    response.json.return_value = {'user': {'displayName': 'Alice Example', 'isAuthenticatedUser': True}}
    client = AsyncMock()
    client.get.return_value = response
    with patch('app.services.google_drive_collector.httpx.AsyncClient') as factory:
        factory.return_value.__aenter__.return_value = client
        assert await _google_current_actor_name('token') == 'Alice Example'
        response.json.return_value['user']['isAuthenticatedUser'] = False
        assert await _google_current_actor_name('token') is None


def test_google_current_actor_requires_one_explicitly_current_user():
    actor = {'user': {'knownUser': {'personName': 'people/123', 'isCurrentUser': True}}}
    assert _is_current_google_actor({'actors': [actor]})
    assert not _is_current_google_actor({'actors': [actor, actor]})
    assert not _is_current_google_actor({'actors': [{'user': {'knownUser': {'personName': 'people/123'}}}]})
