from unittest.mock import patch

import pytest

from app.services.slack_webhook import normalize_slack_event_callback


def message(**overrides):
    return {"team_id": "T123", "event_id": "Ev123", "event": {
        "type": "message", "channel_type": "channel", "channel": "C123",
        "user": "U123", "ts": "1765000200.000100", "text": "private test content",
        "blocks": [{"text": "private block"}], **overrides,
    }}


@pytest.mark.asyncio
async def test_public_message_metadata_is_opt_in_and_omits_content():
    with patch('app.services.slack_webhook.settings.SLACK_PUBLIC_MESSAGE_METADATA_ENABLED', False):
        assert await normalize_slack_event_callback(message()) is None
    with patch('app.services.slack_webhook.settings.SLACK_PUBLIC_MESSAGE_METADATA_ENABLED', True), \
         patch('app.services.slack_webhook.settings.SLACK_BOT_TOKEN', ''):
        event = await normalize_slack_event_callback(message(thread_ts='1765000100.000100'))
    assert event.event_type == 'slack.message'
    assert event.resource_id == 'C123'
    assert event.metadata['actor_id'] == 'U123'
    assert 'private test content' not in str(event.model_dump())
    assert 'private block' not in str(event.model_dump())
    assert event.user_id is None


@pytest.mark.parametrize('overrides', [
    {'channel_type': 'im'}, {'channel_type': 'group'}, {'channel_type': 'mpim'},
    {'subtype': 'message_changed'}, {'bot_id': 'B123'}, {'user': None},
])
@pytest.mark.asyncio
async def test_private_and_system_messages_are_ignored(overrides):
    with patch('app.services.slack_webhook.settings.SLACK_PUBLIC_MESSAGE_METADATA_ENABLED', True):
        assert await normalize_slack_event_callback(message(**overrides)) is None
