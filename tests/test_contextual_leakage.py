from itertools import product

import pytest

from app.risk.contextual_leakage import has_contextual_leakage_signal, is_external_share_event


@pytest.mark.parametrize("action", ["SHARE", "PERMISSION_CHANGE"])
@pytest.mark.parametrize("scope", ["public", "external", "shared_external"])
def test_external_share_scopes_require_a_share_action(action, scope):
    assert is_external_share_event({"action": action}, {"sharing_scope": scope})
    assert not is_external_share_event({"action": "DOWNLOAD"}, {"sharing_scope": scope})


@pytest.mark.parametrize("action", ["SHARE", "PERMISSION_CHANGE"])
def test_external_recipients_are_recognized_but_empty_lists_are_not(action):
    assert is_external_share_event({"action": action}, {"sharing_scope": "private", "external_recipients": ["guest@example.org"]})
    assert not is_external_share_event({"action": action}, {"sharing_scope": "private", "external_recipients": []})


def test_sensitive_content_and_contextual_share_or_role_mismatch_required():
    assert has_contextual_leakage_signal(
        {"action": "SHARE"}, {"sharing_scope": "public"},
        {"sensitivity_score": 20}, None,
    )
    assert has_contextual_leakage_signal(
        {"action": "ACCESS"}, {"sharing_scope": "private"},
        {"sensitivity_score": 0, "critical_credentials_detected": True}, None,
    ) is False
    assert has_contextual_leakage_signal(
        {"action": "ACCESS"}, None,
        {"sensitivity_score": 20}, {"role_mismatch": True},
    )
    assert not has_contextual_leakage_signal(
        {"action": "SHARE"}, {"sharing_scope": "public"},
        {"sensitivity_score": 19}, None,
    )


def test_policy_conforms_over_exhaustive_context_matrix():
    actions = ["SHARE", "PERMISSION_CHANGE", "DOWNLOAD", "MODIFY"]
    scopes = [None, "private", "internal", "external", "shared_external", "public"]
    recipients = [None, [], ["guest@example.org"]]
    scores = [0, 19, 20, 60]
    critical_flags = [False, True]
    role_flags = [False, True]
    total = 0
    for action, scope, external_recipients, score, critical, mismatch in product(
        actions, scopes, recipients, scores, critical_flags, role_flags
    ):
        event = {"action": action}
        file_doc = {"sharing_scope": scope, "external_recipients": external_recipients}
        privacy = {"sensitivity_score": score, "critical_credentials_detected": critical}
        anomaly = {"role_mismatch": mismatch}
        expected = (score >= 20 or critical) and (
            mismatch or (
                action in {"SHARE", "PERMISSION_CHANGE"}
                and (scope in {"public", "external", "shared_external"} or bool(external_recipients))
            )
        )
        assert has_contextual_leakage_signal(event, file_doc, privacy, anomaly) is expected
        total += 1
    assert total == 4 * 6 * 3 * 4 * 2 * 2
