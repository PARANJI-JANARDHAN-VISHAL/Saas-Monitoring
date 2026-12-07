"""Phase 4B.7 authenticated persistence regressions."""

from datetime import datetime, timezone
import json

import pytest

from app.services.event_metadata_sanitizer import sanitize_event_metadata


def _proxy_event(event_id: str, metadata: dict) -> dict:
    return {
        "event_id": event_id,
        "event_type": "saas.activity",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "DOWNLOAD",
        "saas_app": "google_drive",
        "metadata": metadata,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("event_id", "identity_reason", "sentinel"),
    [
        (
            "phase4b7-identity-dict-0001",
            {"safe_reason": "preserved", "nested": {"refresh_token": "IDENTITY_DICT_SENTINEL"}},
            "IDENTITY_DICT_SENTINEL",
        ),
        (
            "phase4b7-identity-list-0001",
            ["keep this", {"Authorization": "IDENTITY_LIST_SENTINEL"}],
            "IDENTITY_LIST_SENTINEL",
        ),
        (
            "phase4b7-identity-url-0001",
            "Provider callback failed: https://id.example.test/cb?access_token=IDENTITY_URL_SENTINEL",
            "IDENTITY_URL_SENTINEL",
        ),
    ],
)
async def test_proxy_ingestion_persists_only_sanitized_identity_reason(
    client, db, caplog, event_id, identity_reason, sentinel
):
    response = await client.post(
        "/api/events",
        json=_proxy_event(event_id, {"identity_status": "UNVERIFIED", "identity_reason": identity_reason}),
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 201, response.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    assert sentinel not in serialized
    assert sentinel not in caplog.text
    assert stored["metadata"]["event_origin"] == "proxy_observed_action"
    assert stored["metadata"]["collection_method"] == "proxy_observed_action"
    if isinstance(identity_reason, dict):
        assert stored["metadata"]["identity_reason"]["safe_reason"] == "preserved"
        assert stored["metadata"]["identity_reason"]["nested"]["refresh_token"] == "[REDACTED]"
    elif isinstance(identity_reason, list):
        assert stored["metadata"]["identity_reason"][0] == "keep this"
        assert stored["metadata"]["identity_reason"][1]["Authorization"] == "[REDACTED]"
    else:
        assert stored["metadata"]["identity_reason"].startswith("Provider callback failed:")
        assert "id.example.test" in stored["metadata"]["identity_reason"]


@pytest.mark.asyncio
async def test_proxy_identity_rejection_keeps_server_generated_reason(client, db):
    event_id = "phase4b7-server-identity-reason-0001"
    response = await client.post(
        "/api/events",
        json={
            **_proxy_event(event_id, {
                "identity_status": "VERIFIED",
                "identity_verified": True,
                "identity_reason": {"refresh_token": "FORGED_REASON_SENTINEL"},
            }),
            "user_id": "untrusted-user",
        },
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 201, response.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None
    assert stored["metadata"]["identity_reason"] == "forged_or_untrusted_identity_evidence"
    assert "FORGED_REASON_SENTINEL" not in json.dumps(stored, default=str)
    assert stored["user_id"] is None


@pytest.mark.asyncio
async def test_url_match_budget_redacts_overflow_in_persisted_documents(client, db, caplog):
    def url_text(prefix: str, count: int, suffix: str) -> str:
        urls = " ".join(
            f"https://store.example.test/object?access_token={prefix}_{index:02d}"
            for index in range(1, count + 1)
        )
        return f"safe prefix {urls} safe suffix {suffix}"

    all_sentinels = [
        *(f"URL20_{index:02d}" for index in range(1, 21)),
        *(f"URL21_{index:02d}" for index in range(1, 22)),
        *(f"URL26_{index:02d}" for index in range(1, 27)),
    ]
    event_id = "phase4b7-url-budget-0001"
    metadata = {
        "exactly_twenty": url_text("URL20", 20, "TWENTY_END"),
        "twenty_one": url_text("URL21", 21, "TWENTY_ONE_END"),
        "nested": [{"more_than_twenty_one": url_text("URL26", 26, "NESTED_END")}],
        "benign": "ordinary note retained",
    }
    fully_sanitized_twenty = sanitize_event_metadata(
        {"note": metadata["exactly_twenty"]}
    )["note"]
    assert fully_sanitized_twenty.startswith("safe prefix ")
    assert fully_sanitized_twenty.endswith(" safe suffix TWENTY_END")
    assert fully_sanitized_twenty.count("%5BREDACTED%5D") == 20
    response = await client.post(
        "/api/events",
        json=_proxy_event(event_id, metadata),
        headers={"X-Ingestion-Key": "test-ingestion-key"},
    )
    assert response.status_code == 201, response.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None
    serialized = json.dumps(stored, default=str)
    for sentinel in all_sentinels:
        assert sentinel not in serialized
        assert sentinel not in caplog.text

    exact = stored["metadata"]["exactly_twenty"]
    assert exact.startswith("safe prefix ")
    assert stored["metadata"]["twenty_one"] == "[REDACTED]"
    assert stored["metadata"]["nested"][0]["more_than_twenty_one"] == "[REDACTED]"
    assert stored["metadata"]["benign"] == "ordinary note retained"
