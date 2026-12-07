"""Phase 4B.13 regression tests for nested header collection sanitization (M-1b)."""

from __future__ import annotations

from datetime import datetime, timezone
import json

import pytest

from app.services.event_metadata_sanitizer import (
    _MAX_DEPTH,
    _MAX_ITEMS,
    sanitize_event_metadata,
)


def test_m1b_original_nested_list_and_nested_mapping_bypasses_are_redacted():
    payload = {
        "headers": [
            ["Authorization: Bearer SENTINEL_NESTED_LIST_1"],
            {"nested": ["Authorization: Bearer SENTINEL_NESTED_DICT_LIST"]},
        ]
    }
    sanitized = sanitize_event_metadata(payload, strip_provenance=True)
    serialized = json.dumps(sanitized, default=str)

    assert "SENTINEL_NESTED_LIST_1" not in serialized
    assert "SENTINEL_NESTED_DICT_LIST" not in serialized
    assert sanitized["headers"][0] == ["Authorization: [REDACTED]"]
    assert sanitized["headers"][1] == {"nested": ["Authorization: [REDACTED]"]}


def test_m1b_adversarial_nested_lists_tuples_mappings_and_mixed_depths():
    payload = {
        "headers": [
            # Nested lists inside lists, including 2-element list of raw header strings
            [["Authorization: Bearer SENTINEL_L2_AUTH", "Cookie: session=SENTINEL_L2_COOKIE"]],
            # Tuples of length 1, 2 (header pair), and 3
            ("Set-Cookie: sid=SENTINEL_TUPLE_1",),
            ("X-Api-Key", "SENTINEL_TUPLE_2_PAIR"),
            ("X-Group", ("Authorization: Bearer SENTINEL_TUPLE_2_NESTED", "User-Agent: SafeBot/1.0")),
            ("Authorization: Bearer SENTINEL_TUPLE_3A", "X-Token: SENTINEL_TUPLE_3B", "Accept: application/json"),
            # Nested mappings inside mappings + over-encoded keys + structural keys + provenance
            {
                "layer1": {
                    "layer2": [
                        {"%25256eame": "Authorization", "value": "Bearer SENTINEL_DEEP_OVERENC_NAME"},
                        {"name": "%252561uthorization", "value": "Bearer SENTINEL_DEEP_3X_AUTH"},
                        {"name": "%2561pi_key", "value": "SENTINEL_DEEP_2X_APIKEY"},
                        {"name": "X-Group", "value": ["Authorization: Bearer SENTINEL_RECORD_LIST"]},
                        "%252561uthorization: Bearer SENTINEL_DEEP_RAW_3X",
                        "%252565vent_origin: provider_audit",
                        "event_origin: provider_audit",
                        "collection_method: provider_audit_record",
                        "Content-Type: application/json",
                        "X-Custom-%ZZ: benign-malformed",
                    ],
                    "%252561uthorization": "Bearer SENTINEL_MAP_3X_KEY",
                    "X-Safe-Header": "ok-value",
                }
            },
        ]
    }

    sanitized = sanitize_event_metadata(payload, strip_provenance=True)
    serialized = json.dumps(sanitized, default=str)

    for sentinel in (
        "SENTINEL_L2_AUTH",
        "SENTINEL_L2_COOKIE",
        "SENTINEL_TUPLE_1",
        "SENTINEL_TUPLE_2_PAIR",
        "SENTINEL_TUPLE_2_NESTED",
        "SENTINEL_TUPLE_3A",
        "SENTINEL_TUPLE_3B",
        "SENTINEL_DEEP_OVERENC_NAME",
        "SENTINEL_DEEP_3X_AUTH",
        "SENTINEL_DEEP_2X_APIKEY",
        "SENTINEL_RECORD_LIST",
        "SENTINEL_DEEP_RAW_3X",
        "SENTINEL_MAP_3X_KEY",
    ):
        assert sentinel not in serialized

    assert "provider_audit" not in serialized
    assert "provider_audit_record" not in serialized
    assert "Content-Type: application/json" in serialized
    assert "Accept: application/json" in serialized
    assert "User-Agent: SafeBot/1.0" in serialized
    assert "X-Custom-%ZZ: benign-malformed" in serialized
    assert "ok-value" in serialized


def test_m1b_nested_headers_enforce_max_depth_and_max_items_bounds():
    # Build deeply nested header list exceeding _MAX_DEPTH
    deep: object = ["Authorization: Bearer SENTINEL_TOO_DEEP"]
    for _ in range(_MAX_DEPTH + 4):
        deep = [deep]

    wide = [f"X-Item-{i}: val-{i}" for i in range(_MAX_ITEMS + 25)]
    sanitized = sanitize_event_metadata({"headers": deep, "request_headers": wide}, strip_provenance=True)
    serialized = json.dumps(sanitized, default=str)

    assert "SENTINEL_TOO_DEEP" not in serialized
    assert "[truncated]" in serialized
    assert len(sanitized["request_headers"]) == _MAX_ITEMS


@pytest.mark.asyncio
async def test_m1b_nested_headers_sanitized_end_to_end_in_persisted_event_document(client, db):
    event_id = "evt-4b13-nested-hdr-e2e-01"
    resp = await client.post(
        "/api/events",
        headers={"X-Ingestion-Key": "test-ingestion-key"},
        json={
            "event_id": event_id,
            "event_type": "saas.activity",
            "saas_app": "google_drive",
            "action": "ACCESS",
            "resource_id": "file-4b13-nested",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {
                "headers": [
                    ["Authorization: Bearer SENTINEL_E2E_NESTED_LIST", "User-Agent: CleanAgent/1.0"],
                    {"nested": ["Cookie: sid=SENTINEL_E2E_NESTED_COOKIE"]},
                    {"inner": {"%25256eame": "X-Api-Key", "value": "SENTINEL_E2E_NESTED_ORPHAN"}},
                    {"Accept": "application/json"},
                ]
            },
        },
    )
    assert resp.status_code == 201, resp.text
    stored = await db.events.find_one({"event_id": event_id})
    assert stored is not None

    serialized = json.dumps(stored, default=str)
    for sentinel in (
        "SENTINEL_E2E_NESTED_LIST",
        "SENTINEL_E2E_NESTED_COOKIE",
        "SENTINEL_E2E_NESTED_ORPHAN",
    ):
        assert sentinel not in serialized
    assert "Authorization: [REDACTED]" in serialized
    assert "User-Agent: CleanAgent/1.0" in serialized
    assert "application/json" in serialized
    assert stored["metadata"]["event_origin"] == "proxy_observed_action"
