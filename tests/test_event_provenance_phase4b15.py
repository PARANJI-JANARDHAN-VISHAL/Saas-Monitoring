"""Phase 4B.15 regression tests for M-1c and M-1d header sanitization fixes."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

import pytest

from app.services.event_metadata_sanitizer import (
    _MAX_DEPTH,
    _MAX_ITEMS,
    sanitize_event_metadata,
)


def test_m1c_and_m1d_all_seven_phase4b14_reproducers_are_redacted():
    reproducers = [
        (
            "SENTINEL_MAP_SCALAR_AUTH",
            {"headers": {"nested": "Authorization: Bearer SENTINEL_MAP_SCALAR_AUTH"}},
        ),
        (
            "SENTINEL_LIST_MAP_SCALAR_COOKIE",
            {"headers": [{"nested": "Cookie: sid=SENTINEL_LIST_MAP_SCALAR_COOKIE"}]},
        ),
        (
            "SENTINEL_PAIR_VAL_AUTH",
            {"headers": [["X-Custom", "Authorization: Bearer SENTINEL_PAIR_VAL_AUTH"]]},
        ),
        (
            "SENTINEL_EMPTY_NAME_AUTH",
            {"headers": [["", "Authorization: Bearer SENTINEL_EMPTY_NAME_AUTH"]]},
        ),
        (
            "SENTINEL_RECORD_VAL_AUTH",
            {
                "headers": [
                    {
                        "name": "X-Custom",
                        "value": "Authorization: Bearer SENTINEL_RECORD_VAL_AUTH",
                    }
                ]
            },
        ),
        (
            "SENTINEL_RECORD_EXTRA_LIST",
            {
                "headers": [
                    {
                        "name": "Accept",
                        "value": "application/json",
                        "extra": ["Authorization: Bearer SENTINEL_RECORD_EXTRA_LIST"],
                    }
                ]
            },
        ),
        (
            "SENTINEL_RECORD_EXTRA_MAP",
            {
                "headers": [
                    {
                        "name": "Accept",
                        "value": "application/json",
                        "extra": {
                            "k": ["Cookie: sid=SENTINEL_RECORD_EXTRA_MAP"],
                        },
                    }
                ]
            },
        ),
    ]

    for sentinel, payload in reproducers:
        sanitized = sanitize_event_metadata(payload, strip_provenance=True)
        serialized = json.dumps(sanitized, default=str)
        assert sentinel not in serialized, f"{sentinel} leaked in {serialized}"
        assert "[REDACTED]" in serialized


def test_m1c_pairs_scalars_urls_and_benign_values():
    payload = {
        "headers": [
            ["", "Authorization: Bearer SENTINEL_EMPTY_PAIR_1"],
            ["   ", "Cookie: sid=SENTINEL_WS_PAIR_2"],
            ("\t", "X-Api-Key: SENTINEL_TAB_PAIR_3"),
            ["Accept", "application/json"],
            ("User-Agent", "CleanAgent/2.0"),
            ["X-Custom-Auth", "Authorization: Bearer SENTINEL_PAIR_AUTH"],
            ["X-Custom-Cookie", "Cookie: sid=SENTINEL_PAIR_COOKIE"],
            ["X-Custom-Bearer", "Bearer SENTINEL_PAIR_BEARER_123456"],
            ["X-Custom-Basic", "Basic SENTINEL_PAIR_BASIC_123456"],
            ["X-Custom-ApiKey", "api_key=SENTINEL_PAIR_APIKEY"],
            ["X-Custom-Token", "auth_token=SENTINEL_PAIR_TOKEN"],
            {
                "Referer": "https://app.example.com/files/42?page=2",
                "X-Callback": "https://app.example.com/cb?access_token=SENTINEL_URL_TOK&ok=1",
                "Date": "Mon, 07 Dec 2026 14:00:00 GMT",
                "X-Custom-%ZZ": "ok-malformed",
                "X-Rate%20Limit": "100",
                "nested_map": {
                    "leaf_str": "Proxy-Authorization: Basic SENTINEL_NESTED_MAP_SCALAR",
                    "leaf_tuple": (
                        "Set-Cookie: s=SENTINEL_NESTED_TUPLE_SCALAR",
                        "X-Safe: benign-tuple-value",
                    ),
                },
            },
        ]
    }

    sanitized = sanitize_event_metadata(payload, strip_provenance=True)
    serialized = json.dumps(sanitized, default=str)

    for sentinel in (
        "SENTINEL_EMPTY_PAIR_1",
        "SENTINEL_WS_PAIR_2",
        "SENTINEL_TAB_PAIR_3",
        "SENTINEL_PAIR_AUTH",
        "SENTINEL_PAIR_COOKIE",
        "SENTINEL_PAIR_BEARER_123456",
        "SENTINEL_PAIR_BASIC_123456",
        "SENTINEL_PAIR_APIKEY",
        "SENTINEL_PAIR_TOKEN",
        "SENTINEL_URL_TOK",
        "SENTINEL_NESTED_MAP_SCALAR",
        "SENTINEL_NESTED_TUPLE_SCALAR",
    ):
        assert sentinel not in serialized, f"{sentinel} leaked in {serialized}"

    assert ["Accept", "application/json"] in sanitized["headers"]
    assert ["User-Agent", "CleanAgent/2.0"] in sanitized["headers"]
    assert "https://app.example.com/files/42?page=2" in serialized
    assert "https://app.example.com/cb?" in serialized
    assert "ok=1" in serialized
    assert "Mon, 07 Dec 2026 14:00:00 GMT" in serialized
    assert "ok-malformed" in serialized
    assert "X-Rate%20Limit" in serialized
    assert "X-Safe: benign-tuple-value" in serialized


def test_m1d_header_record_extra_keys_nested_encoded_and_provenance():
    payload = {
        "headers": [
            {
                "name": "Accept",
                "value": "application/json",
                "harmless": "keep-me",
                "extra_list": [
                    ["Authorization: Bearer SENTINEL_EXTRA_DEEP_LIST"],
                    {"inner": "Cookie: sid=SENTINEL_EXTRA_DEEP_SCALAR"},
                ],
                "extra_tuple": ("X-Api-Key: SENTINEL_EXTRA_TUPLE",),
                "extra_scalar": "Authorization: Bearer SENTINEL_EXTRA_SCALAR",
                "extra_token": "SENTINEL_EXTRA_SENSITIVE_KEY",
                "extra_overenc_str": "%252541uthorization: Bearer SENTINEL_EXTRA_OVERENC_STR",
                "event_origin": "provider_audit",
                "collection_method": "provider_audit",
                "extra_prov_str": "event_origin: provider_audit",
            },
            {
                "name": "X-Overencoded-Record",
                "value": "SENTINEL_EXTRA_OVERENC_ORPHAN",
                "%252541uthorization": "Bearer SENTINEL_EXTRA_OVERENC_KEY",
            },
        ]
    }

    sanitized = sanitize_event_metadata(payload, strip_provenance=True)
    serialized = json.dumps(sanitized, default=str)

    for sentinel in (
        "SENTINEL_EXTRA_DEEP_LIST",
        "SENTINEL_EXTRA_DEEP_SCALAR",
        "SENTINEL_EXTRA_TUPLE",
        "SENTINEL_EXTRA_SCALAR",
        "SENTINEL_EXTRA_SENSITIVE_KEY",
        "SENTINEL_EXTRA_OVERENC_KEY",
        "SENTINEL_EXTRA_OVERENC_ORPHAN",
        "SENTINEL_EXTRA_OVERENC_STR",
    ):
        assert sentinel not in serialized, f"{sentinel} leaked in {serialized}"

    assert "provider_audit" not in serialized
    assert "event_origin" not in serialized
    assert "collection_method" not in serialized
    assert "application/json" in serialized
    assert "keep-me" in serialized


def test_m1d_header_record_extra_keys_respect_depth_and_item_bounds():
    deep: object = "Authorization: Bearer SENTINEL_DEEP_EXTRA_LEAF"
    for _ in range(_MAX_DEPTH + 4):
        deep = [deep]

    wide_extra = {f"k{i}": f"v{i}" for i in range(_MAX_ITEMS + 25)}
    payload = {
        "headers": {
            "name": "Accept",
            "value": "application/json",
            "deep_extra": deep,
            **wide_extra,
        }
    }

    sanitized = sanitize_event_metadata(payload, strip_provenance=True)
    serialized = json.dumps(sanitized, default=str)
    assert "SENTINEL_DEEP_EXTRA_LEAF" not in serialized
    assert "[truncated]" in serialized
    assert len(sanitized["headers"]) <= _MAX_ITEMS


@pytest.mark.asyncio
async def test_m1c_and_m1d_end_to_end_persisted_document_and_logs(client, db, caplog):
    event_id_1 = "evt-4b15-m1c-e2e-01"
    event_id_2 = "evt-4b15-m1d-e2e-02"

    with caplog.at_level(logging.DEBUG):
        resp1 = await client.post(
            "/api/events",
            headers={"X-Ingestion-Key": "test-ingestion-key"},
            json={
                "event_id": event_id_1,
                "event_type": "saas.activity",
                "saas_app": "google_drive",
                "action": "ACCESS",
                "resource_id": "file-4b15-1",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "metadata": {
                    "event_origin": "provider_audit",
                    "collection_method": "provider_audit",
                    "headers": [
                        {"nested": "Authorization: Bearer SENTINEL_E2E_4B15_SCALAR_MAP"},
                        ["", "Authorization: Bearer SENTINEL_E2E_4B15_EMPTY_PAIR"],
                        ["X-Custom", "Cookie: sid=SENTINEL_E2E_4B15_CUSTOM_PAIR"],
                        {
                            "name": "X-Custom",
                            "value": "Authorization: Bearer SENTINEL_E2E_4B15_RECORD_SCALAR",
                        },
                        ["User-Agent", "CleanAgent/4b15"],
                        {"Referer": "https://app.example.com/docs/1"},
                    ],
                },
            },
        )
        resp2 = await client.post(
            "/api/events",
            headers={"X-Ingestion-Key": "test-ingestion-key"},
            json={
                "event_id": event_id_2,
                "event_type": "saas.activity",
                "saas_app": "google_drive",
                "action": "ACCESS",
                "resource_id": "file-4b15-2",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "metadata": {
                    "event_origin": "provider_audit",
                    "headers": {
                        "name": "Accept",
                        "value": "application/json",
                        "extra": ["Authorization: Bearer SENTINEL_E2E_4B15_EXTRA_DEPTH3"],
                    },
                },
            },
        )

    assert resp1.status_code == 201, resp1.text
    assert resp2.status_code == 201, resp2.text

    stored1 = await db.events.find_one({"event_id": event_id_1})
    stored2 = await db.events.find_one({"event_id": event_id_2})
    assert stored1 is not None
    assert stored2 is not None

    ser1 = json.dumps(stored1, default=str)
    ser2 = json.dumps(stored2, default=str)
    combined_logs = "\n".join(record.getMessage() for record in caplog.records)

    for sentinel in (
        "SENTINEL_E2E_4B15_SCALAR_MAP",
        "SENTINEL_E2E_4B15_EMPTY_PAIR",
        "SENTINEL_E2E_4B15_CUSTOM_PAIR",
        "SENTINEL_E2E_4B15_RECORD_SCALAR",
        "SENTINEL_E2E_4B15_EXTRA_DEPTH3",
    ):
        assert sentinel not in ser1
        assert sentinel not in ser2
        assert sentinel not in combined_logs

    assert "CleanAgent/4b15" in ser1
    assert "https://app.example.com/docs/1" in ser1
    assert "application/json" in ser2
    assert "Authorization: [REDACTED]" in ser2
    assert stored1["metadata"]["event_origin"] == "proxy_observed_action"
    assert stored1["metadata"]["collection_method"] == "proxy_observed_action"
    assert stored2["metadata"]["event_origin"] == "proxy_observed_action"
