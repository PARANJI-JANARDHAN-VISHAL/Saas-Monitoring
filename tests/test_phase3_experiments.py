"""Regression tests for Phase 3 IEEE experimental evaluation harnesses."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts.run_presidio_vs_ollama import (
    OllamaPIIEngine,
    run_benchmark as run_presidio_vs_ollama_benchmark,
)
from scripts.run_proxy_latency_1200 import run_proxy_latency_benchmark


def test_ollama_response_parser_extracts_only_allowed_entities():
    raw = '```json\n{"entities": ["EMAIL_ADDRESS", "us_ssn", "INVALID_LABEL", "AADHAAR"]}\n```'
    parsed = OllamaPIIEngine.parse_entities_from_response(raw)
    assert parsed == {"EMAIL_ADDRESS", "US_SSN", "AADHAAR"}

    preamble = 'Here is the result: {"entities": ["CREDIT_CARD", "PASSWORD"]}'
    assert OllamaPIIEngine.parse_entities_from_response(preamble) == {"CREDIT_CARD", "PASSWORD"}

    assert OllamaPIIEngine.parse_entities_from_response("not json at all") == set()


def test_presidio_vs_ollama_handles_unavailable_ollama_honestly(tmp_path: Path):
    """When Ollama is unreachable, benchmark must report unavailable without fabricating numbers."""
    with patch("scripts.run_presidio_vs_ollama.requests.get", side_effect=ConnectionError("refused")):
        report = run_presidio_vs_ollama_benchmark(
            model="llama3.2",
            ollama_url="http://127.0.0.1:11434",
            output_dir=tmp_path,
        )

    assert report["presidio"]["status"] == "evaluated"
    assert report["presidio"]["sample_count"] == 50
    assert report["presidio"]["micro"]["f1"] >= 0.92
    assert report["ollama"]["status"] == "unavailable"
    assert "micro" not in report["ollama"]
    assert Path(report["artifacts"]["json"]).exists()
    assert Path(report["artifacts"]["csv"]).exists()
    svg_path = Path(report["artifacts"]["figure11_svg"])
    assert svg_path.exists()
    assert "<svg" in svg_path.read_text(encoding="utf-8")


def test_presidio_vs_ollama_evaluates_mocked_ollama_when_reachable(tmp_path: Path):
    """Verify full Presidio vs Ollama comparison path when Ollama daemon responds."""
    tags_resp = MagicMock(status_code=200)
    tags_resp.raise_for_status = MagicMock()
    tags_resp.json.return_value = {"models": [{"name": "llama3.2:latest"}]}

    gen_resp = MagicMock(status_code=200)
    gen_resp.raise_for_status = MagicMock()
    gen_resp.json.return_value = {"response": json.dumps({"entities": ["EMAIL_ADDRESS"]})}

    with patch("scripts.run_presidio_vs_ollama.requests.get", return_value=tags_resp), \
         patch("scripts.run_presidio_vs_ollama.requests.post", return_value=gen_resp):
        report = run_presidio_vs_ollama_benchmark(
            model="llama3.2",
            ollama_url="http://127.0.0.1:11434",
            output_dir=tmp_path,
        )

    assert report["ollama"]["status"] == "evaluated"
    assert report["ollama"]["sample_count"] == 50
    assert "f1" in report["ollama"]["micro"]
    assert "avg_seconds_per_file" in report["ollama"]["runtime_ms"]


@pytest.mark.asyncio
async def test_proxy_latency_benchmark_smoke_exports_artifacts(tmp_path: Path):
    """Verify real APIMonitorProxy + FastAPI ASGI latency harness computes percentiles and exports artifacts."""
    report = await run_proxy_latency_benchmark(
        total_sessions=20,
        warmup_sessions=2,
        output_dir=tmp_path,
    )

    assert report["parameters"]["total_sessions"] == 20
    assert report["parameters"]["error_count"] == 0
    assert report["parameters"]["blocked_html_responses"] == 2
    assert report["parameters"]["blocked_json_responses"] == 2
    assert report["parameters"]["throughput_sessions_per_sec"] > 0
    assert report["latency"]["all_sessions"]["count"] == 20
    assert report["latency"]["all_sessions"]["p99_ms"] >= report["latency"]["all_sessions"]["p95_ms"]
    assert Path(report["artifacts"]["json"]).exists()
    assert Path(report["artifacts"]["csv"]).exists()
    assert Path(report["artifacts"]["chart_svg"]).exists()
