#!/usr/bin/env python3
"""IEEE Section V-C Reproducible 1,200-Session MITM Proxy & Backend Latency Benchmark.

Executes 1,200 SaaS API sessions directly through the real ``APIMonitorProxy.request()``
enforcement hook connected via ``httpx.ASGITransport`` to the real FastAPI backend
(``POST /api/enforcement/evaluate-request`` and ``POST /api/events``).

Clearly distinguishes:
- Real measured in-process proxy + FastAPI ASGI enforcement & ingestion latencies
  (mean, median/p50, p95, p99, max, throughput, error rate).
- What is NOT included in local ASGI runs (external WAN RTT to MongoDB Atlas,
  upstream Google Drive / Microsoft Graph round-trips, and remote Slack/Jira HTTP calls).

Exports timestamped JSON, CSV, and a standalone SVG latency chart into
``experiments/results/`` without overwriting any existing benchmark outputs.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import httpx

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
TESTS_DIR = ROOT / "tests"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from app.core.config import settings  # noqa: E402
import app.database.mongodb as mongodb  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402
from app.proxy.monitor import APIMonitorProxy  # noqa: E402
from app.services.inline_enforcement import InlineEnforcementEngine  # noqa: E402
from mock_database import MockDatabase  # noqa: E402


def _make_flow(method: str, url: str, headers: Dict[str, str]):
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    flow = MagicMock()
    flow.request = MagicMock()
    flow.request.method = method
    flow.request.url = url
    flow.request.host = parts.hostname or ""
    flow.request.pretty_host = parts.hostname or ""
    flow.request.path = parts.path + (f"?{parts.query}" if parts.query else "")
    flow.request.headers = headers
    flow.request.content = b""
    flow.client_conn = MagicMock()
    flow.client_conn.peername = ("127.0.0.1", 54321)
    flow.response = None
    flow.metadata = {}
    return flow


def _percentile(ordered: List[float], pct: float) -> float:
    if not ordered:
        return 0.0
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def _summarize_latencies(samples: List[float]) -> Dict[str, float | int]:
    if not samples:
        return {"count": 0, "mean_ms": 0.0, "median_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "mean_ms": round(statistics.mean(ordered), 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": _percentile(ordered, 95.0),
        "p99_ms": _percentile(ordered, 99.0),
        "max_ms": round(ordered[-1], 3),
    }


def render_latency_svg(
    all_stats: Dict[str, Any],
    allowed_stats: Dict[str, Any],
    blocked_stats: Dict[str, Any],
    session_count: int,
    out_path: Path,
) -> None:
    """Render standalone SVG chart comparing Mean / Median / p95 / p99 latencies across session types."""
    width, height = 860, 380
    pad_l, pad_r, pad_t, pad_b = 64, 32, 56, 70
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    metrics = [
        ("Mean", "mean_ms"),
        ("Median (p50)", "median_ms"),
        ("p95", "p95_ms"),
        ("p99", "p99_ms"),
    ]
    series = [
        ("All Sessions", all_stats, "#38bdf8"),
        ("Allowed SaaS", allowed_stats, "#10b981"),
        ("Blocked (403)", blocked_stats, "#ef4444"),
    ]
    max_val = max(
        1.0,
        max(float(s[1].get(k, 0.0)) for s in series for _, k in metrics) * 1.15,
    )

    group_w = plot_w / len(metrics)
    bar_w = min(38, group_w / 4.2)

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        '<rect width="100%" height="100%" fill="#0f172a"/>',
        f'<text x="{pad_l}" y="26" fill="#f8fafc" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700">MITM Proxy + Backend Enforcement Latency ({session_count} Sessions)</text>',
        f'<text x="{pad_l}" y="44" fill="#94a3b8" font-family="Segoe UI, Arial, sans-serif" font-size="11">Real APIMonitorProxy.request() + FastAPI ASGI Backend (Local In-Memory MongoDB — Excludes WAN RTT)</text>',
    ]

    for step in range(0, 6):
        val = max_val * step / 5.0
        y = pad_t + plot_h * (1.0 - step / 5.0)
        lines.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{width - pad_r}" y2="{y:.1f}" stroke="#1e293b" stroke-width="1"/>')
        lines.append(f'<text x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#94a3b8" font-family="Segoe UI, Arial, sans-serif" font-size="10">{val:.1f}ms</text>')

    for m_idx, (m_label, m_key) in enumerate(metrics):
        gx = pad_l + m_idx * group_w + group_w / 2
        start_x = gx - (len(series) * bar_w + (len(series) - 1) * 4) / 2
        for s_idx, (_, s_stats, color) in enumerate(series):
            val = float(s_stats.get(m_key, 0.0))
            bh = plot_h * (val / max_val)
            bx = start_x + s_idx * (bar_w + 4)
            by = pad_t + plot_h - bh
            lines.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="3" fill="{color}"/>')
            lines.append(f'<text x="{bx + bar_w / 2:.1f}" y="{by - 4:.1f}" text-anchor="middle" fill="#e2e8f0" font-family="Segoe UI, Arial, sans-serif" font-size="9">{val:.2f}</text>')
        lines.append(f'<text x="{gx:.1f}" y="{pad_t + plot_h + 20}" text-anchor="middle" fill="#cbd5e1" font-family="Segoe UI, Arial, sans-serif" font-size="11">{html.escape(m_label)}</text>')

    ly = height - 20
    for s_idx, (s_label, _, color) in enumerate(series):
        lx = pad_l + s_idx * 170
        lines.append(f'<rect x="{lx}" y="{ly - 9}" width="12" height="10" rx="2" fill="{color}"/>')
        lines.append(f'<text x="{lx + 18}" y="{ly}" fill="#e2e8f0" font-family="Segoe UI, Arial, sans-serif" font-size="11">{html.escape(s_label)}</text>')
    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


async def run_proxy_latency_benchmark(
    total_sessions: int = 1200,
    warmup_sessions: int = 25,
    output_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run N sessions through real APIMonitorProxy + FastAPI ASGI backend."""
    original_db = mongodb.db_client.db
    original_ingestion_key = settings.INGESTION_API_KEY
    original_auto_risk = settings.AUTO_RISK_ENABLED

    db = MockDatabase()
    # The benign download bucket represents already-catalogued low-sensitivity
    # Drive files. Unknown protected resources correctly fail closed in the API.
    for idx in range(total_sessions):
        await db.files.insert_one({
            "file_id": f"report_{idx}",
            "source": "google_drive",
            "sensitivity_score": 0,
        })
    mongodb.db_client.db = db
    settings.INGESTION_API_KEY = "benchmark-internal-ingestion-key"
    settings.AUTO_RISK_ENABLED = False  # Isolate proxy + backend enforcement/ingestion path

    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()

    transport = httpx.ASGITransport(app=fastapi_app)
    headers_base = {"X-Ingestion-Key": settings.INGESTION_API_KEY}

    all_latencies: List[float] = []
    allowed_latencies: List[float] = []
    blocked_latencies: List[float] = []
    blocked_html_count = 0
    blocked_json_count = 0
    errors = 0
    rows_for_csv: List[Dict[str, Any]] = []

    try:
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8000",
            headers=headers_base,
            timeout=10.0,
        ) as client:
            proxy = APIMonitorProxy(backend_url="http://127.0.0.1:8000", client=client)

            def _build_session_flow(i: int):
                bucket = i % 10
                if bucket in (0, 1, 2):
                    # Benign Google Drive metadata/download
                    return "allowed", _make_flow(
                        "GET",
                        f"https://www.googleapis.com/drive/v3/files/doc_{i}",
                        {"Authorization": "Bearer ya29.opaque_benign_token", "Accept": "application/json"},
                    )
                if bucket in (3, 4, 5):
                    # Benign OneDrive Graph read
                    return "allowed", _make_flow(
                        "GET",
                        f"https://graph.microsoft.com/v1.0/me/drive/items/od_{i}",
                        {"Authorization": "Bearer opaque_graph_token", "Accept": "application/json"},
                    )
                if bucket == 6:
                    # Benign SharePoint upload
                    return "allowed", _make_flow(
                        "PUT",
                        f"https://contoso.sharepoint.com/_api/web/files/item_{i}",
                        {"Authorization": "Bearer opaque_sp_token", "Accept": "application/json"},
                    )
                if bucket == 7:
                    # Blocked destructive delete (API client -> JSON 403)
                    return "blocked", _make_flow(
                        "DELETE",
                        f"https://graph.microsoft.com/v1.0/me/drive/items/critical_{i}",
                        {"Authorization": "Bearer invalid.jwt.token", "Accept": "application/json"},
                    )
                if bucket == 8:
                    # Blocked destructive delete (Browser client -> Figure 8 HTML 403)
                    return "blocked", _make_flow(
                        "DELETE",
                        f"https://www.googleapis.com/drive/v3/files/critical_{i}",
                        {
                            "Authorization": "Bearer invalid.jwt.token",
                            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                        },
                    )
                # Bucket 9: Benign download
                return "allowed", _make_flow(
                    "GET",
                    f"https://www.googleapis.com/drive/v3/files/report_{i}?alt=media",
                    {"Authorization": "Bearer ya29.opaque_benign_token", "Accept": "application/json"},
                )

            # Warm-up
            for w in range(warmup_sessions):
                _, flow = _build_session_flow(w)
                await proxy.request(flow)

            wall_start = time.perf_counter()
            for idx in range(total_sessions):
                expected_outcome, flow = _build_session_flow(idx)
                t0 = time.perf_counter()
                try:
                    await proxy.request(flow)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    was_blocked = bool(flow.response is not None and flow.response.status_code == 403)
                    all_latencies.append(elapsed_ms)
                    if was_blocked:
                        blocked_latencies.append(elapsed_ms)
                        ctype = flow.response.headers.get("Content-Type", "")
                        if "text/html" in ctype:
                            blocked_html_count += 1
                        else:
                            blocked_json_count += 1
                    else:
                        allowed_latencies.append(elapsed_ms)
                    if (expected_outcome == "blocked") != was_blocked:
                        errors += 1
                    rows_for_csv.append({
                        "session_index": idx + 1,
                        "expected": expected_outcome,
                        "blocked": was_blocked,
                        "status_code": flow.response.status_code if flow.response else 200,
                        "latency_ms": round(elapsed_ms, 3),
                    })
                except Exception:
                    errors += 1
            wall_seconds = max(1e-6, time.perf_counter() - wall_start)
    finally:
        mongodb.db_client.db = original_db
        settings.INGESTION_API_KEY = original_ingestion_key
        settings.AUTO_RISK_ENABLED = original_auto_risk
        InlineEnforcementEngine.clear_restricted_users()
        InlineEnforcementEngine.clear_sensitive_resources()

    all_stats = _summarize_latencies(all_latencies)
    allowed_stats = _summarize_latencies(allowed_latencies)
    blocked_stats = _summarize_latencies(blocked_latencies)

    report: Dict[str, Any] = {
        "benchmark": "ieee_sec_vc_1200_session_proxy_latency",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "measurement_type": "real_local_proxy_asgi_in_memory_db",
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "proxy_class": "app.proxy.monitor.APIMonitorProxy",
            "backend_transport": "httpx.ASGITransport(app=app.main.app)",
            "database": "in_memory_mock_mongodb",
        },
        "parameters": {
            "warmup_sessions": warmup_sessions,
            "total_sessions": total_sessions,
            "wall_time_seconds": round(wall_seconds, 3),
            "throughput_sessions_per_sec": round(total_sessions / wall_seconds, 2),
            "error_count": errors,
            "error_rate_pct": round((errors / max(1, total_sessions)) * 100.0, 4),
            "blocked_html_responses": blocked_html_count,
            "blocked_json_responses": blocked_json_count,
        },
        "latency": {
            "all_sessions": all_stats,
            "allowed_sessions": allowed_stats,
            "blocked_sessions": blocked_stats,
        },
        "ieee_paper_reference": {
            "simulated_sessions": 1200,
            "avg_end_to_end_latency_ms": 279,
            "download_burst_block_ms": 180,
            "cross_domain_alert_ms": 210,
        },
        "limitations": [
            "Measured using real APIMonitorProxy.request() + real FastAPI ASGI backend, but with an in-memory MockDatabase and without external WAN RTT to MongoDB Atlas or upstream cloud SaaS endpoints.",
            "Distributed production deployments add network RTT (~50-200ms) depending on region and upstream SaaS response times.",
        ],
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        json_path = output_dir / f"proxy_latency_{total_sessions}_{stamp}.json"
        csv_path = output_dir / f"proxy_latency_{total_sessions}_{stamp}.csv"
        svg_path = output_dir / f"proxy_latency_{total_sessions}_{stamp}.svg"

        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["session_index", "expected", "blocked", "status_code", "latency_ms"])
            writer.writeheader()
            writer.writerows(rows_for_csv)
        render_latency_svg(all_stats, allowed_stats, blocked_stats, total_sessions, svg_path)
        report["artifacts"] = {
            "json": str(json_path),
            "csv": str(csv_path),
            "chart_svg": str(svg_path),
        }

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="1,200-Session MITM Proxy & Backend Latency Benchmark")
    parser.add_argument("--sessions", type=int, default=1200)
    parser.add_argument("--warmup", type=int, default=25)
    parser.add_argument("--output-dir", default=str(ROOT / "experiments" / "results"))
    args = parser.parse_args()

    report = asyncio.run(
        run_proxy_latency_benchmark(
            total_sessions=args.sessions,
            warmup_sessions=args.warmup,
            output_dir=Path(args.output_dir),
        )
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
