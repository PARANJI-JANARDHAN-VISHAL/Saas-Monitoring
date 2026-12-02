"""Reproducible Performance & Latency Validation against IEEE Access 2026 Targets.

Measures real local runtime workloads with explicit:
  - Hardware & software specifications
  - Dataset size & warm-up iteration count
  - Sample counts for sequential (concurrency=1) and concurrent (concurrency=10) passes
  - Separated detection latency, inline blocking latency, and alert generation latency (mean, median, p95)
  - Honest comparison against IEEE Access 2026 paper targets without forcing identical numbers
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
TESTS_DIR = ROOT / "tests"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import app.behavior.baseline as behavior_baseline  # noqa: E402
from app.behavior.schemas import BehaviorAnalysisRequest  # noqa: E402
from app.behavior.service import analyze_behavior  # noqa: E402
import app.database.mongodb as mongodb  # noqa: E402
from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine  # noqa: E402
from app.privacy.sensitivity import (  # noqa: E402
    calculate_sensitivity_score,
    classify_entity_sensitivity,
)
from app.risk.schemas import RiskAssessmentRequest  # noqa: E402
from app.risk.service import analyze_risk  # noqa: E402
import app.risk.service as risk_service_mod  # noqa: E402
from app.services.alerts import create_alerts_from_risk  # noqa: E402
from app.services.inline_enforcement import (  # noqa: E402
    EnforcementDecision,
    InlineEnforcementEngine,
)
from app.services.relationships import get_file_users_mapping  # noqa: E402
from app.services.token_validator import IdentityValidationResult, IdentityValidationStatus  # noqa: E402
from mock_database import MockDatabase  # noqa: E402


def _latency_stats(samples: List[float]) -> Dict[str, float]:
    ordered = sorted(samples)
    p95_idx = min(len(ordered) - 1, max(0, int(0.95 * len(ordered))))
    return {
        "sample_count": len(ordered),
        "mean_ms": round(statistics.mean(ordered), 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_idx], 3),
        "max_ms": round(ordered[-1], 3),
    }


async def run_controlled_performance_eval(
    warmup_events: int = 10,
    sample_events: int = 120,
    concurrency_level: int = 10,
) -> Dict[str, Any]:
    db = MockDatabase()
    mongodb.get_database = lambda: db
    behavior_baseline.get_database = lambda: db
    risk_service_mod.get_database = lambda: db

    InlineEnforcementEngine.clear_restricted_users()
    InlineEnforcementEngine.clear_sensitive_resources()

    try:
        pii_engine = PresidioAnalyzerEngine()
    except Exception:
        pii_engine = RegexAnalyzerEngine()

    now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    async def _process_one(idx: int, prefix: str) -> tuple[float, float]:
        t0 = time.perf_counter()
        text = "Quarterly sprint roadmap notes" if idx % 5 else "Payroll SSN 123-45-6789"
        t_det_start = time.perf_counter()
        entities = pii_engine.analyze(text)
        high_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "HIGH")
        mod_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "MODERATE")
        low_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "LOW")
        _ = calculate_sensitivity_score(high_c, mod_c, low_c)

        ev_ts = now + timedelta(minutes=2 * idx)
        ev_id = f"{prefix}-ev-{idx}"
        uid = f"{prefix}-user-{idx % 6}"
        await db.events.insert_one({
            "event_id": ev_id,
            "user_id": uid,
            "action": "ACCESS",
            "saas_app": "google_drive" if idx % 2 == 0 else "onedrive",
            "timestamp": ev_ts,
        })
        beh = await analyze_behavior(
            BehaviorAnalysisRequest(user_id=uid, event_id=ev_id, timestamp=ev_ts),
            event={"action": "ACCESS"},
        )
        t_det_ms = (time.perf_counter() - t_det_start) * 1000.0
        await analyze_risk(
            RiskAssessmentRequest(user_id=uid, event_id=ev_id, anomaly_id=beh.anomaly_id, timestamp=ev_ts)
        )
        e2e_ms = (time.perf_counter() - t0) * 1000.0
        return e2e_ms, t_det_ms

    # 1. Warm-up phase (excluded from steady-state timings)
    for w_idx in range(warmup_events):
        await _process_one(w_idx, "warmup")

    # 2. Sequential workload (concurrency = 1)
    seq_e2e_ms: List[float] = []
    seq_det_ms: List[float] = []
    for s_idx in range(sample_events):
        e2e, det = await _process_one(s_idx, "seq")
        seq_e2e_ms.append(e2e)
        seq_det_ms.append(det)

    # 3. Concurrent workload (batches of concurrency_level=10)
    conc_e2e_ms: List[float] = []
    conc_batches = 5  # 5 * 10 = 50 concurrent requests
    conc_t0 = time.perf_counter()
    for batch in range(conc_batches):
        batch_results = await asyncio.gather(*[
            _process_one(batch * concurrency_level + offset, "conc")
            for offset in range(concurrency_level)
        ])
        conc_e2e_ms.extend(r[0] for r in batch_results)
    conc_wall_ms = (time.perf_counter() - conc_t0) * 1000.0

    # 4. Download burst (>50 within 5m) inline block latency (30 trials)
    burst_latencies_ms: List[float] = []
    burst_user = "perf-burst-user"
    last_beh = None
    for j in range(52):
        ev_ts = now + timedelta(seconds=j * 2)
        last_beh = await analyze_behavior(
            BehaviorAnalysisRequest(user_id=burst_user, event_id=f"burst-ev-{j}", timestamp=ev_ts),
            event={"action": "DOWNLOAD", "event_type": "file.download"},
        )
    assert last_beh is not None and last_beh.burst_detected is True

    InlineEnforcementEngine.register_restricted_user(burst_user)
    for k in range(30):
        t0 = time.perf_counter()
        decision = await InlineEnforcementEngine.evaluate_request(
            method="GET",
            host="www.googleapis.com",
            path=f"/drive/v3/files/f{k}",
            query="alt=media",
            headers={},
            saas_app="google_drive",
            action="DOWNLOAD",
            resource_id=f"f{k}",
            validation_result=IdentityValidationResult(
                status=IdentityValidationStatus.VERIFIED,
                user_id=burst_user,
                session_id="sess-burst",
                provider="google_drive",
                reason="verified",
            ),
        )
        assert decision.decision == EnforcementDecision.BLOCK
        burst_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    InlineEnforcementEngine.clear_restricted_users()

    # 5. Unauthorized external-sharing alert pipeline latency (30 trials)
    sharing_alert_latencies_ms: List[float] = []
    for s_idx in range(30):
        t0 = time.perf_counter()
        ev_id = f"share-ev-{s_idx}"
        ts = now + timedelta(hours=1, minutes=s_idx)
        await db.events.insert_one({
            "event_id": ev_id,
            "user_id": "share-actor",
            "action": "PERMISSION_CHANGE",
            "saas_app": "onedrive",
            "resource_id": "res-sensitive",
            "timestamp": ts,
            "metadata": {"external_recipients": ["ext@outsider.io"], "sharing_scope": "external"},
        })
        await db.pii_findings.insert_one({
            "finding_id": f"pii-s-{s_idx}",
            "event_id": ev_id,
            "user_id": "share-actor",
            "sensitivity_score": 80.0,
            "category": "HIGH_RISK",
        })
        assessment = await analyze_risk(
            RiskAssessmentRequest(
                user_id="share-actor",
                event_id=ev_id,
                privacy_finding_id=f"pii-s-{s_idx}",
                timestamp=ts,
            )
        )
        await create_alerts_from_risk(db, assessment.model_dump())
        sharing_alert_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    # 6. Controlled permission escalation (10 cases) & cross-domain sharing (17 cases)
    esc_detected = 0
    for idx in range(10):
        fid = f"esc-doc-{idx}"
        await db.files.insert_one({"file_id": fid, "name": f"board_doc_{idx}.pdf", "owner_email": "alice@corp.com", "sharing_scope": "private", "available": True})
        await db.events.insert_one({
            "event_id": f"esc-ev-{idx}",
            "user_id": "bob@corp.com",
            "action": "PERMISSION_CHANGE",
            "resource_id": fid,
            "saas_app": "google_drive",
            "timestamp": now + timedelta(minutes=idx),
            "metadata": {"previous_scope": "private", "sharing_scope": "external", "external_recipients": [f"outsider{idx}@external.net"]},
        })
        lineage = await get_file_users_mapping(db, fid, caller_user_id="admin", caller_role="ADMIN")
        if any(h["escalation"] for h in lineage["permission_history"]):
            esc_detected += 1

    cross_detected = 0
    for idx in range(17):
        fid = f"cross-doc-{idx}"
        await db.files.insert_one({"file_id": fid, "name": f"cross_doc_{idx}.xlsx", "owner_email": "alice@corp.com", "sharing_scope": "internal", "available": True})
        recipient = f"partner{idx}@partner-domain.org"
        await db.events.insert_one({
            "event_id": f"cross-ev-{idx}",
            "user_id": "alice@corp.com",
            "action": "SHARE",
            "resource_id": fid,
            "saas_app": "onedrive" if idx % 2 else "google_drive",
            "timestamp": now + timedelta(minutes=idx),
            "metadata": {"external_recipients": [recipient], "sharing_scope": "external"},
        })
        lineage = await get_file_users_mapping(db, fid, caller_user_id="admin", caller_role="ADMIN")
        if recipient in lineage["external_recipients"]:
            cross_detected += 1

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "pii_engine": getattr(pii_engine, "engine_name", "unknown"),
            "database": "in_memory_mock_mongodb",
        },
        "experimental_parameters": {
            "warmup_events": warmup_events,
            "sequential_sample_count": sample_events,
            "concurrent_sample_count": len(conc_e2e_ms),
            "concurrency_level": concurrency_level,
            "concurrent_wall_ms": round(conc_wall_ms, 2),
            "burst_block_trials": len(burst_latencies_ms),
            "sharing_alert_trials": len(sharing_alert_latencies_ms),
            "total_dataset_events": warmup_events + sample_events + len(conc_e2e_ms) + 52 + 30 + 27,
        },
        "measured_metrics": {
            "sequential_e2e_latency": _latency_stats(seq_e2e_ms),
            "concurrent_e2e_latency": _latency_stats(conc_e2e_ms),
            "detection_latency": _latency_stats(seq_det_ms),
            "blocking_latency": _latency_stats(burst_latencies_ms),
            "alert_latency": _latency_stats(sharing_alert_latencies_ms),
            "permission_escalation_detection_rate": round(esc_detected / 10, 4),
            "cross_domain_detection_rate": round(cross_detected / 17, 4),
        },
        "ieee_paper_reference": {
            "avg_event_response_latency_ms": 279,
            "download_burst_blocking_ms": 180,
            "unauthorized_sharing_alert_ms": 210,
            "permission_escalation_detection_rate": 1.0,
            "cross_domain_detection_rate": 0.941,
            "note": (
                "Local in-memory measurements exclude WAN RTT to MongoDB Atlas, external cloud SaaS API round-trips, "
                "and remote webhook/Jira HTTP latencies (~150-250ms in distributed deployments)."
            ),
        },
    }


def main():
    report = asyncio.run(run_controlled_performance_eval())
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
