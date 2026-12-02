"""Controlled Performance & Security Benchmark against IEEE Access 2026 targets.

Measures actual runtime latencies and detection rates on controlled workloads:
  1. End-to-end event processing latency (mean, median, p95)
  2. Download burst (>50 downloads in 5 minutes) detection + inline block latency
  3. Unauthorized / external sharing detection & alert pipeline latency
  4. Permission escalation detection rate across controlled scenarios
  5. Cross-domain file sharing & anomaly detection rate

Compares empirical measurements honestly against the IEEE Access 2026 paper targets
without fabrication.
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

from app.behavior.schemas import BehaviorAnalysisRequest  # noqa: E402
from app.behavior.service import analyze_behavior  # noqa: E402
from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine  # noqa: E402
from app.privacy.sensitivity import (  # noqa: E402
    calculate_sensitivity_score,
    classify_entity_sensitivity,
)
from app.risk.service import analyze_risk  # noqa: E402
from app.risk.schemas import RiskAssessmentRequest  # noqa: E402
from app.services.alerts import create_alerts_from_risk  # noqa: E402
from app.services.inline_enforcement import (  # noqa: E402
    EnforcementDecision,
    InlineEnforcementEngine,
)
from app.services.relationships import get_file_users_mapping  # noqa: E402
from app.services.token_validator import IdentityValidationResult, IdentityValidationStatus  # noqa: E402
from mock_database import MockDatabase  # noqa: E402
import app.database.mongodb as mongodb  # noqa: E402
import app.behavior.baseline as behavior_baseline  # noqa: E402
import app.risk.service as risk_service_mod  # noqa: E402


async def run_controlled_performance_eval(sample_events: int = 100) -> Dict[str, Any]:
    db = MockDatabase()
    # Route repository DB calls strictly to isolated in-memory MockDatabase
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

    # 1. End-to-end event processing latency (PII + EWMA behavior + combined risk)
    e2e_latencies_ms: List[float] = []
    for i in range(sample_events):
        t0 = time.perf_counter()
        text = "Quarterly roadmap review" if i % 5 else "Payroll SSN 123-45-6789"
        entities = pii_engine.analyze(text)
        high_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "HIGH")
        mod_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "MODERATE")
        low_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "LOW")
        priv_score = float(calculate_sensitivity_score(high_c, mod_c, low_c))

        ev_ts = now + timedelta(minutes=2 * i)
        ev_id = f"perf-ev-{i}"
        await db.events.insert_one({
            "event_id": ev_id,
            "user_id": f"perf-user-{i % 4}",
            "action": "ACCESS",
            "saas_app": "google_drive" if i % 2 == 0 else "onedrive",
            "timestamp": ev_ts,
        })
        beh = await analyze_behavior(
            BehaviorAnalysisRequest(user_id=f"perf-user-{i % 4}", event_id=ev_id, timestamp=ev_ts),
            event={"action": "ACCESS"},
        )
        await analyze_risk(
            RiskAssessmentRequest(
                user_id=f"perf-user-{i % 4}",
                event_id=ev_id,
                anomaly_id=beh.anomaly_id,
                timestamp=ev_ts,
            )
        )
        e2e_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    # 2. Download burst (>50 within 5m) detection & inline block latency
    burst_latencies_ms: List[float] = []
    burst_user = "perf-burst-user"
    last_beh = None
    for j in range(52):
        ev_ts = now + timedelta(seconds=j * 2)
        ev_id = f"burst-ev-{j}"
        last_beh = await analyze_behavior(
            BehaviorAnalysisRequest(user_id=burst_user, event_id=ev_id, timestamp=ev_ts),
            event={"action": "DOWNLOAD", "event_type": "file.download"},
        )
    assert last_beh is not None and last_beh.burst_detected is True

    # Measure inline block enforcement latency once user/session trigger fires (25 trials)
    InlineEnforcementEngine.register_restricted_user(burst_user)
    for k in range(25):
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

    # 3. Unauthorized sharing alert generation latency (25 trials)
    sharing_alert_latencies_ms: List[float] = []
    for s_idx in range(25):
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

    # 4. Controlled permission escalation & cross-domain detection rate checks
    esc_detected = 0
    esc_total = 10
    cross_detected = 0
    cross_total = 17
    for idx in range(esc_total):
        fid = f"esc-doc-{idx}"
        await db.files.insert_one({
            "file_id": fid,
            "name": f"board_doc_{idx}.pdf",
            "owner_email": "alice@corp.com",
            "sharing_scope": "private",
            "available": True,
        })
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

    for idx in range(cross_total):
        fid = f"cross-doc-{idx}"
        await db.files.insert_one({
            "file_id": fid,
            "name": f"cross_doc_{idx}.xlsx",
            "owner_email": "alice@corp.com",
            "sharing_scope": "internal",
            "available": True,
        })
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

    sorted_e2e = sorted(e2e_latencies_ms)
    p95_idx = min(len(sorted_e2e) - 1, int(0.95 * len(sorted_e2e)))

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "pii_engine": getattr(pii_engine, "engine_name", "unknown"),
            "database": "in_memory_mock_mongodb",
        },
        "workload": {
            "e2e_events_sample_size": sample_events,
            "burst_block_trials": len(burst_latencies_ms),
            "sharing_alert_trials": len(sharing_alert_latencies_ms),
            "permission_escalation_cases": esc_total,
            "cross_domain_cases": cross_total,
        },
        "measured_metrics": {
            "avg_e2e_event_latency_ms": round(statistics.mean(e2e_latencies_ms), 2),
            "median_e2e_event_latency_ms": round(statistics.median(e2e_latencies_ms), 2),
            "p95_e2e_event_latency_ms": round(sorted_e2e[p95_idx], 2),
            "avg_download_burst_block_ms": round(statistics.mean(burst_latencies_ms), 3),
            "avg_sharing_alert_latency_ms": round(statistics.mean(sharing_alert_latencies_ms), 2),
            "permission_escalation_detection_rate": round(esc_detected / esc_total, 4),
            "cross_domain_detection_rate": round(cross_detected / cross_total, 4),
        },
        "ieee_paper_reference": {
            "avg_event_response_latency_ms": 279,
            "download_burst_blocking_ms": 180,
            "unauthorized_sharing_alert_ms": 210,
            "permission_escalation_detection_rate": 1.0,
            "cross_domain_detection_rate": 0.941,
            "note": "Local measurements exclude WAN RTT to remote MongoDB Atlas and external cloud SaaS APIs.",
        },
    }


def main():
    report = asyncio.run(run_controlled_performance_eval())
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
