"""Ablation benchmark runner for cumulative configurations C1 through C6.

Executes experiments strictly in memory without altering production databases,
issuing external network requests, or exposing sensitive data.
"""

from __future__ import annotations

from collections import deque
import csv
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple

from app.behavior.activity_rate import calculate_activity_rate
from app.behavior.anomaly_detector import detect_anomaly
from app.behavior.ewma import initialize_ewma_windows, update_all_ewma_windows
from app.experiments.configs import get_all_configs
from app.experiments.dataset import BenchmarkEvent, generate_benchmark_dataset
from app.experiments.metrics import compute_metrics
from app.experiments.schemas import (
    AblationConfig,
    BenchmarkMetrics,
    BenchmarkReport,
    ConfigurationId,
    ExperimentResult,
)
from app.metadata.vector import LocalVectorDatabase, build_metadata_vector_text
from app.privacy.presidio_analyzer import get_analyzer
from app.privacy.sensitivity import (
    calculate_sensitivity_score,
    classify_entity_sensitivity,
    determine_risk_category,
)
from app.risk.scoring import calculate_combined_risk, normalize_behavioral_deviation

logger = logging.getLogger(__name__)


class AblationBenchmarkRunner:
    """Orchestrates C1-C6 ablation benchmark runs and outputs structured reports."""

    def __init__(
        self,
        seed: int = 42,
        configs: Optional[List[AblationConfig]] = None,
    ):
        self.seed = seed
        self.configs = configs or get_all_configs()
        self._analyzer = get_analyzer()

    def run_configuration(
        self,
        config: AblationConfig,
        dataset: List[BenchmarkEvent],
    ) -> ExperimentResult:
        """Execute a single C1-C6 configuration over the provided dataset."""
        t_start = datetime.now(timezone.utc)
        dataset_id = f"synthetic_seed_{self.seed}_n_{len(dataset)}"

        if not dataset:
            empty_metrics = compute_metrics(0, 0, 0, 0, [])
            return ExperimentResult(
                config_id=config.config_id,
                config_name=config.name,
                modules_active=config.modules_active,
                description=config.description,
                dataset_id=dataset_id,
                status="COMPLETED",
                timestamp=t_start.isoformat(),
                metrics=empty_metrics,
            )

        try:
            # In-memory stores isolated per configuration
            vector_db = LocalVectorDatabase() if config.enable_vector_indexing else None
            if vector_db is not None:
                # Pre-seed offline-discovered sensitive file templates as described in Sec. V-B
                vector_db.insert("tmpl_backup", "critical backup system archive tar production database backup", {"sensitivity_tier": "HIGH_RISK"})
                vector_db.insert("tmpl_creds", "root credentials admin passwords private keys tokens", {"sensitivity_tier": "HIGH_RISK"})
                vector_db.insert("tmpl_payroll", "payroll compensation employee salary aadhaar ssn financial", {"sensitivity_tier": "HIGH_RISK"})

            user_action_counts: Dict[str, int] = {}
            user_ewma_dict: Dict[str, Dict[str, float]] = {}
            user_last_ts: Dict[str, float] = {}
            user_download_timestamps: Dict[str, deque[float]] = {}

            tp = fp = tn = fn = 0
            latencies_ms: List[float] = []
            pii_count = 0
            high_sensitivity_count = 0
            vectors_count = 0
            alerts_count = 0
            slack_count = 0
            jira_count = 0
            cross_platform_count = 0

            for event in dataset:
                t0 = time.perf_counter()

                # --- 1. Cross-Platform Scope Check ---
                is_cross_platform_event = event.saas_app != "google_drive"
                if is_cross_platform_event:
                    cross_platform_count += 1
                    # In C1-C5 (single SaaS baseline), non-monitored SaaS traffic is ignored
                    if not config.enable_cross_platform_saas:
                        t1 = time.perf_counter()
                        latencies_ms.append((t1 - t0) * 1000.0)
                        # Ignored event: If ground truth was an anomaly, it is missed (FN), otherwise TN
                        if event.is_ground_truth_anomaly:
                            fn += 1
                        else:
                            tn += 1
                        continue

                # --- 2. Metadata Vector Indexing (C2-C6) ---
                metadata_match = False
                if config.enable_vector_indexing and vector_db is not None:
                    metadata_payload = {
                        "name": event.resource_name,
                        "resource_name": event.resource_name,
                        "source": event.saas_app,
                    }
                    vector_text = build_metadata_vector_text(metadata_payload)
                    vector_db.insert(event.resource_id, vector_text, metadata_payload)
                    vectors_count += 1

                    # Query semantic metadata similarity to sensitive resource patterns
                    sim_results = vector_db.search(vector_text, top_k=2, exclude_id=event.resource_id)
                    for doc_id, score in sim_results:
                        if score >= 0.35 and doc_id.startswith("tmpl_"):
                            if event.action in ("DELETE", "PERMISSION_CHANGE", "DOWNLOAD"):
                                metadata_match = True

                # --- 3. Content PII & Sensitivity Analysis (C3-C6) ---
                pii_violation = False
                privacy_score = 0.0
                if config.enable_pii_detection and event.content_sample:
                    entities = self._analyzer.analyze(text=event.content_sample)
                    if entities:
                        pii_count += len(entities)
                        high_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "HIGH")
                        mod_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "MODERATE")
                        low_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "LOW")

                        privacy_score = float(calculate_sensitivity_score(high_c, mod_c, low_c))
                        risk_cat = determine_risk_category(int(privacy_score))

                        if risk_cat == "HIGH_RISK":
                            high_sensitivity_count += 1
                        if risk_cat in ("HIGH_RISK", "SENSITIVE"):
                            if event.action in ("DOWNLOAD", "PERMISSION_CHANGE"):
                                pii_violation = True

                # --- 4. Behavioral & Anomaly Detection ---
                behavior_anomaly = False
                behavioral_score = 0.0
                event_ts_sec = event.timestamp.timestamp()

                if config.enable_static_threshold:
                    # C1, C2, C3: Fixed-limit activity counter
                    count = user_action_counts.get(event.user_id, 0) + 1
                    user_action_counts[event.user_id] = count
                    if count > config.static_threshold_limit:
                        behavior_anomaly = True
                        behavioral_score = 75.0

                elif config.enable_ewma_anomaly_detection:
                    # C4, C5, C6: Adaptive EWMA behavioral model with continuous-time interval scaling
                    prev_ts = user_last_ts.get(event.user_id, event_ts_sec - 3600.0)
                    user_last_ts[event.user_id] = event_ts_sec
                    delta_t = max(1.0, event_ts_sec - prev_ts)

                    current_rate = calculate_activity_rate(event_ts_sec, prev_ts)
                    prev_ewma = user_ewma_dict.get(event.user_id) or initialize_ewma_windows(1.0)

                    # Download burst evaluation (>50 downloads in 5 minutes / 300 seconds)
                    burst_info: Optional[Dict[str, Any]] = None
                    if event.action == "DOWNLOAD":
                        dq = user_download_timestamps.setdefault(event.user_id, deque())
                        dq.append(event_ts_sec)
                        while dq and (event_ts_sec - dq[0]) > 300.0:
                            dq.popleft()
                        if len(dq) > 50:
                            burst_info = {"burst_detected": True, "burst_count": len(dq)}

                    # Evaluate anomaly against previous baseline before updating to prevent baseline poisoning
                    finding = detect_anomaly(
                        user_id=event.user_id,
                        event_id=event.event_id,
                        timestamp=event.timestamp,
                        current_rate=current_rate,
                        ewma_dict=prev_ewma,
                        burst_info=burst_info,
                    )
                    if finding.is_anomaly:
                        behavior_anomaly = True
                        behavioral_score = normalize_behavioral_deviation(finding.deviation)

                    # Update adaptive baseline with time-decay; damp updates during anomalies
                    rate_for_baseline = current_rate if not finding.is_anomaly else min(current_rate, 5.0 * prev_ewma.get("1h", 1.0))
                    new_ewma = update_all_ewma_windows(rate_for_baseline, prev_ewma, delta_t_sec=delta_t)
                    user_ewma_dict[event.user_id] = new_ewma

                # --- 5. Anomaly Decision & Combined Risk ---
                if config.enable_combined_risk:
                    combined_risk = calculate_combined_risk(privacy_score, behavioral_score)
                    is_detected = behavior_anomaly or pii_violation or metadata_match or (combined_risk >= 50.0)
                else:
                    is_detected = behavior_anomaly or pii_violation or metadata_match

                # --- 6. Operational Alert Dissemination (C5, C6) ---
                if config.enable_alert_dissemination and is_detected:
                    alerts_count += 1
                    # Disseminate to Slack and Jira for high-severity events
                    is_high_sev = pii_violation or (behavioral_score >= 60.0) or (privacy_score >= 60.0)
                    if is_high_sev:
                        slack_count += 1
                        jira_count += 1

                # --- 7. Confusion Matrix Accounting ---
                if event.is_ground_truth_anomaly and is_detected:
                    tp += 1
                elif not event.is_ground_truth_anomaly and is_detected:
                    fp += 1
                elif not event.is_ground_truth_anomaly and not is_detected:
                    tn += 1
                elif event.is_ground_truth_anomaly and not is_detected:
                    fn += 1

                t1 = time.perf_counter()
                latencies_ms.append((t1 - t0) * 1000.0)

            metrics = compute_metrics(
                true_positives=tp,
                false_positives=fp,
                true_negatives=tn,
                false_negatives=fn,
                latencies_ms=latencies_ms,
                pii_count=pii_count,
                high_sensitivity_count=high_sensitivity_count,
                vectors_count=vectors_count,
                alerts_count=alerts_count,
                slack_count=slack_count,
                jira_count=jira_count,
                cross_platform_count=cross_platform_count,
            )

            return ExperimentResult(
                config_id=config.config_id,
                config_name=config.name,
                modules_active=config.modules_active,
                description=config.description,
                dataset_id=dataset_id,
                status="COMPLETED",
                timestamp=t_start.isoformat(),
                metrics=metrics,
            )

        except Exception as exc:
            logger.exception("Benchmark run failed for configuration %s", config.config_id)
            empty_metrics = compute_metrics(0, 0, 0, 0, [])
            return ExperimentResult(
                config_id=config.config_id,
                config_name=config.name,
                modules_active=config.modules_active,
                description=config.description,
                dataset_id=dataset_id,
                status="FAILED",
                timestamp=t_start.isoformat(),
                metrics=empty_metrics,
                error=str(exc),
            )

    def run_all(
        self,
        dataset: Optional[List[BenchmarkEvent]] = None,
        size_multiplier: int = 1,
    ) -> BenchmarkReport:
        """Run all configurations (C1 through C6) against the identical dataset."""
        if dataset is None:
            dataset = generate_benchmark_dataset(seed=self.seed, size_multiplier=size_multiplier)

        benchmark_id = f"benchmark_c1_c6_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        results: List[ExperimentResult] = []
        comparison_rows: List[Dict[str, Any]] = []

        for config in self.configs:
            res = self.run_configuration(config, dataset)
            results.append(res)
            m = res.metrics
            comparison_rows.append(
                {
                    "Config": res.config_id.value,
                    "Name": res.config_name,
                    "Active Modules": res.modules_active,
                    "Total Events": m.total_events,
                    "TP": m.true_positives,
                    "FP": m.false_positives,
                    "TN": m.true_negatives,
                    "FN": m.false_negatives,
                    "Precision": f"{m.precision * 100:.1f}%",
                    "Recall": f"{m.recall * 100:.1f}%",
                    "F1 Score": f"{m.f1_score * 100:.1f}%",
                    "Accuracy": f"{m.accuracy * 100:.1f}%",
                    "FPR": f"{m.false_positive_rate * 100:.1f}%",
                    "FNR": f"{m.false_negative_rate * 100:.1f}%",
                    "Avg Latency (ms)": f"{m.avg_latency_ms:.2f}",
                    "Vectors": m.vectors_indexed_count,
                    "PII Scanned": m.pii_detected_count,
                    "Alerts": m.alerts_generated_count,
                    "Slack/Jira": f"{m.slack_notifications_count}/{m.jira_tickets_count}",
                }
            )

        return BenchmarkReport(
            benchmark_id=benchmark_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            dataset_id=f"synthetic_seed_{self.seed}_n_{len(dataset)}",
            dataset_size=len(dataset),
            random_seed=self.seed,
            results=results,
            comparison_table=comparison_rows,
        )

    @staticmethod
    def export_results(
        report: BenchmarkReport,
        output_dir: Path | str,
    ) -> Tuple[Path, Path]:
        """Export benchmark report to JSON and CSV formats."""
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        json_file = out_path / f"{report.benchmark_id}.json"
        csv_file = out_path / f"{report.benchmark_id}.csv"

        # 1. Export JSON
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump(report.model_dump(), f, indent=2)

        # 2. Export CSV
        if report.comparison_table:
            keys = list(report.comparison_table[0].keys())
            with open(csv_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=keys)
                writer.writeheader()
                writer.writerows(report.comparison_table)

        return json_file, csv_file
