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
from app.experiments.dataset import (
    BenchmarkEvent,
    DetectorInputEvent,
    ScenarioDatasetSpec,
    generate_benchmark_dataset,
    generate_generalization_datasets,
    split_dataset_for_evaluation,
)
from app.experiments.metrics import compute_metrics, summarize_metric_distribution
from app.experiments.schemas import (
    AblationConfig,
    AggregateConfigStats,
    BenchmarkMetrics,
    BenchmarkReport,
    ConfigurationId,
    ExperimentResult,
    GeneralizationBenchmarkReport,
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

    def _predict_blind(
        self,
        config: AblationConfig,
        inputs: List[DetectorInputEvent],
    ) -> Tuple[Dict[str, bool], List[float], Dict[str, int]]:
        """Run detection strictly on blind DetectorInputEvent objects (no ground-truth labels)."""
        vector_db = LocalVectorDatabase() if config.enable_vector_indexing else None
        if vector_db is not None:
            # Pre-seed offline-discovered sensitive file templates as described in Sec. V-B
            vector_db.insert("tmpl_backup", "critical backup system archive tar production database backup", {"sensitivity_tier": "HIGH_RISK"})
            vector_db.insert("tmpl_creds", "root credentials admin passwords private keys tokens", {"sensitivity_tier": "HIGH_RISK"})
            vector_db.insert("tmpl_payroll", "payroll compensation employee salary aadhaar ssn financial", {"sensitivity_tier": "HIGH_RISK"})

        user_action_counts: Dict[str, int] = {}
        user_ewma_dict: Dict[str, Dict[str, float]] = {}
        user_last_ts: Dict[str, float] = {}
        user_cold_start_pending: Dict[str, bool] = {}
        user_download_timestamps: Dict[str, deque[float]] = {}

        predictions: Dict[str, bool] = {}
        latencies_ms: List[float] = []
        counters = {
            "pii_count": 0,
            "high_sensitivity_count": 0,
            "vectors_count": 0,
            "alerts_count": 0,
            "slack_count": 0,
            "jira_count": 0,
            "cross_platform_count": 0,
            "blocked_count": 0,
        }

        for event in inputs:
            t0 = time.perf_counter()

            # --- 1. Cross-Platform Scope Check ---
            is_cross_platform_event = event.saas_app != "google_drive"
            if is_cross_platform_event:
                counters["cross_platform_count"] += 1
                # In C1-C5 (single SaaS baseline), non-monitored SaaS traffic is not monitored
                if not config.enable_cross_platform_saas:
                    predictions[event.event_id] = False
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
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
                counters["vectors_count"] += 1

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
                    counters["pii_count"] += len(entities)
                    high_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "HIGH")
                    mod_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "MODERATE")
                    low_c = sum(1 for e in entities if classify_entity_sensitivity(e.entity_type) == "LOW")

                    privacy_score = float(calculate_sensitivity_score(high_c, mod_c, low_c))
                    risk_cat = determine_risk_category(int(privacy_score))

                    if risk_cat == "HIGH_RISK":
                        counters["high_sensitivity_count"] += 1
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
                is_first_event = event.user_id not in user_ewma_dict
                prev_ts = user_last_ts.get(event.user_id, event_ts_sec - 3600.0)
                user_last_ts[event.user_id] = event_ts_sec
                delta_t = max(1.0, event_ts_sec - prev_ts)

                current_rate = calculate_activity_rate(event_ts_sec, prev_ts)
                if is_first_event:
                    prev_ewma = initialize_ewma_windows(1.0)
                    user_cold_start_pending[event.user_id] = True
                else:
                    prev_ewma = user_ewma_dict[event.user_id]
                    if user_cold_start_pending.get(event.user_id, False):
                        user_cold_start_pending[event.user_id] = False
                        if delta_t >= 60.0:
                            prev_ewma = initialize_ewma_windows(current_rate)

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

            # --- 5. Anomaly Decision & Combined Risk (strictly detection) ---
            if config.enable_combined_risk:
                combined_risk = calculate_combined_risk(privacy_score, behavioral_score)
                is_detected = behavior_anomaly or pii_violation or metadata_match or (combined_risk >= 50.0)
            else:
                is_detected = behavior_anomaly or pii_violation or metadata_match

            # --- 6. Operational Alert Dissemination (C5, C6) ---
            if config.enable_alert_dissemination and is_detected:
                counters["alerts_count"] += 1
                is_high_sev = pii_violation or (behavioral_score >= 60.0) or (privacy_score >= 60.0)
                if is_high_sev:
                    counters["slack_count"] += 1
                    counters["jira_count"] += 1

            # --- 7. Inline Request Enforcement Counter (C6 only, kept separate from detection) ---
            if config.enable_inline_enforcement and is_detected:
                high_risk_block = (
                    (privacy_score >= 60.0)
                    or (behavioral_score >= 70.0)
                    or (event.action in ("DOWNLOAD", "DELETE", "PERMISSION_CHANGE") and (pii_violation or behavior_anomaly or metadata_match))
                )
                if high_risk_block:
                    counters["blocked_count"] += 1

            predictions[event.event_id] = bool(is_detected)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        return predictions, latencies_ms, counters

    def run_configuration(
        self,
        config: AblationConfig,
        dataset: List[BenchmarkEvent],
        dataset_id_override: Optional[str] = None,
    ) -> ExperimentResult:
        """Execute a single C1-C6 configuration over the provided dataset with label separation."""
        t_start = datetime.now(timezone.utc)
        dataset_id = dataset_id_override or f"synthetic_seed_{self.seed}_n_{len(dataset)}"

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
            inputs, labels = split_dataset_for_evaluation(dataset)
            predictions, latencies_ms, counters = self._predict_blind(config, inputs)

            tp = fp = tn = fn = 0
            for eid, label in labels.items():
                pred = predictions.get(eid, False)
                truth = label.is_ground_truth_anomaly
                if truth and pred:
                    tp += 1
                elif not truth and pred:
                    fp += 1
                elif not truth and not pred:
                    tn += 1
                else:
                    fn += 1

            metrics = compute_metrics(
                true_positives=tp,
                false_positives=fp,
                true_negatives=tn,
                false_negatives=fn,
                latencies_ms=latencies_ms,
                pii_count=counters["pii_count"],
                high_sensitivity_count=counters["high_sensitivity_count"],
                vectors_count=counters["vectors_count"],
                alerts_count=counters["alerts_count"],
                slack_count=counters["slack_count"],
                jira_count=counters["jira_count"],
                cross_platform_count=counters["cross_platform_count"],
                blocked_count=counters["blocked_count"],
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
        dataset_id_override: Optional[str] = None,
    ) -> BenchmarkReport:
        """Run all configurations (C1 through C6) against the identical dataset."""
        if dataset is None:
            dataset = generate_benchmark_dataset(seed=self.seed, size_multiplier=size_multiplier)

        ds_id = dataset_id_override or f"synthetic_seed_{self.seed}_n_{len(dataset)}"
        benchmark_id = f"benchmark_c1_c6_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        results: List[ExperimentResult] = []
        comparison_rows: List[Dict[str, Any]] = []

        for config in self.configs:
            res = self.run_configuration(config, dataset, dataset_id_override=ds_id)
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
                    "Simulated Slack/Jira": f"{m.simulated_slack_notifications_count}/{m.simulated_jira_tickets_count}",
                    "Blocked": m.blocked_actions_count,
                }
            )

        return BenchmarkReport(
            benchmark_id=benchmark_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            dataset_id=ds_id,
            dataset_size=len(dataset),
            random_seed=self.seed,
            results=results,
            comparison_table=comparison_rows,
        )

    def run_generalization_suite(
        self,
        scenarios: Optional[List[ScenarioDatasetSpec]] = None,
    ) -> GeneralizationBenchmarkReport:
        """Independently evaluate C1-C6 across N genuinely diverse deterministic datasets."""
        dataset_specs = scenarios or generate_generalization_datasets()
        per_dataset_reports: List[BenchmarkReport] = []
        dataset_summaries: List[Dict[str, Any]] = []
        total_events_all = 0

        for spec in dataset_specs:
            runner = AblationBenchmarkRunner(seed=spec.seed, configs=self.configs)
            report = runner.run_all(dataset=spec.events, dataset_id_override=spec.dataset_id)
            per_dataset_reports.append(report)
            pos_count = sum(1 for e in spec.events if e.is_ground_truth_anomaly)
            neg_count = len(spec.events) - pos_count
            cc_count = sum(1 for e in spec.events if e.saas_app != "google_drive")
            total_events_all += len(spec.events)
            dataset_summaries.append(
                {
                    "dataset_id": spec.dataset_id,
                    "name": spec.name,
                    "seed": spec.seed,
                    "events": len(spec.events),
                    "anomalies": pos_count,
                    "benign": neg_count,
                    "cross_cloud": cc_count,
                    "unique_users": len({e.user_id for e in spec.events}),
                    "description": spec.description,
                }
            )

        aggregated_stats: List[AggregateConfigStats] = []
        comparison_rows: List[Dict[str, Any]] = []

        for cfg_idx, config in enumerate(self.configs):
            cfg_results = [r.results[cfg_idx].metrics for r in per_dataset_reports]
            p_mean, p_std, p_lo, p_hi = summarize_metric_distribution([m.precision for m in cfg_results])
            r_mean, r_std, r_lo, r_hi = summarize_metric_distribution([m.recall for m in cfg_results])
            f_mean, f_std, f_lo, f_hi = summarize_metric_distribution([m.f1_score for m in cfg_results])
            a_mean, a_std, a_lo, a_hi = summarize_metric_distribution([m.accuracy for m in cfg_results])
            fpr_mean, fpr_std, fpr_lo, fpr_hi = summarize_metric_distribution([m.false_positive_rate for m in cfg_results])

            tot_tp = sum(m.true_positives for m in cfg_results)
            tot_fp = sum(m.false_positives for m in cfg_results)
            tot_tn = sum(m.true_negatives for m in cfg_results)
            tot_fn = sum(m.false_negatives for m in cfg_results)
            tot_ev = sum(m.total_events for m in cfg_results)

            stat = AggregateConfigStats(
                config_id=config.config_id,
                config_name=config.name,
                modules_active=config.modules_active,
                datasets_evaluated=len(per_dataset_reports),
                total_events=tot_ev,
                total_tp=tot_tp,
                total_fp=tot_fp,
                total_tn=tot_tn,
                total_fn=tot_fn,
                precision_mean=p_mean,
                precision_std=p_std,
                precision_ci95_low=p_lo,
                precision_ci95_high=p_hi,
                recall_mean=r_mean,
                recall_std=r_std,
                recall_ci95_low=r_lo,
                recall_ci95_high=r_hi,
                f1_mean=f_mean,
                f1_std=f_std,
                f1_ci95_low=f_lo,
                f1_ci95_high=f_hi,
                accuracy_mean=a_mean,
                accuracy_std=a_std,
                accuracy_ci95_low=a_lo,
                accuracy_ci95_high=a_hi,
                fpr_mean=fpr_mean,
                fpr_std=fpr_std,
                fpr_ci95_low=fpr_lo,
                fpr_ci95_high=fpr_hi,
            )
            aggregated_stats.append(stat)
            comparison_rows.append(
                {
                    "Config": config.config_id.value,
                    "Datasets": len(per_dataset_reports),
                    "Confusion (TP/FP/TN/FN)": f"{tot_tp}/{tot_fp}/{tot_tn}/{tot_fn}",
                    "Precision (Mean±Std)": f"{p_mean*100:.1f}% ± {p_std*100:.1f}%",
                    "Recall (Mean±Std)": f"{r_mean*100:.1f}% ± {r_std*100:.1f}%",
                    "F1 (Mean±Std)": f"{f_mean*100:.1f}% ± {f_std*100:.1f}%",
                    "F1 95% CI": f"[{f_lo:.3f}, {f_hi:.3f}]",
                    "Accuracy (Mean±Std)": f"{a_mean*100:.1f}% ± {a_std*100:.1f}%",
                    "FPR (Mean±Std)": f"{fpr_mean*100:.1f}% ± {fpr_std*100:.1f}%",
                }
            )

        return GeneralizationBenchmarkReport(
            benchmark_id=f"generalization_c1_c6_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            num_datasets=len(per_dataset_reports),
            total_events_across_datasets=total_events_all,
            dataset_summaries=dataset_summaries,
            per_dataset_reports=per_dataset_reports,
            aggregated_stats=aggregated_stats,
            comparison_table=comparison_rows,
        )

    @staticmethod
    def export_generalization_results(
        report: GeneralizationBenchmarkReport,
        output_dir: Path | str,
    ) -> Tuple[Path, Path]:
        """Export generalization report to JSON and CSV formats."""
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        json_file = out_path / f"{report.benchmark_id}.json"
        csv_file = out_path / f"{report.benchmark_id}.csv"
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump(report.model_dump(), f, indent=2)
        if report.comparison_table:
            keys = list(report.comparison_table[0].keys())
            with open(csv_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=keys)
                writer.writeheader()
                writer.writerows(report.comparison_table)
        return json_file, csv_file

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
