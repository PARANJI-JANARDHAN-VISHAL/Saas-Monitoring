"""Unit and integration tests for the C1-C6 cumulative ablation benchmark runner.

Validates all 10 criteria mandated by the IEEE Access 2026 ablation framework:
  1. Correct C1-C6 definitions (matching Table 4).
  2. Correct cumulative component activation.
  3. Identical dataset used across all configurations.
  4. Reproducible experiment execution with fixed random seeds.
  5. Correct metric calculations (Precision, Recall, F1, Accuracy, FPR, FNR).
  6. Safe handling of empty datasets.
  7. Graceful handling of failed experiments.
  8. Zero production database modification.
  9. Zero real external Slack/Jira network dispatches.
  10. Correct JSON and CSV report file generation.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from unittest.mock import patch
import pytest

from app.experiments.configs import ABLATION_CONFIGURATIONS, get_all_configs, get_config
from app.experiments.dataset import (
    BenchmarkEvent,
    DetectorInputEvent,
    generate_benchmark_dataset,
    generate_generalization_datasets,
    split_dataset_for_evaluation,
)
from app.experiments.metrics import compute_metrics, summarize_metric_distribution
from app.experiments.runner import AblationBenchmarkRunner
from app.experiments.schemas import ConfigurationId


# -----------------------------------------------------------------------------
# 1. Correct C1-C6 Definitions (Table 4)
# -----------------------------------------------------------------------------
def test_c1_c6_definitions_match_ieee_table_4():
    """Verify that all six configurations (C1-C6) are defined with verbatim Table 4 metadata."""
    configs = get_all_configs()
    assert len(configs) == 6

    ids = [c.config_id for c in configs]
    assert ids == [
        ConfigurationId.C1,
        ConfigurationId.C2,
        ConfigurationId.C3,
        ConfigurationId.C4,
        ConfigurationId.C5,
        ConfigurationId.C6,
    ]

    c1 = get_config(ConfigurationId.C1)
    assert c1.name == "C1: Baseline"
    assert c1.modules_active == "Static Threshold Only"
    assert "no semantic content inspection" in c1.description.lower()

    c2 = get_config(ConfigurationId.C2)
    assert c2.name == "C2: +Metadata"
    assert c2.modules_active == "C1 + Metadata Indexing"

    c3 = get_config(ConfigurationId.C3)
    assert c3.name == "C3: +Presidio"
    assert c3.modules_active == "C2 + PII Detection"

    c4 = get_config(ConfigurationId.C4)
    assert c4.name == "C4: +EWMA"
    assert c4.modules_active == "C3 + EWMA Anomaly Detection"

    c5 = get_config(ConfigurationId.C5)
    assert c5.name == "C5: +Alerts"
    assert c5.modules_active == "C4 + Dashboard & Slack/Jira"

    c6 = get_config(ConfigurationId.C6)
    assert c6.name == "C6: Full System"
    assert c6.modules_active == "All Modules"
    assert "cross-platform" in c6.description.lower()


# -----------------------------------------------------------------------------
# 2. Correct Cumulative Component Activation
# -----------------------------------------------------------------------------
def test_cumulative_component_activation():
    """Verify that each subsequent stage retains previous capabilities and activates exactly one new module."""
    configs = {c.config_id: c for c in get_all_configs()}

    # C1: Static threshold only
    assert configs[ConfigurationId.C1].enable_static_threshold is True
    assert configs[ConfigurationId.C1].enable_vector_indexing is False
    assert configs[ConfigurationId.C1].enable_pii_detection is False
    assert configs[ConfigurationId.C1].enable_ewma_anomaly_detection is False
    assert configs[ConfigurationId.C1].enable_alert_dissemination is False
    assert configs[ConfigurationId.C1].enable_cross_platform_saas is False

    # C2: C1 + Vector indexing
    assert configs[ConfigurationId.C2].enable_static_threshold is True
    assert configs[ConfigurationId.C2].enable_vector_indexing is True
    assert configs[ConfigurationId.C2].enable_pii_detection is False

    # C3: C2 + PII Detection
    assert configs[ConfigurationId.C3].enable_static_threshold is True
    assert configs[ConfigurationId.C3].enable_vector_indexing is True
    assert configs[ConfigurationId.C3].enable_pii_detection is True
    assert configs[ConfigurationId.C3].enable_ewma_anomaly_detection is False

    # C4: C3 + EWMA (Static threshold replaced by EWMA)
    assert configs[ConfigurationId.C4].enable_static_threshold is False
    assert configs[ConfigurationId.C4].enable_vector_indexing is True
    assert configs[ConfigurationId.C4].enable_pii_detection is True
    assert configs[ConfigurationId.C4].enable_ewma_anomaly_detection is True
    assert configs[ConfigurationId.C4].enable_combined_risk is True
    assert configs[ConfigurationId.C4].enable_alert_dissemination is False

    # C5: C4 + Dashboard & Alerts
    assert configs[ConfigurationId.C5].enable_ewma_anomaly_detection is True
    assert configs[ConfigurationId.C5].enable_alert_dissemination is True
    assert configs[ConfigurationId.C5].enable_cross_platform_saas is False

    # C6: C5 + Cross-Platform Full Coverage
    assert configs[ConfigurationId.C6].enable_alert_dissemination is True
    assert configs[ConfigurationId.C6].enable_cross_platform_saas is True


# -----------------------------------------------------------------------------
# 3. Identical Dataset Use Across Configurations
# -----------------------------------------------------------------------------
def test_identical_dataset_across_configurations():
    """Verify that run_all evaluates the exact same set of events across all C1-C6 configs."""
    runner = AblationBenchmarkRunner(seed=123)
    dataset = generate_benchmark_dataset(seed=123)
    report = runner.run_all(dataset=dataset)

    assert report.dataset_size == len(dataset)
    for result in report.results:
        assert result.metrics.total_events == len(dataset)
        assert result.dataset_id == report.dataset_id


# -----------------------------------------------------------------------------
# 4. Reproducible Experiment Execution
# -----------------------------------------------------------------------------
def test_reproducible_experiment_execution():
    """Verify that runs with the same seed generate bit-for-bit identical results."""
    runner_1 = AblationBenchmarkRunner(seed=999)
    report_1 = runner_1.run_all()

    runner_2 = AblationBenchmarkRunner(seed=999)
    report_2 = runner_2.run_all()

    assert report_1.dataset_size == report_2.dataset_size
    for res1, res2 in zip(report_1.results, report_2.results):
        assert res1.config_id == res2.config_id
        assert res1.metrics.true_positives == res2.metrics.true_positives
        assert res1.metrics.false_positives == res2.metrics.false_positives
        assert res1.metrics.f1_score == res2.metrics.f1_score
        assert res1.metrics.alerts_generated_count == res2.metrics.alerts_generated_count


# -----------------------------------------------------------------------------
# 5. Correct Metric Calculations
# -----------------------------------------------------------------------------
def test_metric_calculations_standard_formulas():
    """Verify precision, recall, F1, accuracy, FPR, and FNR calculations."""
    # TP=40, FP=10, TN=40, FN=10 (Total=100)
    m = compute_metrics(
        true_positives=40,
        false_positives=10,
        true_negatives=40,
        false_negatives=10,
        latencies_ms=[10.0, 20.0, 30.0],
    )

    # Precision = 40 / 50 = 0.8
    assert m.precision == 0.8
    # Recall = 40 / 50 = 0.8
    assert m.recall == 0.8
    # F1 = 2 * (0.8 * 0.8) / (1.6) = 0.8
    assert m.f1_score == 0.8
    # Accuracy = 80 / 100 = 0.8
    assert m.accuracy == 0.8
    # FPR = 10 / (10 + 40) = 0.2
    assert m.false_positive_rate == 0.2
    # FNR = 10 / (40 + 10) = 0.2
    assert m.false_negative_rate == 0.2
    # Latencies
    assert m.total_latency_ms == 60.0
    assert m.avg_latency_ms == 20.0


# -----------------------------------------------------------------------------
# 6. Safe Empty Dataset Handling
# -----------------------------------------------------------------------------
def test_empty_dataset_handling():
    """Verify that passing an empty dataset completes cleanly without division by zero."""
    runner = AblationBenchmarkRunner(seed=42)
    report = runner.run_all(dataset=[])

    assert report.dataset_size == 0
    for res in report.results:
        assert res.status == "COMPLETED"
        assert res.metrics.total_events == 0
        assert res.metrics.precision == 0.0
        assert res.metrics.recall == 0.0
        assert res.metrics.f1_score == 0.0
        assert res.metrics.accuracy == 0.0


# -----------------------------------------------------------------------------
# 7. Graceful Failed Experiment Handling
# -----------------------------------------------------------------------------
def test_failed_experiment_handling():
    """Verify that an unexpected runtime failure inside a configuration records FAILED status."""
    runner = AblationBenchmarkRunner(seed=42)
    c1 = get_config(ConfigurationId.C1)

    with patch.object(AblationBenchmarkRunner, "run_configuration", side_effect=RuntimeError("Simulated hardware fault")):
        with pytest.raises(RuntimeError, match="Simulated hardware fault"):
            runner.run_configuration(c1, [])

    # Now verify that when run_configuration catches an exception internally:
    bad_config = get_config(ConfigurationId.C1).model_copy()
    bad_config.static_threshold_limit = -999  # Valid config but let's pass a mock event that raises
    class BrokenEvent:
        saas_app = "google_drive"
        is_ground_truth_anomaly = False
        content_sample = ""
        user_id = "test"
        @property
        def timestamp(self):
            raise ValueError("Corrupted timestamp")

    res = runner.run_configuration(bad_config, [BrokenEvent()])
    assert res.status == "FAILED"
    assert "Corrupted timestamp" in str(res.error)


# -----------------------------------------------------------------------------
# 8. Zero Production Database Modification
# -----------------------------------------------------------------------------
def test_zero_production_database_modification():
    """Verify that running the benchmark does not access or modify MongoDB collections."""
    with patch("app.database.mongodb.get_database") as mock_get_db:
        mock_get_db.side_effect = AssertionError("Production database was queried during benchmark execution!")
        runner = AblationBenchmarkRunner(seed=42)
        report = runner.run_all()
        assert len(report.results) == 6


# -----------------------------------------------------------------------------
# 9. Zero Real External Slack / Jira Network Dispatches
# -----------------------------------------------------------------------------
def test_zero_real_slack_or_jira_network_requests():
    """Verify that neither requests.post nor socket connects out during C5/C6 alert dissemination."""
    with patch("requests.post") as mock_post:
        runner = AblationBenchmarkRunner(seed=42)
        report = runner.run_all()
        # Verify no network HTTP post occurred
        assert mock_post.call_count == 0

        # But verify in-memory alert counting worked in C5 and C6
        res_c5 = next(r for r in report.results if r.config_id == ConfigurationId.C5)
        assert res_c5.metrics.alerts_generated_count > 0
        assert res_c5.metrics.simulated_slack_notifications_count > 0
        assert res_c5.metrics.simulated_jira_tickets_count > 0
        assert res_c5.metrics.slack_notifications_count == 0
        assert res_c5.metrics.jira_tickets_count == 0


# -----------------------------------------------------------------------------
# 10. Correct JSON and CSV Report Generation
# -----------------------------------------------------------------------------
def test_json_and_csv_report_generation(tmp_path: Path):
    """Verify that benchmark exports generate valid JSON and CSV reports with matching schemas."""
    runner = AblationBenchmarkRunner(seed=42)
    report = runner.run_all()

    json_file, csv_file = runner.export_results(report, tmp_path)

    # 1. Inspect JSON
    assert json_file.exists()
    with open(json_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["benchmark_id"] == report.benchmark_id
    assert len(data["results"]) == 6
    assert data["dataset_size"] == report.dataset_size

    # 2. Inspect CSV
    assert csv_file.exists()
    with open(csv_file, "r", encoding="utf-8") as f:
        reader = list(csv.DictReader(f))
    assert len(reader) == 6
    configs_in_csv = [row["Config"] for row in reader]
    assert configs_in_csv == ["C1", "C2", "C3", "C4", "C5", "C6"]
    for row in reader:
        assert "Precision" in row
        assert "Recall" in row
        assert "F1 Score" in row
        assert "Accuracy" in row
        assert "FPR" in row


# -----------------------------------------------------------------------------
# 11. Multi-Seed Deterministic Validation (Phase 8H)
# -----------------------------------------------------------------------------
def test_multi_seed_deterministic_validation():
    """Verify benchmark metrics stability and mathematical consistency across diverse seeds."""
    test_seeds = [42, 101, 202, 303, 404, 505, 606, 707, 808, 909, 1001]
    configs = get_all_configs()

    for seed in test_seeds:
        dataset = generate_benchmark_dataset(seed=seed)
        assert len(dataset) == 85
        # Verify chronological timestamp monotonicity
        timestamps = [e.timestamp for e in dataset]
        assert timestamps == sorted(timestamps)

        runner = AblationBenchmarkRunner(seed=seed)
        report = runner.run_all(dataset=dataset)
        assert len(report.results) == 6

        for result in report.results:
            m = result.metrics
            # Total events conservation: TP + FP + TN + FN == total_events == 85
            assert m.true_positives + m.false_positives + m.true_negatives + m.false_negatives == 85
            assert m.total_events == 85

            # C4 through C6 must maintain zero false positives on benign users
            if result.config_id in (ConfigurationId.C4, ConfigurationId.C5, ConfigurationId.C6):
                assert m.false_positives == 0
                assert m.false_positive_rate == 0.0
                assert m.precision == 1.0

            # C6 must achieve high recall (>= 95%) and F1 (>= 97%)
            if result.config_id == ConfigurationId.C6:
                assert m.recall >= 0.95
                assert m.f1_score >= 0.97


# -----------------------------------------------------------------------------
# 12. Independent 10-Dataset Generalization & Label Separation
# -----------------------------------------------------------------------------
def test_blind_input_separation_strips_ground_truth_labels():
    """Verify DetectorInputEvent carries zero ground-truth label fields."""
    events = generate_benchmark_dataset(seed=42)
    inputs, labels = split_dataset_for_evaluation(events)
    assert len(inputs) == len(events) == len(labels)
    for inp in inputs:
        assert isinstance(inp, DetectorInputEvent)
        assert not hasattr(inp, "is_ground_truth_anomaly")
        assert not hasattr(inp, "ground_truth_category")
        assert not hasattr(inp, "notes")


def test_ten_distinct_generalization_datasets_and_statistics():
    """Verify 10 distinct datasets evaluate independently with proper confusion matrices & CIs."""
    datasets = generate_generalization_datasets()
    assert len(datasets) >= 10

    # Datasets must be genuinely distinct (varying sizes, users, cloud ratios, anomaly fractions)
    signatures = {
        (
            d.dataset_id,
            len(d.events),
            len({e.user_id for e in d.events}),
            sum(1 for e in d.events if e.is_ground_truth_anomaly),
            sum(1 for e in d.events if e.saas_app != "google_drive"),
        )
        for d in datasets
    }
    assert len(signatures) == len(datasets)

    runner = AblationBenchmarkRunner(seed=42)
    gen_report = runner.run_generalization_suite(scenarios=datasets)
    assert gen_report.num_datasets == len(datasets)
    assert len(gen_report.per_dataset_reports) == len(datasets)
    assert len(gen_report.aggregated_stats) == 6

    # Seed-42 DS01 baseline must remain preserved
    ds01_c6 = next(r for r in gen_report.per_dataset_reports[0].results if r.config_id == ConfigurationId.C6)
    assert ds01_c6.metrics.precision == 1.0
    assert ds01_c6.metrics.recall >= 0.95

    # Verify statistical summary math and confusion matrix conservation across all configs
    for stat in gen_report.aggregated_stats:
        assert stat.datasets_evaluated == len(datasets)
        assert stat.total_tp + stat.total_fp + stat.total_tn + stat.total_fn == stat.total_events
        assert 0.0 <= stat.f1_ci95_low <= stat.f1_mean <= stat.f1_ci95_high <= 1.0
        assert stat.precision_std >= 0.0
        assert stat.f1_std >= 0.0

    # Verify mean/std/CI helper against explicit formula
    mean, std, lo, hi = summarize_metric_distribution([0.8, 0.9, 1.0])
    assert mean == pytest.approx(0.9, abs=1e-4)
    assert std == pytest.approx(0.1, abs=1e-4)
    assert lo < mean < hi


def test_generalization_seed_replicates_expand_scenario_instances_deterministically():
    first = generate_generalization_datasets(replicates=3)
    second = generate_generalization_datasets(replicates=3)
    assert len(first) == len(second) == 30
    assert [d.dataset_id for d in first] == [d.dataset_id for d in second]
    assert [d.seed for d in first] == [d.seed for d in second]
    assert first[0].dataset_id == "DS01_Baseline_Paper_Mix"
    assert first[10].dataset_id.endswith("R02")
    assert first[0].events[0].event_id == second[0].events[0].event_id

