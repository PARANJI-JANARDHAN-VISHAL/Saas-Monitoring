"""Metric calculation functions for the C1-C6 ablation benchmark suite.

Calculates detection performance, classification confusion matrix, false-alarm
rates, and operational latencies as specified by the IEEE Access 2026 base paper:
  - Precision = TP / (TP + FP)
  - Recall = TP / (TP + FN)
  - F1-Score = 2 * (Precision * Recall) / (Precision + Recall)
  - Accuracy = (TP + TN) / (TP + TN + FP + FN)
  - False Positive Rate (FPR) = FP / (FP + TN)
  - False Negative Rate (FNR) = FN / (TP + FN)
  - Average and Total Latency (ms)
"""

from typing import List
from app.experiments.schemas import BenchmarkMetrics


def compute_metrics(
    true_positives: int,
    false_positives: int,
    true_negatives: int,
    false_negatives: int,
    latencies_ms: List[float],
    pii_count: int = 0,
    high_sensitivity_count: int = 0,
    vectors_count: int = 0,
    alerts_count: int = 0,
    slack_count: int = 0,
    jira_count: int = 0,
    cross_platform_count: int = 0,
) -> BenchmarkMetrics:
    """Calculate and return a structured BenchmarkMetrics object."""
    total_events = true_positives + false_positives + true_negatives + false_negatives

    # Safe precision
    denom_precision = true_positives + false_positives
    precision = (true_positives / denom_precision) if denom_precision > 0 else 0.0

    # Safe recall
    denom_recall = true_positives + false_negatives
    recall = (true_positives / denom_recall) if denom_recall > 0 else 0.0

    # Safe F1
    denom_f1 = precision + recall
    f1_score = (2.0 * precision * recall / denom_f1) if denom_f1 > 0 else 0.0

    # Safe Accuracy
    accuracy = ((true_positives + true_negatives) / total_events) if total_events > 0 else 0.0

    # Safe FPR & FNR
    denom_fpr = false_positives + true_negatives
    fpr = (false_positives / denom_fpr) if denom_fpr > 0 else 0.0

    denom_fnr = true_positives + false_negatives
    fnr = (false_negatives / denom_fnr) if denom_fnr > 0 else 0.0

    # Latency calculations
    total_latency_ms = sum(latencies_ms)
    avg_latency_ms = (total_latency_ms / len(latencies_ms)) if latencies_ms else 0.0

    return BenchmarkMetrics(
        total_events=total_events,
        true_positives=true_positives,
        false_positives=false_positives,
        true_negatives=true_negatives,
        false_negatives=false_negatives,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1_score, 4),
        accuracy=round(accuracy, 4),
        false_positive_rate=round(fpr, 4),
        false_negative_rate=round(fnr, 4),
        total_latency_ms=round(total_latency_ms, 2),
        avg_latency_ms=round(avg_latency_ms, 2),
        detected_anomalies=true_positives + false_positives,
        pii_detected_count=pii_count,
        high_sensitivity_files_count=high_sensitivity_count,
        vectors_indexed_count=vectors_count,
        alerts_generated_count=alerts_count,
        slack_notifications_count=slack_count,
        jira_tickets_count=jira_count,
        cross_platform_events_count=cross_platform_count,
    )
