"""Pydantic schemas and dataclasses for the C1-C6 ablation benchmark suite.

Adheres strictly to the IEEE Access 2026 base paper:
"SaaS API Monitoring for Data Leakage and Access Anomalies: A Privacy-Aware
and Adaptive Behavioral Analytics Framework for Enterprise Cloud Systems."
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ConfigurationId(str, Enum):
    C1 = "C1"
    C2 = "C2"
    C3 = "C3"
    C4 = "C4"
    C5 = "C5"
    C6 = "C6"


class AblationConfig(BaseModel):
    """Configuration specification for an ablation stage (C1-C6)."""
    config_id: ConfigurationId
    name: str
    description: str
    modules_active: str

    # Component Activation Toggles
    enable_static_threshold: bool = True
    static_threshold_limit: int = 5
    enable_vector_indexing: bool = False
    enable_pii_detection: bool = False
    enable_ewma_anomaly_detection: bool = False
    enable_combined_risk: bool = False
    enable_alert_dissemination: bool = False
    enable_cross_platform_saas: bool = False


class BenchmarkMetrics(BaseModel):
    """Quantitative performance and operational metrics for an experiment run."""
    total_events: int = 0
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0

    # Detection Performance Metrics
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    accuracy: float = 0.0
    false_positive_rate: float = 0.0
    false_negative_rate: float = 0.0

    # Operational Latency Metrics (in milliseconds)
    total_latency_ms: float = 0.0
    avg_latency_ms: float = 0.0

    # Domain-Specific Component Counts
    detected_anomalies: int = 0
    pii_detected_count: int = 0
    high_sensitivity_files_count: int = 0
    vectors_indexed_count: int = 0
    alerts_generated_count: int = 0
    slack_notifications_count: int = 0
    jira_tickets_count: int = 0
    cross_platform_events_count: int = 0


class ExperimentResult(BaseModel):
    """The recorded outcome of running a single C1-C6 configuration."""
    config_id: ConfigurationId
    config_name: str
    modules_active: str
    description: str
    dataset_id: str
    status: str = "COMPLETED"  # "COMPLETED" or "FAILED"
    timestamp: str
    metrics: BenchmarkMetrics
    error: Optional[str] = None


class BenchmarkReport(BaseModel):
    """Complete multi-configuration ablation benchmark report."""
    benchmark_id: str
    timestamp: str
    dataset_id: str
    dataset_size: int
    random_seed: int
    results: List[ExperimentResult]
    comparison_table: List[Dict[str, Any]] = Field(default_factory=list)
