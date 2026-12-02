"""Centralized definitions of the C1-C6 cumulative ablation configurations.

Transcribed directly from Table 4 and Section V-F (Ablation Studies) of:
"SaaS API Monitoring for Data Leakage and Access Anomalies: A Privacy-Aware
and Adaptive Behavioral Analytics Framework for Enterprise Cloud Systems"
(IEEE Access 2026, Vol. 14, pp. 59717-59718).
"""

from typing import Dict, List
from app.experiments.schemas import AblationConfig, ConfigurationId


ABLATION_CONFIGURATIONS: Dict[ConfigurationId, AblationConfig] = {
    ConfigurationId.C1: AblationConfig(
        config_id=ConfigurationId.C1,
        name="C1: Baseline",
        modules_active="Static Threshold Only",
        description="Fixed-limit activity counter; no semantic content inspection.",
        enable_static_threshold=True,
        static_threshold_limit=5,
        enable_vector_indexing=False,
        enable_pii_detection=False,
        enable_ewma_anomaly_detection=False,
        enable_combined_risk=False,
        enable_alert_dissemination=False,
        enable_cross_platform_saas=False,
    ),
    ConfigurationId.C2: AblationConfig(
        config_id=ConfigurationId.C2,
        name="C2: +Metadata",
        modules_active="C1 + Metadata Indexing",
        description="Vector database indexing of file metadata; enables similarity search.",
        enable_static_threshold=True,
        static_threshold_limit=5,
        enable_vector_indexing=True,
        enable_pii_detection=False,
        enable_ewma_anomaly_detection=False,
        enable_combined_risk=False,
        enable_alert_dissemination=False,
        enable_cross_platform_saas=False,
    ),
    ConfigurationId.C3: AblationConfig(
        config_id=ConfigurationId.C3,
        name="C3: +Presidio",
        modules_active="C2 + PII Detection",
        description="Microsoft Presidio module added for real-time PII scanning and privacy scoring.",
        enable_static_threshold=True,
        static_threshold_limit=5,
        enable_vector_indexing=True,
        enable_pii_detection=True,
        enable_ewma_anomaly_detection=False,
        enable_combined_risk=False,
        enable_alert_dissemination=False,
        enable_cross_platform_saas=False,
    ),
    ConfigurationId.C4: AblationConfig(
        config_id=ConfigurationId.C4,
        name="C4: +EWMA",
        modules_active="C3 + EWMA Anomaly Detection",
        description="Adaptive behavioral model replaces static threshold for anomaly scoring.",
        enable_static_threshold=False,  # Replaced by EWMA adaptive behavioral model
        static_threshold_limit=5,
        enable_vector_indexing=True,
        enable_pii_detection=True,
        enable_ewma_anomaly_detection=True,
        enable_combined_risk=True,
        enable_alert_dissemination=False,
        enable_cross_platform_saas=False,
    ),
    ConfigurationId.C5: AblationConfig(
        config_id=ConfigurationId.C5,
        name="C5: +Alerts",
        modules_active="C4 + Dashboard & Slack/Jira",
        description="Centralized dashboard and automated alert dissemination integrated.",
        enable_static_threshold=False,
        static_threshold_limit=5,
        enable_vector_indexing=True,
        enable_pii_detection=True,
        enable_ewma_anomaly_detection=True,
        enable_combined_risk=True,
        enable_alert_dissemination=True,
        enable_cross_platform_saas=False,
    ),
    ConfigurationId.C6: AblationConfig(
        config_id=ConfigurationId.C6,
        name="C6: Full System",
        modules_active="All Modules",
        description="Complete framework with all components and cross-platform SaaS coverage.",
        enable_static_threshold=False,
        static_threshold_limit=5,
        enable_vector_indexing=True,
        enable_pii_detection=True,
        enable_ewma_anomaly_detection=True,
        enable_combined_risk=True,
        enable_alert_dissemination=True,
        enable_cross_platform_saas=True,
        enable_inline_enforcement=True,
    ),
}


def get_config(config_id: str | ConfigurationId) -> AblationConfig:
    """Retrieve configuration by enum or string identifier ('C1'..'C6')."""
    if isinstance(config_id, str):
        config_id = ConfigurationId(config_id.upper())
    if config_id not in ABLATION_CONFIGURATIONS:
        raise KeyError(f"Unknown configuration ID: {config_id}")
    return ABLATION_CONFIGURATIONS[config_id]


def get_all_configs() -> List[AblationConfig]:
    """Return all C1-C6 configurations in sequential cumulative order."""
    return [
        ABLATION_CONFIGURATIONS[ConfigurationId.C1],
        ABLATION_CONFIGURATIONS[ConfigurationId.C2],
        ABLATION_CONFIGURATIONS[ConfigurationId.C3],
        ABLATION_CONFIGURATIONS[ConfigurationId.C4],
        ABLATION_CONFIGURATIONS[ConfigurationId.C5],
        ABLATION_CONFIGURATIONS[ConfigurationId.C6],
    ]
