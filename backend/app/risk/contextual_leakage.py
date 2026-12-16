"""Pure contextual share-risk policy used by live risk assessment and evals."""

from __future__ import annotations

from typing import Any


SHARE_ACTIONS = frozenset({"SHARE", "PERMISSION_CHANGE"})
EXTERNAL_SCOPES = frozenset({"public", "external", "shared_external"})


def _action_name(value: Any) -> str:
    if hasattr(value, "value"):
        value = value.value
    return str(value or "").rsplit(".", 1)[-1].strip().upper()


def is_external_share_event(event: dict[str, Any] | None, file_doc: dict[str, Any] | None) -> bool:
    """Return true only for a share/permission event with external visibility."""
    if not isinstance(event, dict) or not isinstance(file_doc, dict):
        return False
    if _action_name(event.get("action")) not in SHARE_ACTIONS:
        return False
    scope = str(file_doc.get("sharing_scope") or "").strip().casefold()
    recipients = file_doc.get("external_recipients")
    has_recipients = bool(recipients) and recipients not in ([], (), {})
    return scope in EXTERNAL_SCOPES or has_recipients


def has_contextual_leakage_signal(
    event: dict[str, Any] | None,
    file_doc: dict[str, Any] | None,
    privacy_finding: dict[str, Any] | None,
    anomaly_finding: dict[str, Any] | None,
) -> bool:
    """Combine sensitivity with role mismatch or an external share event."""
    if not isinstance(privacy_finding, dict):
        return False
    try:
        privacy_score = float(privacy_finding.get("sensitivity_score", 0) or 0)
    except (TypeError, ValueError):
        privacy_score = 0.0
    sensitive = privacy_score >= 20 or privacy_finding.get("critical_credentials_detected") is True
    if not sensitive:
        return False
    role_mismatch = isinstance(anomaly_finding, dict) and anomaly_finding.get("role_mismatch") is True
    return role_mismatch or is_external_share_event(event, file_doc)
