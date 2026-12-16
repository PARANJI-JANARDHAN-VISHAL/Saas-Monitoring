"""Coverage for explainable role behavior across attributed activity sources."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.behavior.role_analytics import assess_role_activity
from app.core.config import settings
from app.models.event import ActionEnum, EventModel
from app.services.risk_pipeline import evaluate_persisted_endpoint_event
from app.risk.factors import generate_risk_explanation


TRUSTED_SOURCE_METADATA = {
    "endpoint_agent": {"device_id": "device-1"},
    "saas_proxy": {"identity_verified": True},
    "provider_api": {"identity_verified": True},
    "provider_webhook": {"identity_verified": True},
    "sensitive_files": {"event_origin": "app_mediated_action"},
    "application_action": {"event_origin": "app_mediated_action", "identity_verified": True},
}


@pytest.mark.parametrize("source", sorted(TRUSTED_SOURCE_METADATA))
def test_foreign_category_is_detected_for_each_trusted_event_source(source):
    event = {
        "event_id": f"event-{source}",
        "user_id": "local-user-1",
        "device_id": "device-1" if source == "endpoint_agent" else None,
        "source": source,
        "saas_app": "jira" if source == "provider_webhook" else "onedrive",
        "event_type": "file.download",
        "action": "DOWNLOAD",
        "resource_name": "Quarterly finance invoices.xlsx",
        "metadata": TRUSTED_SOURCE_METADATA[source],
    }

    result = assess_role_activity("DEVELOPER", event)

    assert result["role_mismatch"] is True
    assert result["role_anomaly_score"] == 75.0
    assert result["observed_resource_categories"] == ["Finance"]


@pytest.mark.parametrize(
    ("role", "resource_name"),
    [
        ("DEVELOPER", "Engineering source code repository"),
        ("HR", "Employee onboarding benefits"),
        ("FINANCE", "Quarterly finance invoice ledger"),
        ("HR", "Employee payroll records"),
        ("FINANCE", "Payroll payment report"),
    ],
)
def test_role_profile_categories_are_expected_for_matching_roles(role, resource_name):
    event = {
        "user_id": "local-user-1",
        "device_id": "device-1",
        "source": "endpoint_agent",
        "action": "DOWNLOAD",
        "resource_name": resource_name,
    }

    result = assess_role_activity(role, event)

    assert result["role_mismatch"] is False
    assert result["role_anomaly_score"] == 0.0


def test_shared_payroll_category_is_allowed_for_hr_and_finance_but_not_developer():
    event = {
        "user_id": "local-user-1",
        "device_id": "device-1",
        "source": "endpoint_agent",
        "action": "ACCESS",
        "resource_name": "Payroll records",
    }

    assert assess_role_activity("HR", event)["role_mismatch"] is False
    assert assess_role_activity("FINANCE", event)["role_mismatch"] is False
    assert assess_role_activity("DEVELOPER", event)["role_mismatch"] is True


@pytest.mark.parametrize(
    ("source", "metadata"),
    [
        ("saas_proxy", {"identity_verified": False}),
        ("provider_api", {"identity_verified": False}),
        ("provider_webhook", {"identity_verified": False}),
        ("sensitive_files", {"event_origin": "untrusted"}),
    ],
)
def test_unverified_or_untrusted_saas_identity_does_not_create_role_signal(source, metadata):
    result = assess_role_activity(
        "DEVELOPER",
        {
            "user_id": "claimed-user",
            "source": source,
            "action": "DELETE",
            "resource_name": "Finance invoices",
            "metadata": metadata,
        },
    )

    assert result["role_mismatch"] is False


def test_missing_resource_category_and_general_role_produce_no_mismatch():
    attributed_event = {
        "user_id": "local-user-1",
        "device_id": "device-1",
        "source": "endpoint_agent",
        "action": "DOWNLOAD",
        "resource_id": "random-id-123",
    }

    assert assess_role_activity("DEVELOPER", attributed_event)["role_mismatch"] is False
    assert assess_role_activity("GENERAL", {
        **attributed_event,
        "resource_name": "Finance invoices",
    })["role_mismatch"] is False


def test_structured_category_metadata_works_when_provider_omits_resource_name():
    event = {
        "user_id": "local-user-1",
        "source": "provider_api",
        "action": "PERMISSION_CHANGE",
        "metadata": {
            "identity_verified": True,
            "department_category": "Finance",
        },
    }

    result = assess_role_activity("HR", event)

    assert result["role_mismatch"] is True
    assert result["role_anomaly_score"] == 90.0
    assert result["observed_resource_categories"] == ["Finance"]


@pytest.mark.asyncio
async def test_provider_activity_mismatch_flows_into_risk_and_role_alert(db, monkeypatch):
    monkeypatch.setattr(settings, "AUTO_RISK_ENABLED", True)
    user_id = "role-mismatch-user"
    await db.users.insert_one({"user_id": user_id, "business_role": "DEVELOPER"})
    event = EventModel(
        event_id="role-provider-api-event-001",
        user_id=user_id,
        source="provider_api",
        saas_app="google_drive",
        event_type="google_drive.permission_changed",
        action=ActionEnum.PERMISSION_CHANGE,
        resource_id="file-1",
        resource_name="Finance invoices.xlsx",
        metadata={"identity_verified": True},
    ).model_dump()
    await db.events.insert_one(event)

    await evaluate_persisted_endpoint_event(db, event)

    anomaly = await db.anomalies.find_one({"event_id": event["event_id"]})
    assessment = await db.risk_assessments.find_one({"event_id": event["event_id"]})
    alert = await db.alerts.find_one({"event_id": event["event_id"]})
    assert anomaly["role_mismatch"] is True
    assert anomaly["role_anomaly_score"] == 90.0
    assert "ROLE_POLICY_MISMATCH" in assessment["risk_factors"]
    assert alert["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
    assert alert["title"] == "Role-based access mismatch detected"


@pytest.mark.asyncio
async def test_delta_snapshot_does_not_create_ewma_burst_or_alert_noise(db, monkeypatch):
    monkeypatch.setattr(settings, "AUTO_RISK_ENABLED", True)
    user_id = "delta-sync-user"
    await db.users.insert_one({"user_id": user_id, "business_role": "GENERAL"})
    event = EventModel(
        event_id="delta-sync-event-0001",
        user_id=user_id,
        source="provider_api",
        saas_app="onedrive",
        event_type="onedrive.delta_modify",
        action=ActionEnum.MODIFY,
        resource_id="drive-file-1",
        resource_name="Shared project notes.txt",
        metadata={"identity_verified": True, "event_origin": "delta_metadata_state_change"},
    ).model_dump()
    await db.events.insert_one(event)

    await evaluate_persisted_endpoint_event(db, event)

    assert await db.behavior_profiles.count_documents({"user_id": user_id}) == 0
    assert await db.anomalies.count_documents({"event_id": event["event_id"]}) == 0
    assert await db.risk_assessments.count_documents({"event_id": event["event_id"]}) == 0
    assert await db.alerts.count_documents({"event_id": event["event_id"]}) == 0


@pytest.mark.asyncio
async def test_delta_snapshot_keeps_role_mismatch_without_inventing_rate_anomaly(db, monkeypatch):
    monkeypatch.setattr(settings, "AUTO_RISK_ENABLED", True)
    user_id = "delta-role-user"
    await db.users.insert_one({"user_id": user_id, "business_role": "HR"})
    event = EventModel(
        event_id="delta-role-event-0001",
        user_id=user_id,
        source="provider_api",
        saas_app="onedrive",
        event_type="onedrive.delta_permission_change",
        action=ActionEnum.PERMISSION_CHANGE,
        resource_id="drive-file-2",
        resource_name="Quarterly Finance invoices.xlsx",
        metadata={"identity_verified": True, "event_origin": "delta_metadata_state_change"},
    ).model_dump()
    await db.events.insert_one(event)

    await evaluate_persisted_endpoint_event(db, event)

    anomaly = await db.anomalies.find_one({"event_id": event["event_id"]})
    risk = await db.risk_assessments.find_one({"event_id": event["event_id"]})
    assert anomaly["role_mismatch"] is True
    assert anomaly["deviation"] == 1.0
    assert "Activity rate exceeded" not in anomaly["reason"]
    assert "ROLE_POLICY_MISMATCH" in risk["risk_factors"]
    assert await db.behavior_profiles.count_documents({"user_id": user_id}) == 0


@pytest.mark.asyncio
async def test_delayed_provider_activity_does_not_enter_live_rate_baseline(db, monkeypatch):
    monkeypatch.setattr(settings, "AUTO_RISK_ENABLED", True)
    user_id = "delayed-provider-user"
    received_at = datetime.now(timezone.utc)
    await db.users.insert_one({"user_id": user_id, "business_role": "GENERAL"})
    event = EventModel(
        event_id="delayed-provider-event-0001",
        user_id=user_id,
        source="provider_api",
        saas_app="google_drive",
        event_type="google_drive.file_modified",
        action=ActionEnum.MODIFY,
        resource_id="file-delayed",
        resource_name="Shared project notes.txt",
        timestamp=received_at - timedelta(hours=2),
        ingestion_timestamp=received_at,
        metadata={"identity_verified": True, "event_origin": "provider_activity"},
    ).model_dump()

    await evaluate_persisted_endpoint_event(db, event)

    assert await db.behavior_profiles.count_documents({"user_id": user_id}) == 0
    assert await db.anomalies.count_documents({"event_id": event["event_id"]}) == 0
    assert await db.alerts.count_documents({"event_id": event["event_id"]}) == 0


@pytest.mark.asyncio
async def test_recent_provider_activity_uses_provider_occurrence_time(db, monkeypatch):
    monkeypatch.setattr(settings, "AUTO_RISK_ENABLED", True)
    user_id = "recent-provider-user"
    await db.users.insert_one({"user_id": user_id, "business_role": "GENERAL"})
    occurred_at = datetime.now(timezone.utc) - timedelta(seconds=30)
    received_at = occurred_at + timedelta(seconds=2)
    event = EventModel(
        event_id="recent-provider-event-0001",
        user_id=user_id,
        source="provider_api",
        saas_app="google_drive",
        event_type="google_drive.file_modified",
        action=ActionEnum.MODIFY,
        resource_id="file-recent",
        resource_name="Shared project notes.txt",
        timestamp=occurred_at,
        ingestion_timestamp=received_at,
        metadata={"identity_verified": True, "event_origin": "provider_activity"},
    ).model_dump()
    observed = {}

    async def capture_behavior(request, **kwargs):
        observed["timestamp"] = request.timestamp
        return SimpleNamespace(is_anomaly=False)

    monkeypatch.setattr("app.services.risk_pipeline.analyze_behavior", capture_behavior)
    await evaluate_persisted_endpoint_event(db, event)

    assert observed["timestamp"] == occurred_at


def test_role_only_explanation_does_not_claim_rate_spike():
    factors, explanation = generate_risk_explanation(
        0, 90, None, {"is_anomaly": True, "role_mismatch": True,
                      "anomaly_type": "ROLE_ACCESS_MISMATCH", "role_reason": "HR accessed Finance resources.",
                      "reason": "HR accessed Finance resources."},
    )
    assert "ROLE_POLICY_MISMATCH" in factors
    assert explanation.count("HR accessed Finance resources.") == 1
    assert not any("Activity rate exceeded" in line for line in explanation)


def test_mixed_resource_cannot_hide_foreign_category():
    event = {"user_id": "hr-user", "source": "endpoint_agent", "action": "DOWNLOAD",
             "resource_name": "Employee payroll and finance invoices.xlsx"}
    result = assess_role_activity("HR", event)
    assert result["role_mismatch"] is True
    assert result["observed_resource_categories"] == ["Finance"]
    assert assess_role_activity("FINANCE", {**event, "resource_name": "Payroll.xlsx"})["role_mismatch"] is False


@pytest.mark.asyncio
async def test_sensitive_cloud_file_and_role_mismatch_produce_contextual_risk(db, monkeypatch):
    monkeypatch.setattr(settings, "AUTO_RISK_ENABLED", True)
    await db.users.insert_one({"user_id": "hr-context", "business_role": "HR"})
    await db.files.insert_one({"file_id": "drive-file", "source": "google_drive", "name": "Finance invoices.xlsx",
                               "sensitivity_score": 30, "finding_id": "offline-finding"})
    await db.pii_findings.insert_one({"finding_id": "offline-finding", "source": "offline_cloud_analysis",
                                      "user_id": "scanner", "sensitivity_score": 30})
    event = EventModel(event_id="context-event", user_id="hr-context", source="provider_api",
                       saas_app="google_drive", event_type="file.access_observed", action=ActionEnum.ACCESS,
                       resource_id="drive-file", metadata={"identity_verified": True}).model_dump()
    await db.events.insert_one(event)
    await evaluate_persisted_endpoint_event(db, event)
    risk = await db.risk_assessments.find_one({"event_id": "context-event"})
    assert risk["privacy_score"] == 30
    assert risk["combined_score"] >= 50
    assert "ROLE_POLICY_MISMATCH" in risk["risk_factors"]
    assert "CONTEXTUAL_LEAKAGE_RISK" in risk["risk_factors"]
    assert risk["privacy_finding_id"] == "offline-finding"
    assert await db.alerts.find_one({"event_id": "context-event"})
