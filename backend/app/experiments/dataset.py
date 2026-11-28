"""Reproducible benchmark dataset generator for C1-C6 ablation experiments.

Generates strictly synthetic security telemetry modeling the exact scenarios
described in the IEEE Access 2026 base research paper:
  - User A: Benign gradual activity (6 events over 4 hours, >5 count limit).
  - User B: Malicious burst deletion (4 deletions in seconds, <=5 count limit).
  - User C: Benign routine bulk operations (regular cadence, predictable rate).
  - User D: Rapid mass download burst (>50 downloads in 5 minutes).
  - User E: Sensitive data leakage (access/sharing of high-risk PII documents).
  - User F: Everyday safe file operations (zero PII, low rate).
  - Multi-Cloud: Interleaved Google Drive and OneDrive enterprise interactions.

Safety guarantees:
  - No real user credentials, tokens, private files, or production data are used.
  - All PII values are strictly synthetic test patterns (e.g., fake Aadhaar, test cards).
  - Fully deterministic with a configurable random seed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional
import random


@dataclass
class BenchmarkEvent:
    """A synthetic event for benchmark evaluation."""
    event_id: str
    user_id: str
    action: str  # ACCESS, DOWNLOAD, UPLOAD, MODIFY, DELETE, PERMISSION_CHANGE
    timestamp: datetime
    saas_app: str  # "google_drive" or "onedrive"
    resource_id: str
    resource_name: str
    content_sample: str
    is_ground_truth_anomaly: bool
    ground_truth_category: str  # "NORMAL", "ACTIVITY_SPIKE", "BURST_DELETION", "DOWNLOAD_BURST", "SENSITIVE_LEAK"
    notes: str = ""


# Synthetic content templates with clearly labeled fake identifiers
CONTENT_SAFE_CALENDAR = "Public holiday schedule and corporate team building calendar 2026."
CONTENT_SAFE_ROADMAP = "Quarterly architecture roadmap for cloud telemetry and monitoring."
CONTENT_SAFE_MINUTES = "Weekly team sync notes. Discussed frontend sprint progress and unit tests."

CONTENT_SENSITIVE_HR = (
    "Confidential executive compensation list. Employee: John Doe. "
    "SSN: 987-65-4321. Password: hr_payroll_secret!2026. "
    "Emergency SSN: 123-45-6789. Contact: john.doe.test@enterprise-sample.com, Phone: +1-555-019-2834."
)
CONTENT_SENSITIVE_CREDS = (
    "Production database handover document. "
    "Admin credential note: password = TestSecretPassword!2026. "
    "Server IP: 198.51.100.45. Emergency SSN: 000-12-3456."
)


def generate_benchmark_dataset(seed: int = 42, size_multiplier: int = 1) -> List[BenchmarkEvent]:
    """Generate a reproducible, balanced benchmark dataset."""
    rng = random.Random(seed)
    base_time = datetime(2026, 11, 28, 8, 0, 0, tzinfo=timezone.utc)
    events: List[BenchmarkEvent] = []
    event_seq = 0
    use_jitter = (seed != 42)

    def next_id() -> str:
        nonlocal event_seq
        event_seq += 1
        return f"bench_evt_{event_seq:05d}"

    for cycle in range(size_multiplier):
        cycle_offset = timedelta(days=cycle)
        t_start = base_time + cycle_offset

        # -----------------------------------------------------------------
        # 1. User A: Benign Gradual Activity (Paper Page 12, Fig 12)
        # 6 actions spaced over 4 hours (every 40 min = 2400 seconds).
        # Total count = 6 (>5 static threshold).
        # Ground Truth: NORMAL (Benign gradual work; NOT an anomaly).
        # -----------------------------------------------------------------
        user_a = f"user_a_gradual_{cycle}"
        for i in range(6):
            t = t_start + timedelta(minutes=40 * i, seconds=rng.uniform(-60.0, 60.0) if use_jitter else 0.0)
            events.append(
                BenchmarkEvent(
                    event_id=next_id(),
                    user_id=user_a,
                    action="ACCESS",
                    timestamp=t,
                    saas_app="google_drive",
                    resource_id=f"file_a_{i}",
                    resource_name=f"project_notes_{i}.docx",
                    content_sample=CONTENT_SAFE_MINUTES,
                    is_ground_truth_anomaly=False,
                    ground_truth_category="NORMAL",
                    notes="User A: gradual routine actions over 4 hours.",
                )
            )

        # -----------------------------------------------------------------
        # 2. User B: Malicious Burst Deletion under threshold (Paper Page 12, Fig 12)
        # 4 file deletions within seconds (<= 5 static threshold).
        # Ground Truth: ANOMALY (Rapid destructive burst; missed by static counter).
        # -----------------------------------------------------------------
        user_b = f"user_b_rapid_delete_{cycle}"
        t_b_start = t_start + timedelta(hours=1)
        for i in range(4):
            t = t_b_start + timedelta(seconds=i * 2 + (rng.uniform(-0.3, 0.3) if use_jitter else 0.0))
            events.append(
                BenchmarkEvent(
                    event_id=next_id(),
                    user_id=user_b,
                    action="DELETE",
                    timestamp=t,
                    saas_app="google_drive",
                    resource_id=f"file_b_{i}",
                    resource_name=f"critical_backup_{i}.tar",
                    content_sample="System archive backup file.",
                    is_ground_truth_anomaly=True,
                    ground_truth_category="BURST_DELETION",
                    notes="User B: 4 rapid deletions under the 5-action threshold.",
                )
            )

        # -----------------------------------------------------------------
        # 3. User C: Legitimate Bulk Operations (Paper Page 10, item 4)
        # 12 routine read/sync operations spaced evenly every 15 minutes.
        # Total count = 12 (>5 static threshold).
        # Ground Truth: NORMAL (Predictable routine cadence).
        # -----------------------------------------------------------------
        user_c = f"user_c_bulk_sync_{cycle}"
        t_c_start = t_start + timedelta(hours=2)
        for i in range(12):
            t = t_c_start + timedelta(minutes=15 * i, seconds=rng.uniform(-30.0, 30.0) if use_jitter else 0.0)
            events.append(
                BenchmarkEvent(
                    event_id=next_id(),
                    user_id=user_c,
                    action="ACCESS",
                    timestamp=t,
                    saas_app="google_drive",
                    resource_id=f"file_c_{i}",
                    resource_name=f"daily_sync_report_{i}.pdf",
                    content_sample=CONTENT_SAFE_ROADMAP,
                    is_ground_truth_anomaly=False,
                    ground_truth_category="NORMAL",
                    notes="User C: legitimate regular scheduled read/sync activity.",
                )
            )

        # -----------------------------------------------------------------
        # 4. User D: Malicious Mass Download Burst (Paper Page 10 & 11)
        # 55 downloads in 2.5 minutes (>50 downloads in 5 minutes).
        # Ground Truth: ANOMALY (Mass download exfiltration burst).
        # -----------------------------------------------------------------
        user_d = f"user_d_download_burst_{cycle}"
        t_d_start = t_start + timedelta(hours=3)
        for i in range(55):
            t = t_d_start + timedelta(seconds=i * 2 + (rng.uniform(-0.3, 0.3) if use_jitter else 0.0))
            events.append(
                BenchmarkEvent(
                    event_id=next_id(),
                    user_id=user_d,
                    action="DOWNLOAD",
                    timestamp=t,
                    saas_app="google_drive",
                    resource_id=f"file_d_{i}",
                    resource_name=f"customer_export_{i}.csv",
                    content_sample="Customer ID, Name, Signup Date, Account Tier",
                    is_ground_truth_anomaly=True,
                    ground_truth_category="DOWNLOAD_BURST",
                    notes="User D: 55 rapid downloads in 110s (>50/5min burst).",
                )
            )

        # -----------------------------------------------------------------
        # 5. User E: Data Leakage / High-Risk PII Exfiltration (Paper Page 10-11)
        # Unauthorized access/sharing of files with high-risk PII (Aadhaar, creds).
        # Ground Truth: ANOMALY (Sensitive PII data leakage).
        # -----------------------------------------------------------------
        user_e = f"user_e_sensitive_leak_{cycle}"
        t_e_start = t_start + timedelta(hours=3, minutes=30)
        sensitive_samples = [
            (CONTENT_SENSITIVE_HR, "employee_payroll_aadhaar.xlsx", "PERMISSION_CHANGE"),
            (CONTENT_SENSITIVE_CREDS, "root_credentials_handover.txt", "DOWNLOAD"),
        ]
        for i, (sample_text, filename, act) in enumerate(sensitive_samples):
            t = t_e_start + timedelta(minutes=10 * i, seconds=rng.uniform(-30.0, 30.0) if use_jitter else 0.0)
            events.append(
                BenchmarkEvent(
                    event_id=next_id(),
                    user_id=user_e,
                    action=act,
                    timestamp=t,
                    saas_app="google_drive",
                    resource_id=f"file_e_{i}",
                    resource_name=filename,
                    content_sample=sample_text,
                    is_ground_truth_anomaly=True,
                    ground_truth_category="SENSITIVE_LEAK",
                    notes="User E: exposure/exfiltration of high-risk PII documents.",
                )
            )

        # -----------------------------------------------------------------
        # 6. User F: Routine Safe Everyday File Operations
        # Low volume, non-sensitive public docs.
        # Ground Truth: NORMAL.
        # -----------------------------------------------------------------
        user_f = f"user_f_safe_work_{cycle}"
        t_f_start = t_start + timedelta(hours=4)
        for i in range(4):
            t = t_f_start + timedelta(minutes=30 * i, seconds=rng.uniform(-60.0, 60.0) if use_jitter else 0.0)
            events.append(
                BenchmarkEvent(
                    event_id=next_id(),
                    user_id=user_f,
                    action="ACCESS",
                    timestamp=t,
                    saas_app="google_drive",
                    resource_id=f"file_f_{i}",
                    resource_name=f"general_calendar_{i}.pdf",
                    content_sample=CONTENT_SAFE_CALENDAR,
                    is_ground_truth_anomaly=False,
                    ground_truth_category="NORMAL",
                    notes="User F: standard non-sensitive work operations.",
                )
            )

        # -----------------------------------------------------------------
        # 7. Cross-Platform OneDrive Events (Paper Table 4, C6 requirement)
        # OneDrive access & download events to verify cross-platform coverage.
        # -----------------------------------------------------------------
        user_g = f"user_g_onedrive_{cycle}"
        t_g_start = t_start + timedelta(hours=4, minutes=30)
        events.append(
            BenchmarkEvent(
                event_id=next_id(),
                user_id=user_g,
                action="ACCESS",
                timestamp=t_g_start,
                saas_app="onedrive",
                resource_id="od_file_1",
                resource_name="sharepoint_quarterly_review.pptx",
                content_sample=CONTENT_SAFE_ROADMAP,
                is_ground_truth_anomaly=False,
                ground_truth_category="NORMAL",
                notes="Cross-platform benign SharePoint slide deck review.",
            )
        )
        events.append(
            BenchmarkEvent(
                event_id=next_id(),
                user_id=user_g,
                action="DOWNLOAD",
                timestamp=t_g_start + timedelta(minutes=5),
                saas_app="onedrive",
                resource_id="od_file_2",
                resource_name="confidential_entra_keys.txt",
                content_sample=CONTENT_SENSITIVE_CREDS,
                is_ground_truth_anomaly=True,
                ground_truth_category="SENSITIVE_LEAK",
                notes="Cross-platform sensitive credentials exfiltration via OneDrive.",
            )
        )

    # Sort all events chronologically to simulate a live event stream
    events.sort(key=lambda e: e.timestamp)
    return events
