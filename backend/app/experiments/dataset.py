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
from typing import Dict, List, Optional, Tuple
import random


@dataclass
class DetectorInputEvent:
    """Blind detector input event: strictly excludes ground-truth labels and notes."""
    event_id: str
    user_id: str
    action: str  # ACCESS, DOWNLOAD, UPLOAD, MODIFY, DELETE, PERMISSION_CHANGE
    timestamp: datetime
    saas_app: str  # "google_drive" or "onedrive"
    resource_id: str
    resource_name: str
    content_sample: str


@dataclass(frozen=True)
class GroundTruthLabel:
    """External ground-truth label stored separately from detector inputs."""
    event_id: str
    is_ground_truth_anomaly: bool
    ground_truth_category: str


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


@dataclass
class ScenarioDatasetSpec:
    """Metadata + event sequence for an independent synthetic scenario dataset."""
    dataset_id: str
    name: str
    description: str
    seed: int
    events: List[BenchmarkEvent]


def split_dataset_for_evaluation(
    events: List[BenchmarkEvent],
) -> Tuple[List[DetectorInputEvent], Dict[str, GroundTruthLabel]]:
    """Separate blind detector inputs from ground-truth labels to guarantee zero label leakage."""
    inputs: List[DetectorInputEvent] = []
    labels: Dict[str, GroundTruthLabel] = {}
    for idx, ev in enumerate(events):
        eid = getattr(ev, "event_id", f"evt_{idx}")
        inputs.append(
            DetectorInputEvent(
                event_id=eid,
                user_id=getattr(ev, "user_id", "unknown"),
                action=getattr(ev, "action", "ACCESS"),
                timestamp=ev.timestamp,
                saas_app=getattr(ev, "saas_app", "google_drive"),
                resource_id=getattr(ev, "resource_id", ""),
                resource_name=getattr(ev, "resource_name", ""),
                content_sample=getattr(ev, "content_sample", ""),
            )
        )
        labels[eid] = GroundTruthLabel(
            event_id=eid,
            is_ground_truth_anomaly=bool(getattr(ev, "is_ground_truth_anomaly", False)),
            ground_truth_category=getattr(ev, "ground_truth_category", "NORMAL"),
        )
    return inputs, labels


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


# Additional deterministic synthetic text fixtures across sensitivity spectrum
CONTENT_LOW_SENS_NETWORK = (
    "Diagnostic access log summary. Client host IP 198.51.100.14 reached CDN node "
    "with server IP 203.0.113.88 on port 443. Latency 21ms."
)
CONTENT_MODERATE_SENS_CONTACT = (
    "Quarterly partner directory: Contact Alex Rivera at alex.rivera@partner.example, "
    "office phone +1-415-555-0142. Second contact Priya Nair, priya.nair@vendor.example, "
    "phone +1-415-555-0199."
)
CONTENT_HIGH_SENS_FINANCE = (
    "Board tax filing export. Tax ID SSN 123-45-6789, Secondary SSN 987-65-4321, "
    "Corporate Card 4111-1111-1111-1111, Backup Card 5500-0000-0000-0004, "
    "Aadhaar 2345 6789 0123, Vault password=FinVault!2026."
)


class _EventStreamBuilder:
    """Helper to construct deterministic chronological event streams."""

    def __init__(self, prefix: str, base_time: datetime):
        self.prefix = prefix
        self.base_time = base_time
        self._seq = 0
        self.events: List[BenchmarkEvent] = []

    def add(
        self,
        *,
        user_id: str,
        action: str,
        offset: timedelta,
        saas_app: str,
        resource_id: str,
        resource_name: str,
        content_sample: str,
        is_anomaly: bool,
        category: str,
        notes: str = "",
    ) -> None:
        self._seq += 1
        self.events.append(
            BenchmarkEvent(
                event_id=f"{self.prefix}_{self._seq:05d}",
                user_id=user_id,
                action=action,
                timestamp=self.base_time + offset,
                saas_app=saas_app,
                resource_id=resource_id,
                resource_name=resource_name,
                content_sample=content_sample,
                is_ground_truth_anomaly=is_anomaly,
                ground_truth_category=category,
                notes=notes,
            )
        )

    def sorted_events(self) -> List[BenchmarkEvent]:
        return sorted(self.events, key=lambda e: e.timestamp)


def _ds02_engineering_burst_and_coldstart(seed: int = 107) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds02", datetime(2026, 10, 5, 9, 0, 0, tzinfo=timezone.utc))
    # 4 benign developers performing 14-18 spaced operations over 5 hours
    for d in range(4):
        n_ops = 14 + (d % 3) * 2
        for i in range(n_ops):
            act = ("ACCESS", "UPLOAD", "MODIFY")[i % 3]
            b.add(
                user_id=f"dev_{d}",
                action=act,
                offset=timedelta(minutes=20 * i + d * 3, seconds=rng.randint(-45, 45)),
                saas_app="google_drive" if i % 4 != 0 else "onedrive",
                resource_id=f"repo_artifact_{d}_{i}",
                resource_name=f"service_module_{i}.md",
                content_sample=CONTENT_SAFE_ROADMAP,
                is_anomaly=False,
                category="NORMAL",
            )
    # 8 cold-start onboarding users (1-2 safe events each)
    for c in range(8):
        b.add(
            user_id=f"onboard_{c}",
            action="ACCESS",
            offset=timedelta(hours=1, minutes=c * 14),
            saas_app="google_drive" if c % 2 == 0 else "onedrive",
            resource_id=f"handbook_{c}",
            resource_name="onboarding_handbook.pdf",
            content_sample=CONTENT_SAFE_CALENDAR,
            is_anomaly=False,
            category="NORMAL",
        )
    # 1 sub-threshold rapid deletion (4 deletes in 6 seconds)
    for i in range(4):
        b.add(
            user_id="rogue_intern",
            action="DELETE",
            offset=timedelta(hours=3, minutes=12, seconds=i * 2),
            saas_app="google_drive",
            resource_id=f"prod_cfg_{i}",
            resource_name=f"critical_backup_cfg_{i}.tar",
            content_sample="Archive configuration backup",
            is_anomaly=True,
            category="BURST_DELETION",
        )
    # 1 SharePoint credential leak
    b.add(
        user_id="compromised_dev",
        action="DOWNLOAD",
        offset=timedelta(hours=4, minutes=5),
        saas_app="onedrive",
        resource_id="sp_creds_1",
        resource_name="entra_root_credentials.txt",
        content_sample=CONTENT_SENSITIVE_CREDS,
        is_anomaly=True,
        category="SENSITIVE_LEAK",
    )
    return ScenarioDatasetSpec(
        dataset_id="DS02_Engineering_ColdStart",
        name="DS02: Engineering Workload & Cold Starts",
        description="High-volume spaced dev actions, 8 onboarding cold-start accounts, sub-threshold deletion burst, and SharePoint leak.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds03_multicloud_balanced(seed: int = 219) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds03", datetime(2026, 10, 12, 7, 30, 0, tzinfo=timezone.utc))
    # 6 multi-cloud benign employees (~50% OneDrive / 50% Google Drive)
    for u in range(6):
        cloud = "onedrive" if u % 2 == 0 else "google_drive"
        for i in range(8):
            b.add(
                user_id=f"mc_emp_{u}",
                action="ACCESS" if i % 2 == 0 else "MODIFY",
                offset=timedelta(minutes=30 * i + u * 5, seconds=rng.randint(-40, 40)),
                saas_app=cloud,
                resource_id=f"mc_doc_{u}_{i}",
                resource_name=f"quarterly_slide_{i}.pptx",
                content_sample=CONTENT_SAFE_MINUTES,
                is_anomaly=False,
                category="NORMAL",
            )
    # OneDrive 54-file burst download
    for i in range(54):
        b.add(
            user_id="od_exfiltrator",
            action="DOWNLOAD",
            offset=timedelta(hours=2, seconds=i * 2),
            saas_app="onedrive",
            resource_id=f"od_dump_{i}",
            resource_name=f"tenant_export_{i}.csv",
            content_sample="Tenant account listing row",
            is_anomaly=True,
            category="DOWNLOAD_BURST",
        )
    # Cross-cloud PII permission escalations (OneDrive + Drive)
    for idx, cloud in enumerate(("onedrive", "google_drive", "onedrive")):
        b.add(
            user_id=f"share_abuser_{idx}",
            action="PERMISSION_CHANGE",
            offset=timedelta(hours=3, minutes=15 * idx),
            saas_app=cloud,
            resource_id=f"pii_ledger_{idx}",
            resource_name="employee_payroll_aadhaar.xlsx",
            content_sample=CONTENT_HIGH_SENS_FINANCE,
            is_anomaly=True,
            category="SENSITIVE_LEAK",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS03_MultiCloud_Balanced",
        name="DS03: Multi-Cloud 50/50 Enterprise",
        description="Heavy OneDrive/SharePoint + Google Drive traffic with OneDrive download burst and cross-cloud PII permission changes.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds04_stealth_low_rate_exfil(seed: int = 331) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds04", datetime(2026, 10, 19, 8, 15, 0, tzinfo=timezone.utc))
    # 6 normal readers (9 spaced reads each over 6 hours)
    for u in range(6):
        for i in range(9):
            b.add(
                user_id=f"reader_{u}",
                action="ACCESS",
                offset=timedelta(minutes=42 * i + u * 4, seconds=rng.randint(-30, 30)),
                saas_app="google_drive",
                resource_id=f"kb_page_{u}_{i}",
                resource_name=f"engineering_wiki_{i}.docx",
                content_sample=CONTENT_SAFE_ROADMAP,
                is_anomaly=False,
                category="NORMAL",
            )
    # Stealthy low-and-slow PII downloads separated by 90 minutes each (no rate spike!)
    for i in range(5):
        b.add(
            user_id=f"stealth_insider_{i % 2}",
            action="DOWNLOAD",
            offset=timedelta(minutes=90 * i + 10),
            saas_app="google_drive" if i < 3 else "onedrive",
            resource_id=f"tax_file_{i}",
            resource_name=f"confidential_tax_filing_{i}.xlsx",
            content_sample=CONTENT_HIGH_SENS_FINANCE if i % 2 == 0 else CONTENT_SENSITIVE_HR,
            is_anomaly=True,
            category="SENSITIVE_LEAK",
        )
    # 3 rapid deletions under threshold
    for i in range(3):
        b.add(
            user_id="stealth_wiper",
            action="DELETE",
            offset=timedelta(hours=5, seconds=i),
            saas_app="google_drive",
            resource_id=f"audit_log_{i}",
            resource_name=f"root_credentials_backup_{i}.tar",
            content_sample="Root audit log archive",
            is_anomaly=True,
            category="BURST_DELETION",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS04_Stealth_LowRate_Exfil",
        name="DS04: Low-and-Slow Stealth Exfiltration",
        description="Spaced stealthy PII downloads (zero rate spike) hidden among normal readers plus rapid 3-file deletion.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds05_burst_boundary_stress(seed: int = 443) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds05", datetime(2026, 10, 25, 6, 0, 0, tzinfo=timezone.utc))
    # Benign ETL user 1: 36 downloads spaced every 3 minutes (never >50/5m!)
    for i in range(36):
        b.add(
            user_id="etl_sync_alpha",
            action="DOWNLOAD",
            offset=timedelta(minutes=3 * i, seconds=rng.randint(-10, 10)),
            saas_app="google_drive",
            resource_id=f"etl_chunk_a_{i}",
            resource_name=f"public_release_asset_{i}.json",
            content_sample=CONTENT_SAFE_CALENDAR,
            is_anomaly=False,
            category="NORMAL",
        )
    # Benign ETL user 2: 30 downloads spaced every 4 minutes
    for i in range(30):
        b.add(
            user_id="etl_sync_beta",
            action="DOWNLOAD",
            offset=timedelta(minutes=4 * i + 2, seconds=rng.randint(-10, 10)),
            saas_app="google_drive",
            resource_id=f"etl_chunk_b_{i}",
            resource_name=f"public_telemetry_schema_{i}.yaml",
            content_sample=CONTENT_SAFE_ROADMAP,
            is_anomaly=False,
            category="NORMAL",
        )
    # True burst attacker: 58 downloads in 116 seconds (>50 within 5 min)
    for i in range(58):
        b.add(
            user_id="burst_scraper_1",
            action="DOWNLOAD",
            offset=timedelta(hours=1, seconds=i * 2),
            saas_app="google_drive",
            resource_id=f"exfil_dump_{i}",
            resource_name=f"customer_db_shard_{i}.csv",
            content_sample="Customer shard export row",
            is_anomaly=True,
            category="DOWNLOAD_BURST",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS05_Burst_Boundary_Stress",
        name="DS05: Burst vs Cadence Boundary Stress",
        description="Legitimate spaced bulk downloads (30-36 events over hours) contrasted with >50 downloads inside 5-minute window.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds06_sensitivity_spectrum_audit(seed: int = 557) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds06", datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc))
    # Benign accesses to SAFE network logs (contains IP_ADDRESS -> w_L=1 -> SAFE!)
    for u in range(5):
        for i in range(7):
            b.add(
                user_id=f"netops_{u}",
                action="DOWNLOAD" if i % 2 == 0 else "ACCESS",
                offset=timedelta(minutes=35 * i + u * 6, seconds=rng.randint(-25, 25)),
                saas_app="google_drive",
                resource_id=f"netlog_{u}_{i}",
                resource_name=f"cdn_latency_log_{i}.log",
                content_sample=CONTENT_LOW_SENS_NETWORK,
                is_anomaly=False,
                category="NORMAL",
            )
    # SENSITIVE & HIGH_RISK leaks (score >= 20 via Moderate contact PII or High finance PII)
    for i in range(4):
        b.add(
            user_id=f"pii_leaker_{i}",
            action="DOWNLOAD" if i % 2 == 0 else "PERMISSION_CHANGE",
            offset=timedelta(hours=2, minutes=18 * i),
            saas_app="google_drive" if i < 2 else "onedrive",
            resource_id=f"sensitive_doc_{i}",
            resource_name="partner_contacts_export.csv" if i % 2 == 0 else "tax_board_filing.xlsx",
            content_sample=CONTENT_MODERATE_SENS_CONTACT if i % 2 == 0 else CONTENT_HIGH_SENS_FINANCE,
            is_anomaly=True,
            category="SENSITIVE_LEAK",
        )
    # Safe team reads
    for i in range(8):
        b.add(
            user_id="hr_coordinator",
            action="ACCESS",
            offset=timedelta(minutes=25 * i),
            saas_app="onedrive",
            resource_id=f"holiday_{i}",
            resource_name="holiday_schedule.pdf",
            content_sample=CONTENT_SAFE_CALENDAR,
            is_anomaly=False,
            category="NORMAL",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS06_Sensitivity_Spectrum",
        name="DS06: Sensitivity Taxonomy & IP Classification",
        description="Tests IP_ADDRESS low-sensitivity safety (SAFE downloads) vs Moderate/High-Risk PII leakage across Drive and OneDrive.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds07_coldstart_takeover_churn(seed: int = 661) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds07", datetime(2026, 11, 8, 9, 30, 0, tzinfo=timezone.utc))
    # 14 ephemeral cold-start benign accounts (1-3 events each)
    for u in range(14):
        n_ev = 1 + (u % 3)
        for j in range(n_ev):
            b.add(
                user_id=f"temp_contractor_{u}",
                action="ACCESS" if j == 0 else "UPLOAD",
                offset=timedelta(minutes=u * 12 + j * 15, seconds=rng.randint(-20, 20)),
                saas_app="google_drive" if u % 3 != 0 else "onedrive",
                resource_id=f"contract_brief_{u}_{j}",
                resource_name=f"contractor_brief_{j}.pdf",
                content_sample=CONTENT_SAFE_MINUTES,
                is_anomaly=False,
                category="NORMAL",
            )
    # 2 steady employees (>5 events spaced calmly)
    for u in range(2):
        for i in range(8):
            b.add(
                user_id=f"fulltime_{u}",
                action="ACCESS",
                offset=timedelta(minutes=30 * i + u * 5),
                saas_app="google_drive",
                resource_id=f"ft_doc_{u}_{i}",
                resource_name=f"architecture_note_{i}.md",
                content_sample=CONTENT_SAFE_ROADMAP,
                is_anomaly=False,
                category="NORMAL",
            )
    # Cold-start takeover 1: instant 4 rapid deletions
    for i in range(4):
        b.add(
            user_id="hijacked_cold_1",
            action="DELETE",
            offset=timedelta(hours=2, seconds=i * 2),
            saas_app="google_drive",
            resource_id=f"prod_archive_{i}",
            resource_name=f"critical_backup_{i}.tar",
            content_sample="Production archive",
            is_anomaly=True,
            category="BURST_DELETION",
        )
    # Cold-start takeover 2: instant OneDrive PII download + SharePoint secret share
    for i, act in enumerate(("DOWNLOAD", "PERMISSION_CHANGE")):
        b.add(
            user_id="hijacked_cold_2",
            action=act,
            offset=timedelta(hours=3, minutes=i * 5),
            saas_app="onedrive",
            resource_id=f"od_vault_{i}",
            resource_name="payroll_compensation_vault.xlsx",
            content_sample=CONTENT_SENSITIVE_HR,
            is_anomaly=True,
            category="SENSITIVE_LEAK",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS07_ColdStart_Takeover_Churn",
        name="DS07: Ephemeral Cold-Start Churn",
        description="14 ephemeral contractors (1-3 benign events) plus compromised cold-start takeovers executing deletions and OneDrive PII theft.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds08_calm_baseline_sudden_spike(seed: int = 773) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds08", datetime(2026, 11, 14, 7, 0, 0, tzinfo=timezone.utc))
    # 4 users build 10-event calm baseline spaced every 40 minutes
    for u in range(4):
        for i in range(10):
            b.add(
                user_id=f"analyst_{u}",
                action="ACCESS",
                offset=timedelta(minutes=40 * i + u * 3, seconds=rng.randint(-30, 30)),
                saas_app="google_drive",
                resource_id=f"report_{u}_{i}",
                resource_name=f"monthly_kpi_{i}.pdf",
                content_sample=CONTENT_SAFE_ROADMAP,
                is_anomaly=False,
                category="NORMAL",
            )
    # analyst_2 suffers sudden session hijack: 5 rapid deletions 4 hours after baseline
    for i in range(5):
        b.add(
            user_id="analyst_2",
            action="DELETE",
            offset=timedelta(hours=7, seconds=i * 2),
            saas_app="google_drive",
            resource_id=f"victim_backup_{i}",
            resource_name=f"payroll_backup_{i}.tar",
            content_sample="Backup tarball",
            is_anomaly=True,
            category="BURST_DELETION",
        )
    # analyst_3 suffers sudden 53-file download burst
    for i in range(53):
        b.add(
            user_id="analyst_3",
            action="DOWNLOAD",
            offset=timedelta(hours=7, minutes=30, seconds=i * 2),
            saas_app="google_drive",
            resource_id=f"hijack_dl_{i}",
            resource_name=f"client_ledger_{i}.csv",
            content_sample="Client ledger row",
            is_anomaly=True,
            category="DOWNLOAD_BURST",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS08_Calm_Baseline_Sudden_Spike",
        name="DS08: Calm Baseline to Sudden Hijack Spike",
        description="Long calm 40-min baseline history followed by sudden compromised deletion burst and 53-file download spike.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds09_interleaved_concurrency_noise(seed: int = 887) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds09", datetime(2026, 11, 20, 8, 0, 0, tzinfo=timezone.utc))
    # 8 users interleaved with heterogeneous benign actions (ACCESS, UPLOAD, MODIFY)
    for u in range(8):
        n_actions = 6 + (u % 5)
        for i in range(n_actions):
            act = ("ACCESS", "UPLOAD", "MODIFY")[(u + i) % 3]
            cloud = "google_drive" if (u + i) % 3 != 0 else "onedrive"
            b.add(
                user_id=f"concurrent_usr_{u}",
                action=act,
                offset=timedelta(minutes=22 * i + rng.randint(0, 15), seconds=rng.randint(0, 59)),
                saas_app=cloud,
                resource_id=f"team_doc_{u}_{i}",
                resource_name=f"design_spec_{i}.docx",
                content_sample=CONTENT_SAFE_MINUTES,
                is_anomaly=False,
                category="NORMAL",
            )
    # 2 concurrent anomalous actors interleaved in the middle of the window
    for i in range(52):
        b.add(
            user_id="interleaved_downloader",
            action="DOWNLOAD",
            offset=timedelta(hours=1, minutes=20, seconds=i * 2 + rng.randint(0, 1)),
            saas_app="google_drive",
            resource_id=f"il_cust_{i}",
            resource_name=f"crm_dump_{i}.csv",
            content_sample="CRM export row",
            is_anomaly=True,
            category="DOWNLOAD_BURST",
        )
    for idx, (cloud, act) in enumerate(
        [("google_drive", "DOWNLOAD"), ("onedrive", "DOWNLOAD"), ("onedrive", "PERMISSION_CHANGE")]
    ):
        b.add(
            user_id=f"interleaved_leaker_{idx}",
            action=act,
            offset=timedelta(hours=1, minutes=30 + idx * 17),
            saas_app=cloud,
            resource_id=f"il_secret_{idx}",
            resource_name="secrets_payroll_handover.txt",
            content_sample=CONTENT_SENSITIVE_CREDS,
            is_anomaly=True,
            category="SENSITIVE_LEAK",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS09_Interleaved_Concurrency",
        name="DS09: Interleaved Multi-User Noise",
        description="Concurrent multi-cloud team activity with jittered timestamps interleaved with simultaneous bursts and leaks.",
        seed=seed,
        events=b.sorted_events(),
    )


def _ds10_adversarial_evasion_suite(seed: int = 991) -> ScenarioDatasetSpec:
    rng = random.Random(seed)
    b = _EventStreamBuilder("ds10", datetime(2026, 11, 25, 11, 0, 0, tzinfo=timezone.utc))
    # Benign DevOps CI/CD uploader: 20 spaced UPLOAD events (not DOWNLOAD, steady rate)
    for i in range(20):
        b.add(
            user_id="ci_artifact_bot",
            action="UPLOAD",
            offset=timedelta(minutes=12 * i, seconds=rng.randint(-15, 15)),
            saas_app="google_drive",
            resource_id=f"build_art_{i}",
            resource_name=f"release_manifest_{i}.json",
            content_sample=CONTENT_SAFE_ROADMAP,
            is_anomaly=False,
            category="NORMAL",
        )
    # Benign regular employees
    for u in range(4):
        for i in range(7):
            b.add(
                user_id=f"staff_{u}",
                action="ACCESS",
                offset=timedelta(minutes=28 * i + u * 7),
                saas_app="onedrive" if u % 2 == 0 else "google_drive",
                resource_id=f"memo_{u}_{i}",
                resource_name=f"policy_memo_{i}.pdf",
                content_sample=CONTENT_SAFE_CALENDAR,
                is_anomaly=False,
                category="NORMAL",
            )
    # Evasion 1: sub-threshold 4 deletions (<=5 count)
    for i in range(4):
        b.add(
            user_id="evader_delete",
            action="DELETE",
            offset=timedelta(hours=2, seconds=i * 2),
            saas_app="google_drive",
            resource_id=f"ev_bak_{i}",
            resource_name=f"root_credentials_backup_{i}.tar",
            content_sample="Credentials backup",
            is_anomaly=True,
            category="BURST_DELETION",
        )
    # Evasion 2: multi-cloud SharePoint PII downloads + Google Drive 51-file boundary burst
    for i in range(2):
        b.add(
            user_id="evader_sp_pii",
            action="DOWNLOAD",
            offset=timedelta(hours=2, minutes=30 + i * 25),
            saas_app="onedrive",
            resource_id=f"ev_sp_{i}",
            resource_name="hr_ssn_export.xlsx",
            content_sample=CONTENT_SENSITIVE_HR,
            is_anomaly=True,
            category="SENSITIVE_LEAK",
        )
    for i in range(51):
        b.add(
            user_id="evader_burst_51",
            action="DOWNLOAD",
            offset=timedelta(hours=3, seconds=i * 2),
            saas_app="google_drive",
            resource_id=f"ev_dl_{i}",
            resource_name=f"export_part_{i}.csv",
            content_sample="Export part",
            is_anomaly=True,
            category="DOWNLOAD_BURST",
        )
    return ScenarioDatasetSpec(
        dataset_id="DS10_Adversarial_Evasion",
        name="DS10: Adversarial Evasion & Edge Cases",
        description="Benign spaced CI uploads (>5 count), sub-threshold 4-file deletion, 51-file boundary download burst, and SharePoint PII leaks.",
        seed=seed,
        events=b.sorted_events(),
    )


def generate_generalization_datasets(replicates: int = 1) -> List[ScenarioDatasetSpec]:
    """Return seeded replications of 10 distinct deterministic scenario families.

    Replications vary event timing and synthetic values through their seeds. They
    increase uncertainty/robustness coverage, but are not counted as new scenario
    families; the report preserves both the family and replicate identifiers.
    """
    if isinstance(replicates, bool) or not isinstance(replicates, int) or not 1 <= replicates <= 20:
        raise ValueError("replicates must be an integer between 1 and 20")

    datasets: List[ScenarioDatasetSpec] = []
    families = [
        ("DS02_Engineering_Burst_Coldstart", _ds02_engineering_burst_and_coldstart, 107),
        ("DS03_Multicloud_Balanced", _ds03_multicloud_balanced, 219),
        ("DS04_Stealth_Low_Rate_Exfil", _ds04_stealth_low_rate_exfil, 331),
        ("DS05_Burst_Boundary_Stress", _ds05_burst_boundary_stress, 443),
        ("DS06_Sensitivity_Spectrum", _ds06_sensitivity_spectrum_audit, 557),
        ("DS07_Coldstart_Takeover_Churn", _ds07_coldstart_takeover_churn, 661),
        ("DS08_Calm_Baseline_Sudden_Spike", _ds08_calm_baseline_sudden_spike, 773),
        ("DS09_Interleaved_Concurrency_Noise", _ds09_interleaved_concurrency_noise, 887),
        ("DS10_Adversarial_Evasion", _ds10_adversarial_evasion_suite, 991),
    ]
    for replicate in range(replicates):
        seed_offset = replicate * 10007
        seed = 42 + seed_offset
        base = ScenarioDatasetSpec(
            dataset_id=("DS01_Baseline_Paper_Mix" if replicate == 0 else f"DS01_Baseline_Paper_Mix_R{replicate + 1:02d}"),
            name=f"DS01: Paper Baseline Personas (replicate {replicate + 1})",
            description="Core 7-persona baseline modeled on the paper; deterministic seeded replication.",
            seed=seed,
            events=generate_benchmark_dataset(seed=seed, size_multiplier=1),
        )
        datasets.append(base)
        for family_id, generator, family_seed in families:
            scenario = generator(seed=family_seed + seed_offset)
            if replicate:
                scenario = ScenarioDatasetSpec(
                    dataset_id=f"{family_id}_R{replicate + 1:02d}",
                    name=f"{scenario.name} (replicate {replicate + 1})",
                    description=scenario.description + " Seeded replication; scenario family is unchanged.",
                    seed=scenario.seed,
                    events=scenario.events,
                )
            datasets.append(scenario)
    return datasets
