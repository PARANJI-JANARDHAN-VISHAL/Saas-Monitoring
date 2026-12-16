"""Expanded independent 50-document blind PII evaluation across all 9 IEEE paper entities.

Evaluates both PresidioAnalyzerEngine and RegexAnalyzerEngine on 50 held-out synthetic
documents covering:
  AADHAAR, US_SSN, CREDIT_CARD, PASSWORD, EMAIL_ADDRESS, PHONE_NUMBER,
  PERSON, IP_ADDRESS, DATE_TIME (including explicit Dates of Birth)
plus realistic negative control documents. Ground-truth labels stay strictly separate
from detector inputs.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.privacy.presidio_analyzer import PresidioAnalyzerEngine, RegexAnalyzerEngine  # noqa: E402

TARGET_ENTITIES: Tuple[str, ...] = (
    "AADHAAR",
    "US_SSN",
    "CREDIT_CARD",
    "PASSWORD",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "PERSON",
    "IP_ADDRESS",
    "DATE_TIME",
)


@dataclass(frozen=True)
class PIISample:
    sample_id: str
    text: str
    expected_entities: Set[str]
    expected_entity_count: int | None = None

    @property
    def true_entity_count(self) -> int:
        # Each current paper-style fixture has one instance of each listed
        # category. Explicit counts support repeated values in future fixtures.
        return self.expected_entity_count if self.expected_entity_count is not None else len(self.expected_entities)


def build_blind_pii_dataset() -> List[PIISample]:
    """50-document independently labelled corpus across all 9 entity categories + 10 negative controls."""
    samples: List[PIISample] = [
        # --- Single & paired credit cards (synthetic + IIN PAN formats) ---
        PIISample("PII_01", "Corporate Visa backup card 4111-2222-3333-4444.", {"CREDIT_CARD"}),
        PIISample("PII_02", "Settlement PAN 5500-0000-0000-0004 approved.", {"CREDIT_CARD"}),
        PIISample("PII_03", "Travel expense card 3782-822463-10005 active.", {"CREDIT_CARD"}),
        PIISample("PII_04", "Discover vendor card 6011-1111-1111-1117 stored.", {"CREDIT_CARD"}),
        # --- Aadhaar ---
        PIISample("PII_05", "KYC Aadhaar proof 2345 6789 0123 on file.", {"AADHAAR"}),
        PIISample("PII_06", "Employee UIDAI ID 876543210987 verified.", {"AADHAAR"}),
        PIISample("PII_07", "Taxpayer Aadhaar 3456 7890 1234 linked to PAN 4111-1111-1111-1111.", {"AADHAAR", "CREDIT_CARD"}),
        PIISample("PII_08", "Applicant Aadhaar 9123 4567 8901 callback +1-415-555-0199.", {"AADHAAR", "PHONE_NUMBER"}),
        # --- US SSN ---
        PIISample("PII_09", "Payroll record SSN 123-45-6789 confidential.", {"US_SSN"}),
        PIISample("PII_10", "Dependent taxpayer identifier 987-65-4321 filed.", {"US_SSN"}),
        PIISample("PII_11", "HR packet for SSN 456-78-9012 -> send to hr.lead@acme-corp.org.", {"US_SSN", "EMAIL_ADDRESS"}),
        PIISample("PII_12", "Claimant 321-65-9874 reached (650) 555-0148.", {"US_SSN", "PHONE_NUMBER"}),
        # --- Passwords & IPs ---
        PIISample("PII_13", "Prod DB vault password=Str0ng!Vault88.", {"PASSWORD"}),
        PIISample("PII_14", "SSH bastion pwd:RootAccess#2026! from 10.24.18.92.", {"PASSWORD", "IP_ADDRESS"}),
        PIISample("PII_15", "Admin gateway passwd=Rotate99Key! host 172.16.40.8.", {"PASSWORD", "IP_ADDRESS"}),
        PIISample("PII_16", "Redis cluster password=CacheSecret42 host 192.168.10.14.", {"PASSWORD", "IP_ADDRESS"}),
        # --- Emails & Phones ---
        PIISample("PII_17", "Vendor billing desk accounts@northstar-cloud.io confirmed.", {"EMAIL_ADDRESS"}),
        PIISample("PII_18", "Support inquiry from ops.manager@enterprise.co.uk regarding ticket.", {"EMAIL_ADDRESS"}),
        PIISample("PII_19", "Primary hotline +1-212-555-0182 available during business hours.", {"PHONE_NUMBER"}),
        PIISample("PII_20", "Regional desk (408) 555-0177 and compliance@finserv.net.", {"PHONE_NUMBER", "EMAIL_ADDRESS"}),
        # --- Person names & Dates / Dates of Birth ---
        PIISample("PII_21", "Michael Carter authorized vendor access on March 14, 2026.", {"PERSON", "DATE_TIME"}),
        PIISample("PII_22", "Elena Rostova updated employee DOB: May 18, 1989.", {"PERSON", "DATE_TIME"}),
        PIISample("PII_23", "Daniel Brooks DOB 1991-07-12 confirmed on onboarding form.", {"PERSON", "DATE_TIME"}),
        PIISample("PII_24", "Sophia Patel date of birth November 2, 1985 for benefits enrollment.", {"PERSON", "DATE_TIME"}),
        PIISample("PII_25", "Marcus Chen recorded emergency phone (312) 555-0133 on July 9, 2026.", {"PERSON", "PHONE_NUMBER", "DATE_TIME"}),
        # --- Multi-entity mixed realistic leaks ---
        PIISample("PII_26", "priya.nair@cloudsec.io exported SSN 654-32-1098 from 203.0.113.45.", {"EMAIL_ADDRESS", "US_SSN", "IP_ADDRESS"}),
        PIISample("PII_27", "Hannah Abbott submitted card 5412-7512-3412-3456 with password=BankLogin7!.", {"PERSON", "CREDIT_CARD", "PASSWORD"}),
        PIISample("PII_28", "Rohan Verma Aadhaar 4321 8765 0912 DOB August 19, 1993.", {"PERSON", "AADHAAR", "DATE_TIME"}),
        PIISample("PII_29", "Caller Rachel Kim at +1-415-555-0144 requested reset for rkim@corp.net.", {"PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS"}),
        PIISample("PII_30", "Audit entry 198.51.100.77 for Olivia Foster card 4532-0151-1283-0366.", {"IP_ADDRESS", "PERSON", "CREDIT_CARD"}),
        PIISample("PII_31", "Database mirror pwd=MirrorPass12! accessed from 10.0.55.12 on October 11, 2026.", {"PASSWORD", "IP_ADDRESS", "DATE_TIME"}),
        PIISample("PII_32", "Tax transcript SSN 789-01-2345 belongs to David Miller born April 4, 1980.", {"US_SSN", "PERSON", "DATE_TIME"}),
        PIISample("PII_33", "Payroll wire Aadhaar 5678 1234 9012 via payroll@global-hr.org.", {"AADHAAR", "EMAIL_ADDRESS"}),
        PIISample("PII_34", "Billing contact Grace Kelly (206) 555-0166 paid via 4024-0071-0000-0014.", {"PERSON", "PHONE_NUMBER", "CREDIT_CARD"}),
        PIISample("PII_35", "Server node 172.31.8.204 passwd=NodeBoot88! registered by admin@infra.dev.", {"IP_ADDRESS", "PASSWORD", "EMAIL_ADDRESS"}),
        PIISample("PII_36", "Beneficiary Thomas Wright SSN 234-56-7890 DOB January 22, 1976.", {"PERSON", "US_SSN", "DATE_TIME"}),
        PIISample("PII_37", "Incident note: Aadhaar 6789 2345 0198 leaked from 198.51.100.19 on June 3, 2026.", {"AADHAAR", "IP_ADDRESS", "DATE_TIME"}),
        PIISample("PII_38", "Helpdesk agent Chloe Diaz +1-617-555-0129 cdiaz@support.org.", {"PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS"}),
        PIISample("PII_39", "Merchant settlement 6500-1234-5678-9012 logged from 192.0.2.88.", {"CREDIT_CARD", "IP_ADDRESS"}),
        PIISample("PII_40", "Service account password=SvcToken2026! rotated by Lucas Meyer.", {"PASSWORD", "PERSON"}),
        # --- 10 Realistic Negative Controls (Clean Enterprise Prose, no PII) ---
        PIISample("NEG_01", "Sprint planning backlog includes unit tests and schema migrations.", set()),
        PIISample("NEG_02", "Storage buckets maintain replication latency under 50 milliseconds.", set()),
        PIISample("NEG_03", "Build pipeline artifact checksum verified cleanly across containers.", set()),
        PIISample("NEG_04", "Policy engine evaluates request verbs before upstream forwarding.", set()),
        PIISample("NEG_05", "Architecture review recommends TLS cipher suite enforcement on both legs.", set()),
        PIISample("NEG_06", "Release notes summarize API pagination improvements and retries.", set()),
        PIISample("NEG_07", "Document extraction pipeline buffers streams purely inside volatile memory.", set()),
        PIISample("NEG_08", "Monitoring agent heartbeat intervals follow sliding timeout rules.", set()),
        PIISample("NEG_09", "Audit verification compares hash chains against stored JSON payloads.", set()),
        PIISample("NEG_10", "Infrastructure configuration disables insecure external redirects.", set()),
    ]
    return samples


def evaluate_pii_engine(engine: Any, dataset: List[PIISample] | None = None) -> Dict[str, Any]:
    """Compute per-entity and micro TP, FP, FN, TN, Precision, Recall, F1, Accuracy, FPR, FNR."""
    samples = dataset or build_blind_pii_dataset()
    counts: Dict[str, Dict[str, int]] = {
        ent: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for ent in TARGET_ENTITIES
    }

    for sample in samples:
        findings = engine.analyze(sample.text)
        detected = {item.entity_type for item in findings if item.entity_type in TARGET_ENTITIES}
        for ent in TARGET_ENTITIES:
            in_truth = ent in sample.expected_entities
            in_pred = ent in detected
            if in_truth and in_pred:
                counts[ent]["tp"] += 1
            elif not in_truth and in_pred:
                counts[ent]["fp"] += 1
            elif in_truth and not in_pred:
                counts[ent]["fn"] += 1
            else:
                counts[ent]["tn"] += 1

    per_entity_metrics: Dict[str, Dict[str, float | int]] = {}
    for ent, c in counts.items():
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        accuracy = (tp + tn) / (tp + tn + fp + fn)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
        per_entity_metrics[ent] = {
            **c,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "accuracy": round(accuracy, 4),
            "fpr": round(fpr, 4),
            "fnr": round(fnr, 4),
        }

    total_tp = sum(c["tp"] for c in counts.values())
    total_fp = sum(c["fp"] for c in counts.values())
    total_fn = sum(c["fn"] for c in counts.values())
    total_tn = sum(c["tn"] for c in counts.values())
    micro_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    micro_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    micro_f1 = (2 * micro_p * micro_r / (micro_p + micro_r)) if (micro_p + micro_r) > 0 else 0.0
    micro_acc = (total_tp + total_tn) / (total_tp + total_tn + total_fp + total_fn)
    micro_fpr = total_fp / (total_fp + total_tn) if (total_fp + total_tn) > 0 else 0.0
    micro_fnr = total_fn / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0

    return {
        "engine": getattr(engine, "engine_name", type(engine).__name__),
        "sample_count": len(samples),
        "positive_samples": sum(1 for s in samples if s.expected_entities),
        "negative_samples": sum(1 for s in samples if not s.expected_entities),
        "micro": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "tn": total_tn,
            "precision": round(micro_p, 4),
            "recall": round(micro_r, 4),
            "f1": round(micro_f1, 4),
            "accuracy": round(micro_acc, 4),
            "fpr": round(micro_fpr, 4),
            "fnr": round(micro_fnr, 4),
        },
        "per_entity": per_entity_metrics,
    }


def main():
    report: Dict[str, Any] = {}
    report["regex"] = evaluate_pii_engine(RegexAnalyzerEngine())
    try:
        presidio_engine = PresidioAnalyzerEngine()
        report["presidio"] = evaluate_pii_engine(presidio_engine)
    except Exception as exc:
        report["presidio_error"] = str(exc)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
