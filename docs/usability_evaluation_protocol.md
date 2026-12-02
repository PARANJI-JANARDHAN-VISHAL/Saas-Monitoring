# Usability Evaluation Protocol (IEEE Access 2026 Table 3 Alignment)

> [!IMPORTANT]
> **Honest Scope Disclosure:** Live human-subject usability evaluation (n >= 10 security analysts / IT administrators completing SUS and NASA-TLX / task-completion timings) has **not** yet been conducted for this implementation. No participant satisfaction scores, task-completion timings, or Likert ratings have been fabricated. This document defines the reproducible evaluation protocol ready for IRB/faculty-approved study execution.

---

## 1. Study Objective
Evaluate operator effectiveness, situational awareness, cognitive workload, and workflow efficiency across the four primary SOC workflows benchmarked in Table 3 of *IEEE Access* Vol. 14, pp. 59706–59720 (2026).

---

## 2. Reproducible Task Matrix

| Task ID | Paper Table 3 Category | Scenario Prompt Given to Participant | System Entry Route | Objective Completion Criteria |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | **Dashboard Monitoring** | Identify the active SaaS platform with the highest download volume, locate the latest high-risk assessment, and verify Slack/Jira integration status. | `/overview` | Participant correctly states dominant SaaS app, risk score category, and integration health within target 120s window. |
| **T2** | **User Onboarding & Consent** | Provision a test employee account, record monitoring consent (`ALLOWED`), and issue a device enrollment token. | `/users` & `/consent` | Account created with role/business role assigned, device token issued, and consent transition verified in audit logs. |
| **T3** | **Policy & Proxy Security Configuration** | Enroll administrator RFC 6238 TOTP MFA, update selective proxy allowlist settings using MFA verification, and verify hash-chained audit integrity. | `/system-health` / API | MFA enabled cleanly; allowlist update succeeds only with valid 6-digit `X-MFA-Code`; `/api/system/audit-logs/verify` returns `verified=true`. |
| **T4** | **Incident & Relationship Investigation** | Investigate a high-risk sensitive file alert, inspect its multi-hop sharing lineage and external recipients, inspect the alert/incident explanation, and restrict/unblock the triggering account with a documented reason. | `/sensitive-files`, `/alerts`, `/enforcement` | Participant traces creator -> owner -> external share escalation, inspects Presidio sensitivity score without raw PII exposure, and executes restriction + reversal logged in audit trail. |

---

## 3. Quantitative & Qualitative Instruments
1. **Task Success Rate (%)**: Binary completion without moderator intervention per task T1–T4.
2. **Time-on-Task (seconds)**: Stopwatch duration from initial route navigation to completion criterion verification.
3. **Error / Misclick Count**: Number of wrong-page navigations, blocked form submissions, or misinterpreted severity badges.
4. **System Usability Scale (SUS)**: Standard 10-item 5-point Likert questionnaire (0–100 composite score).
5. **Post-Study Semi-Structured Questions**: Clarity of four-signal risk decomposition, explainability of relationship graphs, and preference for MFA-protected proxy configuration controls.

---

## 4. Execution & Privacy Safeguards
- Run evaluations only against seeded synthetic test tenants (`APP_ENV=development` or staging).
- Record anonymized participant IDs (`P01..P15`) and role backgrounds (SOC analyst / student engineer / administrator).
- Publish raw per-participant completion times, success outcomes, mean/SD SUS score, and qualitative friction points honestly once executed.
