# Analyst Usability Study Protocol (IEEE Table 3 Reproduction)

**Project:** SaaS API Monitoring for Data Leakage and Access Anomalies  
**Reference:** Markande et al., *IEEE Access* Vol. 14, 2026, Section V-E & Table 3 (*Quantitative performance evaluation of anomaly root cause identification and remediation efficiency*).

> **Strict Integrity Notice:** This document defines a reproducible experimental protocol to be executed **only with real human volunteers** (3–5 participants). Do **not** fabricate participant sessions, timings, or questionnaire scores.

---

## 1. Study Objective
Evaluate whether the centralized Sentinel SaaS Security Monitor dashboard (Live Activity, Sensitive Files, Figures 3 & 4 Relationship Trees, UEBA EWMA Trends, and Blocked Users Enforcement) improves security analyst efficiency, root-cause accuracy, and remediation quality compared with **Raw Log Inspection** (raw JSON event/PII/audit logs).

---

## 2. Participants & Counterbalanced Design
- **Sample Size:** 3–5 volunteer participants (e.g., final-year B.Tech CSE / Cyber-Security students or junior SOC analysts).
- **Pre-Study Briefing (5 minutes):**
  - Brief overview of SaaS data-leakage telemetry and dashboard navigation.
  - Written/verbal informed consent; record only anonymized participant IDs (`P01`–`P05`) — no personal emails or identifying details.
- **Within-Subjects Counterbalanced Crossover Design** (eliminates learning-order bias):
  - **Group A (`P01`, `P03`, `P05`):** Completes **Scenario Set 1** with *Raw Log Inspection*, then **Scenario Set 2** with *Sentinel Dashboard*.
  - **Group B (`P02`, `P04`):** Completes **Scenario Set 1** with *Sentinel Dashboard*, then **Scenario Set 2** with *Raw Log Inspection*.
- **Environment:** Identical seeded test database with deterministic synthetic events (no production user data).

---

## 3. Three Standardized Analyst Tasks

| Task | Security Scenario | Expected Root Cause & Remediation | Success Criteria |
|---|---|---|---|
| **Task 1 — Anomaly Root Cause (EWMA Burst)** | An account triggers a high-severity behavioral alert after downloading 50+ files within 5 minutes across cloud drives. | Identify the exact offending `user_id`, the anomalous window (`30m`/`1h` EWMA spike + burst flag), and affected files. | Correctly names offending `user_id`, distinguishes burst from benign gradual user, and identifies primary file(s) within 15 min. |
| **Task 2 — External PII Exposure Lineage (Figures 3 & 4)** | A `HIGH_RISK` (`S >= 60`) document containing Aadhaar/Credit Card PII was shared outside the corporate domain. | Trace the File-to-User and User-to-File permission path to identify the owner, sharing actor, and external recipient domain. | Correctly identifies file sensitivity tier/score, external recipient, and sharing actor without misattributing to a benign viewer. |
| **Task 3 — Incident Remediation & False-Escalation Avoidance** | Two alerts appear: (a) a genuine restricted-account exfiltration attempt, and (b) a benign `SAFE` (`S < 20`) routine read by a normal user. | Restrict/confirm enforcement on the malicious account (with audit reason) and dismiss/do not escalate the benign alert. | Initiates correct remediation on (a) AND avoids escalating (b) (counts toward **False Escalation Rate**). |

---

## 4. Timing & Objective Metrics (Matching IEEE Table 3)
Use a stopwatch or timestamped screen recording for every task:
1. **Time to Identify Anomaly Root Cause (minutes):** From task prompt handoff (`t_start`) until participant states the root cause (`t_root_cause`).
2. **Time to Initiate Remediation Action (minutes):** From `t_start` until participant submits the remediation action or writes the final remediation ticket (`t_remediation`).
3. **Task Completion Accuracy (%):** Binary (`1` = correct root cause identified without hints, `0` = incorrect or timed out at 15 min), averaged across tasks per condition.
4. **False Escalation Rate (%):** Percentage of benign/low-risk events unnecessarily escalated or restricted.

Record every observation in [usability_study_template.csv](file:///d:/8(final%20project)/project%20demo/saas-security-monitor/experiments/usability_study_template.csv).

---

## 5. Post-Session Questionnaire (5-Point Likert Scale: 1 = Strongly Disagree, 5 = Strongly Agree)
Administered once after each condition (*Raw Logs* vs. *Sentinel Dashboard*):
1. *Q1 (Visibility):* I could quickly understand which users accessed or shared sensitive files.
2. *Q2 (Root Cause):* Identifying the root cause of anomalous activity was straightforward.
3. *Q3 (Relationship Clarity):* The File-to-User and User-to-File views helped trace permission propagation clearly.
4. *Q4 (Confidence):* I felt confident distinguishing genuine high-risk leaks from benign activity.
5. *Q5 (Operational Readiness):* I would prefer this workflow for real-time SaaS security monitoring.
6. *Open-ended:* What was the single most helpful feature, and what caused friction?

---

## 6. Statistical Reporting Guidelines
- Report **mean ± standard deviation** and **median** per condition across all completed participants.
- Report exact `N` (number of volunteers), condition order, and any dropped/timed-out tasks transparently.
- Compare improvements (`Raw Log` vs. `Dashboard`) honestly alongside IEEE Table 3 reference values (`8.4m → 1.9m`, `12.7m → 2.3m`, `61% → 94%`, `23% → 6%`) without conflating local volunteer results with the paper's original study.
