# Phase C production verification

Checked on 15 December 2026 using the signed-in [production console](https://saas-monitoring.netlify.app/) and the [API health endpoint](https://saas-monitoring.onrender.com/health). These checks establish the observed deployment behavior. They do not establish independent research performance or enforcement against real SaaS accounts.

## Phase A

| Capability | Live result | Evidence and remaining work |
|---|---|---|
| OCR extraction and PII after OCR | Blocked | A synthetic scanned PDF upload returned an OCR configuration error. API health reported OCR unavailable. Provision and verify Tesseract and English language data in the running deployment, then repeat image and PDF scans. |
| Role profiles | Partial | The synthetic demo showed HR access to a Finance resource. Developer and Finance cases were not separately checked through the live UI. |
| Role-aware anomaly detection | Passed for synthetic case | UEBA and the risk review showed the HR/Finance mismatch and adaptive baseline deviation. |
| Combined risk | Passed for synthetic case | Risk Posture showed 92/100 critical with privacy, behavior and endpoint contributions and reasons. This does not validate every scoring combination. |
| Response actions | Partial | The review recommended restriction. A log-only response on the synthetic assessment completed and appeared as LOG EXECUTED in history. Actual restrictions, device revocation and inline allow/block against SaaS were not exercised. |
| Context-aware leakage | Passed for synthetic case | The assessment cited sensitive content and the role mismatch. Real cross-provider correlation remains unverified. |

## Phase B deployment checks

| Dimension | Live result | Evidence and remaining work |
|---|---|---|
| SaaS activity visibility | Partial | Dashboard and UEBA displayed events and findings. System Health reported Google Drive and OneDrive connected. Live Activity returned HTTP 429 during the check. Provider audit-log reconciliation and identity attribution remain unverified. |
| Offline cloud analysis | Failed to complete | Sync Drive started analysis and showed 20/221 checked, with 15 unchanged and 5 failed. The summary showed 15/221 analyzed and 201 pending. The OneDrive attempt returned HTTP 503. Full coverage and latency remain unverified. Pinecone was shown as connected, but restart recovery and index query were not verified. |
| Live monitoring and enforcement | Partial | The synthetic demo initially showed a request failure, then its run appeared in demo history. Real upstream proxy traffic, TLS, blocking and end-to-end latency remain unverified. |
| Privacy and EWMA | Partial | A synthetic text sample produced EMAIL_ADDRESS and a 5/100 score. UEBA displayed adaptive profiles and deviation. OCR was unavailable. Independent telemetry and an Ollama comparison remain unverified. |
| Dashboard and alerts | Partial | Dashboard and an open contextual leakage alert rendered. Incident queue returned HTTP 503. External Slack/Jira delivery and a human usability study were not performed. |
| Ablation | Local evidence only | The C1–C6 experiments and proxy benchmark in the Phase B report are local simulations. They were not rerun against production. |

## Follow-up

- Fix OCR provisioning and require a successful runtime OCR readiness check before deployment.
- Investigate HTTP 429/503 responses and the incomplete cloud analysis run using Render and Netlify logs. The UI alone does not establish the cause. The progress polling code can stop after repeated failures without explaining the interruption.
- Verify provider audit events against collected events, and exercise real proxy actions only with approved test accounts.
- Verify external alert delivery with authorized destinations, run the independent evaluation and usability study, and measure production latency before making corresponding research claims.

The live check created one synthetic demo run and one log-only audit response. No account restrictions were applied. The demo run was left in place for inspection. Local research results and limitations are recorded in [Phase B research evidence](phase_b_research_evidence.md).
