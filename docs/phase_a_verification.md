# Phase A verification

Phase A covers the seven proposed enhancements in the capstone abstract. The local prototype uses rule-based role profiles and documented policy thresholds. Production deployment and external provider delivery require separate verification.

| Item | Implementation and evidence |
|---|---|
| OCR extraction | Tesseract reads images and scanned PDFs. Digital PDF text and large embedded images are also inspected. Multi-frame TIFFs are scanned within page limits. Failed OCR returns an error. |
| PII after OCR | Extracted text passes through the PII engine. The website displays entity types, sensitivity score, category and overall risk. Raw upload content is not retained by the scan endpoint. |
| Role profiles | Developer, HR and Finance resource vocabularies are evaluated for attributed events. Shared categories such as payroll are supported. GENERAL has no role mismatch rule. |
| Role-aware anomalies | A foreign category can trigger a mismatch even when another category in the same resource is allowed. Unverified identities do not receive role findings. |
| Combined risk | Privacy, behavior, endpoint and access signals are combined when available. Critical credentials set a minimum score of 80. Sensitive content with a role mismatch or external sharing sets a minimum score of 50. These are prototype policy choices. |
| Response actions | The inline policy permits or blocks requests and records role alerts. Role mismatches block delete, share and permission changes on resolved files. Account restrictions require administrator confirmation. Automated tests exercise the policy API. |
| Contextual leakage | Provider-scoped file findings can trigger risk assessment for ordinary-looking access. Role mismatch or external sharing is combined with sensitive content. Ambiguous file matches are excluded. |

## Verification

Use Sensitive Files → Scan image/PDF with the synthetic files in `experiments/datasets/ocr_synthetic_scans/`. Use System Health → Synthetic demo to generate internal test findings, then inspect UEBA, Risk Posture and Alerts. Synthetic demo runs suppress external Slack and Jira dispatch.

The relevant regression tests are in `tests/test_pdf_extraction.py`, `tests/test_privacy.py`, `tests/test_role_analytics.py`, `tests/test_risk.py`, `tests/test_enforcement.py`, `tests/test_proxy_enforcement.py`, `tests/test_demo.py` and `tests/test_offline_content_pipeline.py`.

Website checks used synthetic image/PDF uploads and a generated role mismatch. The inline allow/block cases and cross-provider correlation were verified with automated tests. The live Render deployment and enforcement against real SaaS accounts were outside this local verification.
