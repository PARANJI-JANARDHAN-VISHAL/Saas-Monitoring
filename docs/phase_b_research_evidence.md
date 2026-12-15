# Phase B research evidence

## Scope and status

The source abstract proposes OCR for images and scanned documents, PII detection on extracted text, role profiles for Developer, HR and Finance, role-aware anomaly detection, combined risk, and allow/alert/block actions. Phase A implemented and locally verified the prototype paths described in [phase A](phase_a_verification.md). Phase B adds reproducible evaluation and reviews the base paper's six evaluation dimensions.

The prototype is suitable for a capstone demonstration and a conference manuscript draft. A submission claiming validated real-world effectiveness needs additional evidence. Venue acceptance cannot be guaranteed.

## Base paper comparison

Source is Markande et al., *SaaS API Monitoring for Data Leakage and Access Anomalies*, IEEE Access, 2026, DOI [10.1109/ACCESS.2026.3683585](https://doi.org/10.1109/ACCESS.2026.3683585). Page numbers below refer to the printed paper.

| Dimension | Local evidence | Remaining verification |
|---|---|---|
| SaaS API visibility, Table 1, p. 59715 | Provider mapping, event ingestion, identity checks and dashboard; regression suite passed | Compare real provider audit events with collected events and verify identity mappings in the deployed tenant |
| Offline cloud analysis, Sec. V-B | Content extraction, PII, metadata indexing and cached analysis implemented and tested | Measure full cloud sync coverage, failures and latency against a representative deployed file corpus; verify live Pinecone persistence if used |
| Live monitoring and enforcement, Sec. V-C | 1,200 simulated sessions through proxy hooks and FastAPI ASGI, zero decision errors; mean 4.914 ms, p95 9.300 ms | Actual upstream traffic, TLS negotiation and selective interception, real SaaS blocking and WAN/database latency require a controlled deployment |
| Privacy and EWMA, Sec. V-D, Table 2 | Presidio and adaptive behavior tested; OCR evaluation below and synthetic C1–C6 scenarios rerun | Compare against an actual Ollama model on the same labeled corpus; validate behavior on independent telemetry |
| Dashboard and alert delivery, Sec. V-E, Table 3 | Local dashboard rendered and alert results verified in Phase A; local dashboard opens on port 5173 | Live Slack/Jira delivery and a human raw-log versus dashboard study require external services and participants |
| Ablation, Sec. V-F, Table 4 | C1–C6 rerun on 10 synthetic scenarios, 866 events | The benchmark is a separate simulation of component decisions. It does not establish production notification delivery or independently validate the full role-aware pipeline |

The paper reports 279 ms average end-to-end latency and 180 ms burst blocking in its own setup. The local proxy test uses an in-memory database and excludes real upstream and WAN traffic. Its latency cannot establish an improvement over those paper figures. The local EWMA uses an interval-adjusted update, which differs from the paper's discrete update when elapsed-time scaling is supplied. Risk weights and role rules are engineering choices.

## Proposed enhancements

The [enhancement report](../experiments/results/phase_b/enhancements.json) records a run using Presidio and Tesseract 5.4.0 on 100 synthetic source documents, each represented as PNG and image-only PDF. These two formats share source text and are not independent samples.

| Metric | PNG | Scanned PDF |
|---|---:|---:|
| Documents | 100 | 100 |
| Any-PII true positives / false positives / true negatives / false negatives | 50 / 0 / 50 / 0 | 50 / 0 / 50 / 0 |
| Shared-type document micro precision | 86.71% | 86.71% |
| Shared-type document micro recall | 81.58% | 81.58% |
| Shared-type document micro F1 | 84.07% | 84.07% |
| Character error rate | 22.31% | 22.21% |
| Extraction failures | 0 | 0 |

The native-text-only baseline detects zero positives in this image-only corpus. Shared-type scores evaluate presence of mapped types per document, without span matching. Card and phone recall were low. The corpus does not represent all real scans or languages. The 16 manually specified role cases produced 9 true positives and 7 true negatives. They are regression checks with limited coverage. A larger independent role dataset and false-positive analysis are needed for publication claims.

## Ablation and limitations

[Generalization JSON](../experiments/results/phase_b/generalization_c1_c6_20261215_082649.json) and [CSV](../experiments/results/phase_b/generalization_c1_c6_20261215_082649.csv) contain the full results. Across the ten scenarios, mean F1 was 39.6% for C1, 39.6% for C2, 43.3% for C3, 75.0% for C4 and C5, and 93.2% for C6. C6 adds cross-provider coverage, which affects this comparison. C5 alert simulation does not change detection decisions. Slack/Jira counters are simulated and the corrected report schema separates them from actual deliveries. These scenarios are synthetic and the per-scenario mean differs from pooled event-level F1.

[Proxy report](../experiments/results/phase_b/proxy_latency_1200_20261215_082617.json) records the measured environment and limitations. The local test run recorded 639 passed and 8 skipped. Four skips require real standalone MongoDB integration setup and four require direct Tesseract availability in the test environment. The separate OCR experiment ran real Tesseract.

## Corrections

- Separated simulated notification counts from actual Slack/Jira delivery counts.
- Removed runtime downloading and execution of a third-party OCR binary. OCR now reports unavailable if an installed executable cannot be found. Deployment must provision Tesseract during the build or through the operating system.
- Added [enhancement evaluation script](../scripts/evaluate_phase_b_enhancements.py) with document-level and mapped-type metrics, text error rates and explicit limitations.

## Deployment and study checklist

- [ ] Verify deployed Google Drive and Microsoft Graph credentials, actual event coverage, identity attribution and file sync. Record provider, timestamps, expected and observed counts.
- [ ] Verify live Pinecone index configuration, upsert/query and restart recovery, if used.
- [ ] Deliver a controlled synthetic alert to the authorized Slack channel and create a test Jira issue in the authorized project. Record delivery IDs and timings.
- [ ] Run a controlled real proxy session with approved test accounts and traffic. Verify TLS versions, selective bypass, allow/block behavior and latency including upstream and database costs.
- [ ] Run standalone MongoDB concurrency tests and confirm deployment OCR availability.
- [ ] Conduct a consented, faculty-approved usability study comparing raw logs and dashboard tasks. Record task time, accuracy and false escalations using the [protocol](usability_evaluation_protocol.md).
- [ ] Evaluate independent role-labeled events, real or independently sourced scans, and additional adversarial cases. Report uncertainty and failures.
- [ ] Run the Presidio/Ollama comparison with a specified available model and record actual model configuration and runtime. Prepare related work, novelty justification and venue-specific manuscript requirements.

No production deployment, external message, or human study was performed during Phase B.

## Reproduction

From the project directory with the virtual environment active, run `python scripts/evaluate_phase_b_enhancements.py`, `python scripts/run_ablation_benchmark.py --generalize --output-dir experiments/results/phase_b`, `python scripts/run_proxy_latency_1200.py --output-dir experiments/results/phase_b`, and `python -m pytest -q`. OCR requires an installed Tesseract executable and English language data.
