# Production Closeout and Independent Evaluation — 2026-12-16

## Deployment and production checks

- GitHub `main` and local `HEAD` are at commit `9fd40b12ff9f21e0584de9a9fe7ac02062a8119d` (`Calibrate provider activity risk timing`). Render reported this commit deployed successfully.
- Production `/health` returned `status: ok` with the database connected. The production health page showed Google Drive activity healthy, OneDrive connected, Pinecone connected, and memory at 123.4 MiB of 512 MiB at the observation time.
- Post-deploy Slack webhook check: posted a harmless message in `#monitor-name-test-20261215`; Live Activity showed `slack.message` from Provider Webhook, Slack actor `U0CP52J1KU4`, provider display name `SaaS Security Monitor`, mapped to `user1`. Event detail reported behavior **within baseline**, deviation 2.67, no linked alert and no PII finding. This verifies delivery and expected low-risk scoring for this one event; it does not establish population-level production accuracy.
- Google Drive dataset folders and the named test documents were restricted as authorized in the preceding closeout work. The incorrect Google service-account-to-user mapping was revoked for future activity. Historical events retain their prior attribution.

## Alert review

Production queue showed 25 alerts: 10 critical, 15 high, and 24 unresolved. The 14 behavior-only high alerts were moved to **Investigating** with a note to verify actor and provider event/receipt timestamps before closure. All 10 critical sensitivity, role, and endpoint alerts were moved to **Investigating**, with notes retaining them for review; none were dismissed. Three endpoint critical alerts use `demo_evt` identifiers and are flagged for synthetic-versus-real provenance review. The one alert explicitly labeled “Test High Risk Alert for Integration Check” was dismissed with an audit note explaining that it was a test. After triage, the only dismissed record in the page was that test alert.

## Independent synthetic holdout runs

The scripts below were run on 2026-12-16. The analyzers did not train on these samples; labels were used only for scoring. These datasets are synthetic and are not evidence of accuracy on a real enterprise tenant.

### Behavioral C1–C6 generalization

Run: `python scripts/run_ablation_benchmark.py --generalize --seed 20261216 --output-dir experiments/results/closeout_20261216`

This generated 10 scenario datasets totaling 866 events, with blind input/label separation. C6 produced TP=356, FP=0, TN=496, FN=14; mean F1=0.9319 (SD=0.1005; 95% t interval 0.860–1.000), mean recall=0.8854 (SD=0.1514), mean precision=1.0000, mean FPR=0.0000. The wide across-scenario spread and synthetic persona design limit generalization claims. Detailed JSON and CSV are in `experiments/results/closeout_20261216/`.

### PII detector against separate public synthetic sample

Run: `python scripts/evaluate_expanded_pii_dataset.py`

The public Ai4Privacy/OpenPII English sample contains 1,000 records. Only five equivalent labels were scored (card, date, email, person, phone); unsupported source labels were excluded. Results are document-level entity presence, not span-level extraction. Presidio: precision 0.8800, recall 0.8287, F1 0.8536, accuracy 0.8400 (TP=2332, FP=318, FN=482, TN=1868). Regex fallback: precision 0.8448, recall 0.3348, F1 0.4795, accuracy 0.5910 (TP=942, FP=173, FN=1872, TN=2013). This separate sample shows materially lower results than the template-generated project set and should be included in any honest project metrics.

The companion 1,100-record project-generated synthetic set scored Presidio precision 0.9579, recall 0.9291, F1 0.9433, accuracy 0.9865; regex precision 1.0000, recall 0.7798, F1 0.8763, accuracy 0.9733. These template-derived figures are supplemental and likely optimistic; do not present them as real-world accuracy.

Full report: `experiments/results/expanded_pii_eval_20261216_162333.json`.

## OCR and role-test scope

The fresh OCR rerun was not possible on this workstation because the Tesseract executable is unavailable (`Tesseract is unavailable`). Prior Phase B evaluation artifacts exist for 100 synthetic image and scanned-PDF fixtures; they are not rerun evidence for this closeout. Production `/health` reported Tesseract OCR available, but a fresh production OCR upload was not part of this final browser check. The 16 role cases are a hand-authored regression set, not an independent population estimate.

### Follow-up production OCR check

After this report was first committed, a production upload of `positive_ocr_pii_verification.pdf` confirmed positive OCR extraction: Tesseract, one page, one `EMAIL_ADDRESS` entity (MODERATE), score `5/100`. The category remained `SAFE` because the documented threshold is `SENSITIVE` at 20/100; the result card simultaneously said “No recognized sensitive data was detected,” which contradicted the entity list. `frontend/src/pages/SensitiveFiles.jsx` now renders `PII FOUND · LOW RISK` for a SAFE-tier result with one or more detected entities, uses an amber visual cue, and explains that the score is below the 20/100 SENSITIVE threshold. The score and tier formula are unchanged. The generated PDF is retained at `artifacts/positive_ocr_pii_verification.pdf` for repeat checks.

## Verification boundary

Automated suite evidence from the closeout work: 690 passed, 8 skipped, 3 warnings. Skips require external MongoDB or optional OCR conditions. This closeout used the local verification virtual environment; no production test data was generated for the holdout runs. The new benchmark artifacts and this report are local repository evidence; they do not modify the production service or trigger another Render deployment.
