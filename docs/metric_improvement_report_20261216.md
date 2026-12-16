# Targeted PII span and count improvement (2026-12-16)

PII name recognition and the paper benchmark's entity-count scorer were refined.
No push or deployment occurred. The CRF model remains 528 KiB and uses the
existing `python-crfsuite` runtime dependency.

## Scoring correction

The source labels `GIVENNAME` and `SURNAME` can annotate adjacent pieces of one
name, while the app taxonomy reports one `PERSON` span. The exact-span/count
scorer now coalesces adjacent whitespace-separated name components into one
app-level `PERSON` entity. Character-level masks still use the unmodified
source spans. A regression test checks both behaviors. Consequently, earlier
strict span/count numbers computed by counting raw name components (21.2% and
32.0%) are not comparable to the corrected metric and should be retired.

## Results

The paper-style benchmark is the project's 50 hand-authored samples. Its
historical evaluator counted distinct entity types, although the paper describes
the metric as the correct total number of entities. The evaluator now counts
detected entity occurrences and supports explicit gold counts for repeated
types. Every current fixture has at most one occurrence per expected type.
This corpus has already informed detector changes; its new score is a regression
result, not an independent estimate.

The mixed 1,000-record OpenPII validation sample has 938 supported-PII records
and 62 controls. It has also been inspected during development, so it is not a
sealed benchmark. The separate 1,127-record sample contains only positives;
its count score is positive-document-only, and presence is recall, not accuracy.

| Metric | Paper target | Before (1,000-row model) | Updated model, mixed set | Updated model, fresh positive-only set |
|---|---:|---:|---:|---:|
| Strict exact-span F1 | About 85% | 85.88% | **87.68%** | **86.64%** |
| Exact entity occurrences per document, OpenPII | Not directly comparable to Table 2 | 57.8% | **61.9%** | **56.3%** |
| Paper-style exact entity-count accuracy, 50 fixtures | 96% | 86% (historical run) | **100%** | Not run |
| Character-level micro F1 (guard metric) | About 85% | 89.77% | 90.89% | 90.30% |
| Five-type macro character F1 (guard metric) | 83% | 86.45% | 87.12% | 86.74% |
| PII-presence accuracy (mixed-set guard) | >96% | 96.2% | 96.7% | Not applicable: all records are positive |

The 50-case paper-style result clears 96%, but it is small, synthetic,
hand-authored, and was used in error analysis. The 1,000-document public
OpenPII exact-occurrence count is only 61.9%; this is a different, harder
measurement and does not meet 96%. Do not merge these scores or claim 100%
general PII count accuracy. The paper does not provide its original corpus or
enough annotation detail for a faithful independent reproduction.

The strict-span target clears 85% on both OpenPII samples. Exact occurrence
count improved by 1.5 percentage points on the mixed set; it remains far below
96%. The paper-style 50-case regression reaches 100% after the name-context
and Presidio overlap fixes, but that score is not independent validation.

## Guard metrics and unrelated metrics

The updated detector keeps the measured OpenPII guard metrics above their cited
floors: mixed-set presence accuracy is 96.7%, character micro F1 is 90.89%, and
five-type macro character F1 is 87.12%. These are small changes from the prior
model; phone and card per-type F1 remain materially lower than the macro result.
On OCR fixture source text (without running OCR), PII presence is 100% and
shared-type micro F1/accuracy is 95.74%/97.40%. This only checks the downstream
detector, not OCR extraction.

The full OCR extraction benchmark was rerun with installed Tesseract 5.4.0 and
English language data. PNG and scanned-PDF sets each detected PII in all 50
positive fixtures, had no detections in the 50 controls, and had zero extraction
failures. Character error rates were 22.24% (PNG) and 22.26% (PDF). Shared-type
document micro F1/accuracy was 95.39%/97.20% (PNG) and 95.05%/97.00% (PDF).
The image and PDF fixtures use the same source documents, so they are not
independent samples.

Role policy, sharing policy, anomaly logic, and proxy logic were not changed.
The sharing matrix remains 100% on its 1,152 synthetic conformance cases; it
was not deliberately reduced. These conformance scores are not production
classification estimates.

## Verification

- Focused PII tests: **12 passed**.
- Full suite with installed Tesseract and English data: **712 passed, 4
  skipped, 3 deprecation warnings** in 116.63 seconds. Four skipped tests
  require a real standalone MongoDB.
- Fresh positive-only result:
  `experiments/results/phase_b_improved/pii_span_count_positive_final_20261216.json`.
- Mixed-set result:
  `experiments/results/phase_b_improved/pii_span_count_mixed_20261216.json`.
- Current OCR result using the lightweight runtime engine:
  `experiments/results/phase_b_improved/enhancements_person_context_20261216.json`.
- Retrain the selected model with `scripts/train_person_crf.py` using the
  combined 2,527-record training sample and the documented CRF parameters.

The paper-style fixture now clears its 96% reference, while the larger OpenPII
exact-occurrence measurement does not. This is not proof of 96% generalizable
PII detection. Production has not changed; no push or deployment occurred.

## Follow-up validation before deployment

The free-tier deployment uses the lightweight regex analyzer because the
optional Presidio/spaCy stack is not installed in the low-memory container. To
make this explicit and reproducible, `render.yaml` and
`backend/.env.example` now set `PII_ENGINE=regex`. This configuration change is
local and has not been pushed. The local `.env` file and production service have
not been changed.

Both engines were evaluated on the same 1,000-record OpenPII mixed set:

| Engine | Exact document entity-count accuracy | Exact-span P/R | Character micro F1 | PII-presence accuracy |
|---|---:|---:|---:|---:|
| Regex (production-compatible) | **61.9%** | 88.00% / 87.35% | 90.89% | 96.7% |
| Presidio + spaCy (local optional stack) | **47.1%** | 73.33% / 78.05% | 83.64% | 95.0% |

Presidio did not improve the count metric and was worse on this corpus. This
does not show that either engine is universally superior; the OpenPII set has
already been used during development. The 96% paper number was measured on the
paper's own 50-document corpus, which is unavailable for exact reproduction.
The project still does not establish 96% count accuracy on a representative,
independent corpus.

An OCR raster-size check used the production-compatible regex engine, Tesseract
5.5.3 and the official English model. Raising the test raster edge from 1,800
to 2,600 pixels changed CER from roughly 22.2% to **22.21% (PNG)** and
**22.25% (PDF)**, with zero extraction failures, 100% PII-presence F1 and
95.05% mapped-type micro F1. This is a negligible CER change, so the product
limit was not raised; no memory increase is justified by this result. Other
pilot preprocessing/model variants also showed no material CER improvement.

Role policy scored 100% on 11,616 generated conformance cases. Those cases are
derived from the configured vocabulary and are not an independent estimate of
role-anomaly accuracy. C6 scored 93.19% mean F1 (100% precision, 88.53% recall,
0% FPR) across 50 repetitions of the same 10 synthetic scenario families.
The paper's C1-C6 table is qualitative and publishes no F1 target, so 96% is
not a paper requirement for this result. Neither score should be presented as
real-world accuracy.

The engine selection and configuration are now explicit in the source
deployment files, but live production remains unchanged until an approved
push/deploy. The requested 96% OpenPII count goal and lower OCR CER goal are
still unachieved. Do not claim those targets as completed.
