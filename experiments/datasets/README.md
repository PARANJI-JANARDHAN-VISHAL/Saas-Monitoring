# Evaluation data and provenance

This folder contains two distinct kinds of benchmark data. Both use synthetic records; neither is evidence of production performance.

## Public PII sample

`openpii_english_sample_1000.jsonl` contains 1,000 English records sampled from the training split of [Ai4Privacy OpenPII 1M](https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1m). The dataset card describes 1,428,143 synthetic examples, 19 entity labels, and a CC-BY-4.0 license. The sample preserves source IDs, labels, offsets, and language, and includes the required attribution, “Ai4Privacy / Ai Suisse SA.” Cite the dataset card and follow CC-BY-4.0 when redistributing this subset.

The sample was obtained from the Hugging Face dataset viewer in ten 100-row requests at offsets 250000–250900 in the `train` split, filtered to English. It is synthetic PII text, not real user data. It is useful for checking the detector against richer multi-entity prose, but it is not SaaS activity telemetry. The sample is not shuffled and should not be used as a train/test split by itself.

`openpii_validation_en_holdout_1000.jsonl` is an earlier 1,000-row English sample from the original dataset's separate `validation` split. It was used as a development/selection sample once its results were inspected. `openpii_validation_en_final_1000.jsonl` is a disjoint 1,000-row subset from different validation-row offsets. Both retain `source_uid`, CC-BY-4.0 attribution, and only the supported common span labels. They are synthetic and publicly accessible; the final subset has now been examined during model comparison, so it is not a sealed benchmark.

`openpii_train_augmented_20261216.jsonl` contains 1,527 English records from
additional random pages of the OpenPII train split. It is disjoint from the
original 1,000-row train sample by source UID. The combined 2,527-row training
input is `openpii_train_combined_20261216.jsonl`.

`openpii_validation_positive_fresh_20261216.jsonl` contains 1,127 English
validation records with at least one entity in the app's supported taxonomy.
It is from separate validation pages and has no negative controls. Use it for
positive-document span/count checks only; document-presence accuracy cannot be
estimated from this positive-only subset.

The compact CRF sequence model at `backend/app/privacy/models/pii_sequence.crfsuite`
is trained from `openpii_train_combined_20261216.jsonl` using
`scripts/train_person_crf.py` (C1/C2 regularization 0.1/0.1, 200 iterations).
It predicts mapped name, email, telephone, date, and card spans. Validation
subsets have been examined during model comparison and are not sealed tests.

## Project-generated PII sample

`expanded_pii_synthetic.jsonl` is generated locally by `scripts/generate_expanded_pii_dataset.py`. The default output has 1,100 examples: 100 per each of 9 target categories, 100 multi-entity examples, and 100 negative controls. Seeded generation makes it reproducible. The source field marks every row as synthetic. The IDs, names, and credentials are fabricated; phone/email/IP examples use reserved demonstration ranges/domains where applicable.

Regenerate it with:

```powershell
python scripts/generate_expanded_pii_dataset.py --seed 20261213
```

## Project-generated SaaS behavior sample

`behavior_synthetic_1275.jsonl` is generated from the project's established persona templates, repeated across 15 daily cycles with seeded event timing jitter. It contains 1,275 events across Google Drive and OneDrive. This grows the event count while preserving the existing scenario assumptions; it does not create 15 independently authored threat scenarios.

Regenerate it with:

```powershell
python scripts/generate_expanded_behavior_dataset.py --seed 20261213 --cycles 15
```

## OCR fixture corpus

`ocr_synthetic_scans/` contains 100 labeled document fixtures (50 positive and 50 negative), each exported as a PNG and an image-only PDF. Positive text is sampled from the English OpenPII subset; negative text is generated locally. Every item is synthetic. The manifest records source IDs, gold entity offsets, expected text, and attribution. The pages include small scan variations (grayscale and a slight rotation).

Regenerate the fixtures with `python scripts/generate_ocr_scan_corpus.py`. OCR quality is evaluated with `python scripts/evaluate_phase_b_enhancements.py --output experiments/results/phase_b_improved/enhancements.json`. Results use Tesseract 5.5.3 and the system English model; they measure PII-presence detection, shared entity-type presence, and character error on synthetic inputs. The final small-image-upscale run is `experiments/results/phase_b_improved/enhancements_upscaled_20261216.json`.

## Expanded behavioral and permission evaluations

`scripts/evaluate_role_profiles.py` executes a deterministic role-vocabulary conformance sweep across configured roles, resources, actions, event sources, and unverified/unknown controls. `scripts/evaluate_permission_sharing.py` exhaustively checks the explicit sensitivity + external-share/role-mismatch policy boundary matrix. Both measure implementation conformance on generated cases, not real-world detection accuracy.

Run the C1-C6 suite across five seeded replications of the 10 scenario families with `python scripts/run_ablation_benchmark.py --generalize --replicates 5 --output-dir experiments/results/phase_b_improved`. Replications vary seeded values and event timing; they do not create new scenario families.

## Public behavior dataset reference

CMU SEI publishes the [CERT Insider Threat Test Dataset](https://www.sei.cmu.edu/library/insider-threat-test-dataset/), which includes synthetic background and malicious-actor data and an answer key. Its schema is endpoint-centric, so it should not be mixed into SaaS-specific scores without an explicit event mapping. Review the publisher's dataset terms before redistributing it.

## Interpretation limits

- OpenPII and the generated samples are synthetic. Report them as separate strata; do not call their records real or production data.
- The project-generated PII records use detector-friendly templates. They test category coverage and failure cases but can overstate generalization compared with manually authored or naturally occurring text.
- The behavior expansion repeats known personas. It increases sample volume but not scenario diversity. The existing 10-scenario generalization suite remains the better evidence for scenario variation.
- Public OpenPII labels do not map one-to-one to all 9 project labels. Only evaluate the shared categories, such as name, email, telephone, date, and payment card. Do not count its other labels as Aadhaar, SSN, password, or IP ground truth.
