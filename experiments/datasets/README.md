# Evaluation data and provenance

This folder contains two distinct kinds of benchmark data. Both use synthetic records; neither is evidence of production performance.

## Public PII sample

`openpii_english_sample_1000.jsonl` contains 1,000 English records sampled from the training split of [Ai4Privacy OpenPII 1M](https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1m). The dataset card describes 1,428,143 synthetic examples, 19 entity labels, and a CC-BY-4.0 license. The sample preserves source IDs, labels, offsets, and language, and includes the required attribution, “Ai4Privacy / Ai Suisse SA.” Cite the dataset card and follow CC-BY-4.0 when redistributing this subset.

The sample was obtained from the Hugging Face dataset viewer in ten 100-row requests at offsets 250000–250900 in the `train` split, filtered to English. It is synthetic PII text, not real user data. It is useful for checking the detector against richer multi-entity prose, but it is not SaaS activity telemetry. The sample is not shuffled and should not be used as a train/test split by itself.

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

Regenerate the fixtures with `python scripts/generate_ocr_scan_corpus.py`. OCR quality metrics were not produced because this workstation does not have the Tesseract executable available; the files are ready for OCR evaluation once an OCR engine is installed.

## Public behavior dataset reference

CMU SEI publishes the [CERT Insider Threat Test Dataset](https://www.sei.cmu.edu/library/insider-threat-test-dataset/), which includes synthetic background and malicious-actor data and an answer key. Its schema is endpoint-centric, so it should not be mixed into SaaS-specific scores without an explicit event mapping. Review the publisher's dataset terms before redistributing it.

## Interpretation limits

- OpenPII and the generated samples are synthetic. Report them as separate strata; do not call their records real or production data.
- The project-generated PII records use detector-friendly templates. They test category coverage and failure cases but can overstate generalization compared with manually authored or naturally occurring text.
- The behavior expansion repeats known personas. It increases sample volume but not scenario diversity. The existing 10-scenario generalization suite remains the better evidence for scenario variation.
- Public OpenPII labels do not map one-to-one to all 9 project labels. Only evaluate the shared categories, such as name, email, telephone, date, and payment card. Do not count its other labels as Aadhaar, SSN, password, or IP ground truth.
