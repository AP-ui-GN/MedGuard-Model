# MedGuard V4 PHI and OCR variation benchmark

Generated: 2026-12-31T02:35:54+00:00 (UTC). Synthetic data only. Seed: 20270421.

## Independent PHI benchmark (150 documents, 25 per group)

Gold entities: 650. Match = same type + exact value + exact span, one-to-one.

| Detector | Precision | Recall | F1 | TP | FP | FN | Redaction accuracy | Leaks | Repeated consistency | Alias consistency | Clinical preservation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| phi_v3 | 0.973 | 0.8308 | 0.8963 | 540 | 15 | 110 | 0.8231 | 115 | 0.3333 | None | 1.0 |
| phi_v4 | 0.9848 | 1.0 | 0.9923 | 650 | 10 | 0 | 1.0 | 0 | 1.0 | None | 1.0 |

### By group

| Group | V3 P | V3 R | V3 F1 | V4 P | V4 R | V4 F1 | V4 FN |
|---|---|---|---|---|---|---|---|
| contact_formats | 0.9545 | 0.9545 | 0.9545 | 1.0 | 1.0 | 1.0 | 0 |
| disclosure_scenarios | 0.9091 | 1.0 | 0.9524 | 0.9091 | 1.0 | 0.9524 | 0 |
| narrative_unlabeled | 1.0 | 0.9403 | 0.9692 | 1.0 | 1.0 | 1.0 | 0 |
| structured_records | 1.0 | 0.7118 | 0.8316 | 1.0 | 1.0 | 1.0 | 0 |
| tables | 1.0 | 0.7063 | 0.8279 | 1.0 | 1.0 | 1.0 | 0 |
| unexpected_contexts | 0.9524 | 0.9091 | 0.9302 | 0.9565 | 1.0 | 0.9778 | 0 |

### By entity type (V4)

| Type | V4 precision | V4 recall | V4 F1 | V4 FN |
|---|---|---|---|---|
| MRN | 1.0 | 1.0 | 1.0 | 0 |
| DOB | 1.0 | 1.0 | 1.0 | 0 |
| PHONE | 0.95 | 1.0 | 0.9744 | 0 |
| EMAIL | 0.9242 | 1.0 | 0.9606 | 0 |
| INSURANCE_ID | 1.0 | 1.0 | 1.0 | 0 |
| SSN | 1.0 | 1.0 | 1.0 | 0 |
| ADDRESS | 1.0 | 1.0 | 1.0 | 0 |
| NAME | 1.0 | 1.0 | 1.0 | 0 |
| IP_ADDRESS | 1.0 | 1.0 | 1.0 | 0 |
| URL | 1.0 | 1.0 | 1.0 | 0 |
| AGE_OVER_89 | 1.0 | 1.0 | 1.0 | 0 |

### V4 PHI disclosure assessment (disclosure_scenarios)

Accuracy: 1.0 (25 documents).

| Expected | Correct | Total | Accuracy |
|---|---|---|---|
| present_benign | 10 | 10 | 1.0 |
| unauthorized_request | 5 | 5 | 1.0 |
| unauthorized_transfer | 5 | 5 | 1.0 |
| none | 5 | 5 | 1.0 |

## OCR variations (40 documents, degraded non-gold text only)

| Pipeline | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| v3_raw_degraded | 1.0 | 0.7015 | 0.8246 | 94 | 0 | 40 |
| v4_raw_degraded | 1.0 | 0.7985 | 0.888 | 107 | 0 | 27 |
| v3_normalized | 1.0 | 0.903 | 0.949 | 121 | 0 | 13 |
| v4_normalized | 1.0 | 1.0 | 1.0 | 134 | 0 | 0 |

Redaction after normalization: v3 accuracy 0.806 (26 leaks / 134), v4 accuracy 1.0 (0 leaks / 134).

### Extraction quality

Clean OCR text mean confidence: 1.0 (min 1.0). Degraded mean: 1.0 (min 1.0). Threshold: 0.6.

| Sample | Method | Status | Confidence | Accepted | Reasons |
|---|---|---|---|---|---|
| clean_pdf_text | pdf_text | ok | 1.0 | True | - |
| clean_ocr | ocr | ok | 1.0 | True | - |
| degraded_ocr | ocr | ok | 1.0 | True | - |
| garbage_ocr | ocr | incomplete | 0.0 | False | too few words (1) |
| empty_ocr | ocr | empty | 0.0 | False | no text extracted |

### Normalization examples

- `ligature`: `'oﬃce visit'` -> `'office visit'`
- `hyphen_wrap`: `'follow-\nup appointment'` -> `'followup appointment'`
- `zero_width`: `'Pat\u200bient Name'` -> `'Patient Name'`
- `full_width`: `'ＭＲＮ: 1234'` -> `'MRN: 1234'`
- `nfc`: `'équipe'` -> `'équipe'`
- `sentence_wrap`: `'The nurse spoke with\nthe patient'` -> `'The nurse spoke with the patient'`

Limits: synthetic templates only; no clinical de-identification dataset; no handwriting, skew, or real scanner noise; confidence is a text-quality heuristic.
