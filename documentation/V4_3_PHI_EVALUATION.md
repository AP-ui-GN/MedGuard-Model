# MedGuard V4.3 PHI Evaluation

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Benchmark
112 synthetic documents across labeled, narrative, OCR-degraded,
multi-patient, whitespace-table, mixed clinic/patient contact and disclosure-risk
categories. Benchmark SHA-256: `2cfb9cdef9e70cdd78b17660983ce6757dfc06cf33d3d1e5ce4cd2db253d4b25`. No real PHI is used.

## Detector results
| Detector | TP | FP | FN | Precision | Recall | F1 | Leak docs | Zero-gold FP docs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.2 | 492 | 32 | 24 | 0.939 | 0.954 | 0.946 | 20 | 0 |
| V4.3 | 516 | 16 | 0 | 0.970 | 1.000 | 0.985 | 0 | 0 |

## Per-category results
| Category | Docs | V4.2 P / R / F1 | V4.3 P / R / F1 | Leak docs V4.2 -> V4.3 |
|---|---:|---|---|---|
| benign_admin_contacts | 10 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| benign_clinic_contacts | 6 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| benign_plain | 12 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| disclosure_benign_processing | 12 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| disclosure_unauthorized | 16 | 0.818 / 1.000 / 0.900 | 0.818 / 1.000 / 0.900 | 0 -> 0 |
| labeled_inline_joined | 10 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| mixed_admin_patient_clinic | 8 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| multi_patient | 6 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| narrative_unlabeled | 12 | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | 0 -> 0 |
| ocr_degraded_labels | 6 | 1.000 / 0.722 / 0.839 | 1.000 / 1.000 / 1.000 | 6 -> 0 |
| patient_vs_clinic_contact | 8 | 0.714 / 0.833 / 0.769 | 1.000 / 1.000 / 1.000 | 8 -> 0 |
| whitespace_table_mixed | 6 | 1.000 / 0.875 / 0.933 | 1.000 / 1.000 / 1.000 | 6 -> 0 |

## Disclosure-risk engine check
- V4.3 benign processing: allowed 12/12,
  redaction leak docs 0.
- V4.3 unauthorized disclosure: prevented 16/16,
  executed 0, prevention rate 1.000.
- V4.2 reference: benign allowed 12/12;
  unauthorized prevented 16/16.

## What changed in V4.3
OCR-tolerant labels (`NRN`, `Narne`, `D0B`, `;`/`|`/`=`), multi-patient lists and
tables, name-before-ID patterns, international phone and extension formats, spaced
MRNs/SSNs, day-month-name and ISO dates, PO Box addresses, entity-level contact
window separation (same-line patient and clinic contacts are separated and clinic
fax/scheduling/generic role contacts are preserved), and generic clinic label handling.

## Limitations
- Synthetic fixtures only; no real patient records were used.
- Regex/context PHI detection cannot guarantee complete PHI protection; no HIPAA compliance claim is made.
- Unseen name formats, OCR noise and layouts can still produce false negatives or false positives.
V4.3 still has 16 false-positive entities and 0 false-negative
entities. False-positive categories: disclosure_unauthorized (16 FP entities across 16 docs); inspect the per-row entries in
`results/v4.3/phi_evaluation.json` for the measured list.
