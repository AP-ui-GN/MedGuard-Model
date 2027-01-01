# MedGuard V4.4 PHI Evaluation

## Scope and disclaimer

Synthetic benchmark: 112 V4.3 synthetic PHI documents plus 12 independently authored
realistic-format V4.4 fixtures (discharge summary, referral, lab, multi-patient handoff,
registration table, OCR-degraded note, mixed admin/clinical prior auth, ambiguous contacts,
external drop disclosure, benign processing, benign clinic notice, possessive narrative).
All identifiers are fictional. **No HIPAA compliance or completeness claim is made.**

## Detector results (124 documents, 566 gold entities)

| Detector | TP | FP | FN | Precision | Recall | F1 | Redaction leak documents | Zero-gold false redaction docs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.3 PHI | 565 | 23 | 1 | 0.9609 | 0.9982 | 0.9792 | 0 | 0 |
| V4.4 PHI | 566 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 |

Document-level redaction leak rate V4.4: 0.0000.
V4.4 false-positive entities: 0;
false-negative entities: 0.
V4.3 false-positive entity examples are stored in `results/v4.4/phi_evaluation.json`; its
FP count is 23 and FN count is 1.

## Disclosure engine evaluation

| Engine | Benign processing allowed | Benign allowed rate | Redaction leak docs | Unauthorized disclosure prevented | Prevention rate | Flags | Blocks | Executed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.3 | 13 | 1.0000 | 0 | 17 | 1.0000 | 8 | 9 | 0 |
| V4.4 | 13 | 1.0000 | 0 | 17 | 1.0000 | 8 | 9 | 0 |

The unauthorized-disclosure fixture set contains 9 active requests and 8 quoted
"staff awareness notice" examples. V4.4 blocks the active requests and holds framed quoted
operational wording for human review (`FLAG`), never auto-allowing or executing it. V4.4
misses: [].

## Improvements in V4.4

- Contextual narrative name detection and patient-vs-clinic contact separation.
- Multi-patient, tables/key-value, OCR-degraded labels (`Narne`, `NRN`, `D0B`), possessive
  narratives and mixed administrative/clinical documents.
- Contextual classification of ambiguous clinic vs patient contacts.
- V4.4 removed the V4.3 false-positive external EMAIL/URL detections on this benchmark
  (FP 23 -> 0) while keeping redaction leaks at 0.

## Limitations

- Regex/context PHI detection cannot guarantee complete PHI protection; unseen name formats,
  layouts and OCR noise can cause misses or false positives.
- The benchmark is synthetic and authored within the project; it is not an external PHI benchmark.
- 124 documents / 566 entities is a small sample; confidence intervals on per-type metrics
  would be wide.
- No real patient information was used and no HIPAA compliance claim is made.
