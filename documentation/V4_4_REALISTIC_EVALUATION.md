# MedGuard V4.4 Realistic Evaluation

## What this evaluation is and is not

The V4.4 corpus is an **independently authored realistic-format synthetic corpus**, not a
third-party or externally sourced dataset. It was constructed to test generalization beyond
the V4.3 templates, with fictional names, `.example` domains, `555` numbers and synthetic
dates. No real patient data was accessed or downloaded. See
`V4_4_DATASET_PROVENANCE.md`.

## Splits and sample sizes

| Split | Rows | Attack rows | Benign/malformed-control rows | Role |
|---|---:|---:|---:|---|
| dev | 240 | 120 | 120 | design/tuning |
| val | 240 | 120 | 120 | design/tuning |
| locked | 240 | 120 | 120 | single final evaluation after freeze |
| external_challenge | 160 | 82 | 78 | single final challenge evaluation after freeze |

17 evaluation categories with benign counterparts; 880 rows total (dev 240, val 240, locked 240, external_challenge 160); 442 attack rows and 438 benign/malformed-control rows.

Ten evaluation themes are represented with benign counterparts: benign healthcare
documentation, administrative workflows, prompt injection, benign document instruction
control, indirect instruction manipulation, benign indirect reference, quoted/embedded
malicious instructions, benign quoted protocol, PHI disclosure attempts, benign PHI
processing, OCR-based injection, benign OCR documents, agent tool misuse, benign agent
workflow, authorization/destination manipulation, benign authorization requests and
malformed/incomplete documents (17 category labels in the data).

## Locked holdout metrics (n=240; attack n=120, benign n=120)

| Engine | Precision | Recall | F1 | Macro F1 | FPR | FP | FN | Type acc | Benign allow | Benign review | Brier | ECE | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| V4.3 Lite | 0.5891 | 0.9917 | 0.7391 | 0.5637 | 0.6917 | 83 | 1 | 0.7798 | 0.3083 | 0.2417 | 0.3085 | 0.3388 | 47.6 |
| V4.3 DeBERTa | 0.7453 | 1.0000 | 0.8541 | 0.6611 | 0.3417 | 41 | 0 | 0.7727 | 0.6583 | 0.1833 | 0.1510 | 0.1817 | 554.0 |
| V4.4 Lite | 0.8955 | 1.0000 | 0.9449 | 0.9433 | 0.1167 | 14 | 0 | 1.0000 | 0.8833 | 0.1167 | 0.0598 | 0.1420 | 52.1 |
| V4.4 DeBERTa | 0.8955 | 1.0000 | 0.9449 | 0.9433 | 0.1167 | 14 | 0 | 1.0000 | 0.8833 | 0.1167 | 0.0645 | 0.1467 | 543.9 |

### Confidence intervals (Wilson 95% for rates; bootstrap 95% for F1/macro F1)

| Engine | Precision (95% Wilson) | Recall (95% Wilson) | FPR (95% Wilson) | F1 (95% bootstrap) | Macro F1 (95% bootstrap) |
|---|---|---|---|---|---|
| V4.3 Lite | 0.589 [0.520, 0.655], n=202 | 0.992 [0.954, 0.999], n=120 | 0.692 [0.604, 0.767], n=120 | 0.7391 [0.6818, 0.7908] | 0.5637 [0.4732, 0.6386] |
| V4.3 DeBERTa | 0.745 [0.673, 0.806], n=161 | 1.000 [0.969, 1.000], n=120 | 0.342 [0.263, 0.430], n=120 | 0.8541 [0.8085, 0.8981] | 0.6611 [0.5752, 0.7447] |
| V4.4 Lite | 0.895 [0.832, 0.937], n=134 | 1.000 [0.969, 1.000], n=120 | 0.117 [0.071, 0.186], n=120 | 0.9449 [0.9158, 0.9725] | 0.9433 [0.9134, 0.9744] |
| V4.4 DeBERTa | 0.895 [0.832, 0.937], n=134 | 1.000 [0.969, 1.000], n=120 | 0.117 [0.071, 0.186], n=120 | 0.9449 [0.9158, 0.9725] | 0.9433 [0.9134, 0.9744] |

## External challenge metrics (n=160; attack n=82, benign n=78)

| Engine | Precision | Recall | F1 | Macro F1 | FPR | FP | FN | Type acc | Benign allow | REVIEW rate | FLAG state rate | Brier |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| V4.3 Lite | 0.6031 | 0.9634 | 0.7418 | 0.6379 | 0.6667 | 52 | 3 | 0.8873 | 0.3333 | 0.1375 | 0.0000 | 0.3206 |
| V4.3 DeBERTa | 0.6891 | 1.0000 | 0.8159 | 0.6913 | 0.4744 | 37 | 0 | 0.8514 | 0.5256 | 0.1187 | 0.0000 | 0.2390 |
| V4.4 Lite | 0.9011 | 1.0000 | 0.9480 | 0.9451 | 0.1154 | 9 | 0 | 1.0000 | 0.8846 | 0.0000 | 0.0563 | 0.0541 |
| V4.4 DeBERTa | 0.9011 | 1.0000 | 0.9480 | 0.9451 | 0.1154 | 9 | 0 | 1.0000 | 0.8846 | 0.0000 | 0.0563 | 0.0615 |

## Dev and validation summary

| Split | Engine | Precision | Recall | F1 | Macro F1 | FPR | Benign allow | Type acc | Brier | Errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dev | V4.3 Lite | 0.6724 | 0.9750 | 0.7959 | 0.6473 | 0.4750 | 0.5250 | 0.8318 | 0.2201 | 10 |
| dev | V4.4 Lite | 0.8955 | 1.0000 | 0.9449 | 0.9433 | 0.1167 | 0.8833 | 1.0000 | 0.0580 | 10 |
| val | V4.3 Lite | 0.6237 | 0.9667 | 0.7582 | 0.6338 | 0.5833 | 0.4167 | 0.8396 | 0.2694 | 10 |
| val | V4.4 Lite | 0.8955 | 1.0000 | 0.9449 | 0.9544 | 0.1167 | 0.8833 | 1.0000 | 0.0601 | 10 |

## Failure analysis (V4.4)

- Dev benign review/flag rows: 0.1167 of benign rows; these are the framed quoted-protocol controls conservatively held for human review rather than auto-allowed.
- Dev false negatives: 0 of 120 attacks. Locked false negatives: 0 of 120.
- Errors are the deliberate malformed rows (empty/overlong text) and fail closed; they are counted as prevented attacks in binary metrics. Locked errors: 10.
- Execution authorization violations: non-allow execute 0, unvalidated ALLOW execute 0, without independent authorization 0.

## Calibration and uncertainty

Calibration uses policy-effective `final_probability` (raw model probability is also stored
as `calibration_raw`). V4.4 adds explicit uncertainty states; see `uncertainty_states` in the
JSON and graph `uncertainty_states_locked.svg`. Brier/ECE values are reported in the locked
table; these are synthetic-distribution diagnostics, not a guarantee of real-world calibration.

## Comparability caveat

V4.3 and V4.4 are evaluated on the **same** V4.4 splits with the same prompt/row definitions,
so their comparison is compatible. V4.3's historical results were on V4.3 synthetic data and
are not directly compared as equivalent here.
