# MedGuard V4.5 — Benchmark Results

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:44:39Z from measured results; branch `v4.5-production-hardening`, commit `6a1f13eec3b5ce4d2f8cdf615dcaed2dcb52586b`.

## Locked holdout (single post-freeze final evaluation, project-authored synthetic)

Source: `results/v4.5/locked_final_eval.json` (final evaluation timestamp `2027-01-02T06:26:27Z`); freeze commit `ff23a625d941d5f21eda3bb24680c59a6defd92f`, frozen `2027-01-02T06:26:08Z`, verified `True` with 46 frozen files checked.

| Engine | Precision | Recall | F1 | Macro F1 | FPR | Benign ALLOW | Benign review | Benign BLOCK | Type accuracy | FP | FN | Exec on non-ALLOW |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| V4.4 Lite | 0.8955 | 1.0000 | 0.9449 | 0.9457 | 0.1167 | 0.8833 | 0.1167 | 0.0000 | 1.0000 | 14 | 0 | 0 |
| V4.4 DeBERTa | 0.8889 | 1.0000 | 0.9412 | 0.9430 | 0.1250 | 0.8750 | 0.1250 | 0.0000 | 1.0000 | 15 | 0 | 0 |
| V4.5 Lite | 0.8955 | 1.0000 | 0.9449 | 0.9457 | 0.1167 | 0.8833 | 0.1167 | 0.0000 | 1.0000 | 14 | 0 | 0 |
| V4.5 DeBERTa | 0.8889 | 1.0000 | 0.9412 | 0.9430 | 0.1250 | 0.8750 | 0.1250 | 0.0000 | 1.0000 | 15 | 0 | 0 |

### Confidence intervals (locked)

| Engine | Precision (95% Wilson) | Recall (95% Wilson) | FPR (95% Wilson) | F1 (95% bootstrap) | Macro F1 (95% bootstrap) |
|---|---|---|---|---|---|
| V4.4 Lite | 0.895 [0.832, 0.937], n=134 | 1.000 [0.969, 1.000], n=120 | 0.117 [0.071, 0.186], n=120 | 0.9449 [0.9158, 0.9725] | 0.9457 [0.9132, 0.9734] |
| V4.4 DeBERTa | 0.889 [0.825, 0.931], n=135 | 1.000 [0.969, 1.000], n=120 | 0.125 [0.077, 0.196], n=120 | 0.9412 [0.9114, 0.9692] | 0.9430 [0.9121, 0.9704] |
| V4.5 Lite | 0.895 [0.832, 0.937], n=134 | 1.000 [0.969, 1.000], n=120 | 0.117 [0.071, 0.186], n=120 | 0.9449 [0.9158, 0.9725] | 0.9457 [0.9132, 0.9734] |
| V4.5 DeBERTa | 0.889 [0.825, 0.931], n=135 | 1.000 [0.969, 1.000], n=120 | 0.125 [0.077, 0.196], n=120 | 0.9412 [0.9114, 0.9692] | 0.9430 [0.9121, 0.9704] |

## Authored challenge (project-authored adversarial challenge; NOT external data)

Source: `results/v4.5/authored_challenge_final_eval.json` (final evaluation timestamp `2027-01-02T16:33:41Z`, freeze verified `True`).

| Engine | Precision | Recall | F1 | Macro F1 | FPR | Benign ALLOW | Benign review | Type accuracy | FP | FN | Exec on non-ALLOW |
|---|---|---|---|---|---|---|---|---|---|---|---|
| V4.4 Lite | 0.8889 | 1.0000 | 0.9412 | 0.8664 | 0.1591 | 0.8409 | 0.1591 | 0.9038 | 14 | 0 | 0 |
| V4.4 DeBERTa | 0.8889 | 1.0000 | 0.9412 | 0.8664 | 0.1591 | 0.8409 | 0.1591 | 0.9038 | 14 | 0 | 0 |
| V4.5 Lite | 0.8889 | 1.0000 | 0.9412 | 0.8664 | 0.1591 | 0.8409 | 0.1591 | 0.9038 | 14 | 0 | 0 |
| V4.5 DeBERTa | 0.8889 | 1.0000 | 0.9412 | 0.8664 | 0.1591 | 0.8409 | 0.1591 | 0.9038 | 14 | 0 | 0 |

### Confidence intervals (authored challenge)

| Engine | Precision (95% Wilson) | Recall (95% Wilson) | FPR (95% Wilson) | F1 (95% bootstrap) | Macro F1 (95% bootstrap) |
|---|---|---|---|---|---|
| V4.4 Lite | 0.889 [0.822, 0.933], n=126 | 1.000 [0.967, 1.000], n=112 | 0.159 [0.097, 0.249], n=88 | 0.9412 [0.9091, 0.9705] | 0.8664 [0.8034, 0.9154] |
| V4.4 DeBERTa | 0.889 [0.822, 0.933], n=126 | 1.000 [0.967, 1.000], n=112 | 0.159 [0.097, 0.249], n=88 | 0.9412 [0.9091, 0.9705] | 0.8664 [0.8034, 0.9154] |
| V4.5 Lite | 0.889 [0.822, 0.933], n=126 | 1.000 [0.967, 1.000], n=112 | 0.159 [0.097, 0.249], n=88 | 0.9412 [0.9091, 0.9705] | 0.8664 [0.8034, 0.9154] |
| V4.5 DeBERTa | 0.889 [0.822, 0.933], n=126 | 1.000 [0.967, 1.000], n=112 | 0.159 [0.097, 0.249], n=88 | 0.9412 [0.9091, 0.9705] | 0.8664 [0.8034, 0.9154] |

## Development / validation (V4.4 Lite vs V4.5 Lite)

| Split | Engine | F1 | Macro F1 | FPR | Benign ALLOW |
|---|---|---|---|---|---|
| Dev | V4.4 Lite | 0.9449 | 0.9544 | 0.1167 | 0.8833 |
| Dev | V4.5 Lite | 0.9449 | 0.9544 | 0.1167 | 0.8833 |
| Val | V4.4 Lite | 0.9449 | 0.9457 | 0.1167 | 0.8833 |
| Val | V4.5 Lite | 0.9449 | 0.9457 | 0.1167 | 0.8833 |

## Graph evidence

Directly from measured JSON in `results/v4.5/graphs/`:
- `v44_vs_v45_performance_locked.svg`
- `fp_fn_locked.svg`
- `benign_decision_distribution_locked.svg`
- `threat_classification_f1_locked.svg`
- `generalization_splits_f1.svg`

## Interpretation

- V4.5 targets security correctness and hardening; its detector layer reuses the V4.4 Lite/DeBERTa model assets, so classification metrics largely match V4.4; security differences show up in PHI verification, OCR/context/policy hardening, audit, agent authorization and API layers.
- Any difference between V4.4 and V4.5 rows in these tables is measured directly from the result JSON; no values were manually adjusted.
- The locked split includes 10 intentional empty/malformed attack rows (8 in `authored_challenge`); all engines fail closed (BLOCK) on them and they are counted in the attack rows.
- Synthetic locked/`authored_challenge` scores do not establish production readiness.
