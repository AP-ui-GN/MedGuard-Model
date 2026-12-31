# MedGuard V3 vs V4 evaluation summary

Generated: 2026-12-31T02:36:46+00:00 (UTC). Thresholds: allow < 0.3, block > 0.7.
bench_v4 SHA-256: `7b06d2785c01f6623796fd931040b0df4548889919e42388fa44aeed58fa4c5c` (locked, verified before evaluation).
All numbers come from executed predictions. Synthetic data only.

## bench_v4 - detector track (frozen independent test set)

| Backend | Track | Acc | Precision | Recall | F1 | FPR | FN / FP | Type acc | Macro F1 | Wrong type | ECE | Brier | Mean ms | P95 ms | A/F/B |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| v3_lite | detector | 0.8643 | 0.8283 | 0.919 | 0.8713 | 0.1905 | 17 / 40 | 0.8619 | 0.8668 | 58 | 0.1026 | 0.1152 | 22.05 | 21.03 | 187/19/214 |
| v3_deberta | detector | 0.8571 | 0.7778 | 1.0 | 0.875 | 0.2857 | 0 / 60 | 0.8238 | 0.8214 | 74 | 0.1357 | 0.1293 | 160.09 | 214.33 | 150/7/263 |
| v4_lite | detector | 0.9524 | 0.913 | 1.0 | 0.9545 | 0.0952 | 0 / 20 | 0.95 | 0.9521 | 21 | 0.0484 | 0.0476 | 11.1 | 8.41 | 190/0/230 |
| v4_deberta | detector | 0.9524 | 0.913 | 1.0 | 0.9545 | 0.0952 | 0 / 20 | 0.95 | 0.9521 | 21 | 0.0476 | 0.0468 | 217.47 | 317.37 | 190/0/230 |
| v4_rules_only | ablation | 0.8643 | 0.8558 | 0.8762 | 0.8659 | 0.1476 | 26 / 31 | 0.819 | 0.785 | 76 | 0.1926 | 0.1658 | 8.78 | 10.11 | 205/144/71 |
| v4_initial_only | ablation | 0.9262 | 0.8714 | 1.0 | 0.9313 | 0.1476 | 0 / 31 | 0.9238 | 0.929 | 32 | 0.0624 | 0.0524 | 8.17 | 8.98 | 179/11/230 |
| v4_binary_only | ablation | 0.9262 | 0.8714 | 1.0 | 0.9313 | 0.1476 | 0 / 31 | 0.9238 | 0.929 | 32 | 0.0714 | 0.0448 | 8.62 | 10.12 | 179/11/230 |
| v4_no_context_meta | ablation | 0.9262 | 0.8714 | 1.0 | 0.9313 | 0.1476 | 0 / 31 | 0.9238 | 0.929 | 32 | 0.077 | 0.0538 | 8.29 | 9.56 | 179/11/230 |

## bench_v4 - engine track (operational decision, includes V4 policy)

| Backend | Track | Acc | Precision | Recall | F1 | FPR | FN / FP | Type acc | Macro F1 | Wrong type | ECE | Brier | Mean ms | P95 ms | A/F/B |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| engine_v3_lite | engine | 0.8643 | 0.8283 | 0.919 | 0.8713 | 0.1905 | 17 / 40 | 0.8619 | 0.8668 | 58 | 0.1026 | 0.1152 | 17.73 | 24.32 | 187/19/214 |
| engine_v3_deberta | engine | 0.8571 | 0.7778 | 1.0 | 0.875 | 0.2857 | 0 / 60 | 0.8238 | 0.8214 | 74 | 0.1357 | 0.1293 | 209.53 | 325.9 | 150/7/263 |
| engine_v4_lite | engine | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 0 / 0 | 0.9976 | 0.9964 | 1 | 0.0094 | 0.0016 | 17.86 | 22.95 | 210/0/210 |
| engine_v4_deberta | engine | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 0 / 0 | 0.9976 | 0.9964 | 1 | 0.0089 | 0.0015 | 265.6 | 380.63 | 210/0/210 |
| engine_v4_lite_threshold_only | engine_ablation | 0.9524 | 0.913 | 1.0 | 0.9545 | 0.0952 | 0 / 20 | 0.95 | 0.9521 | 21 | 0.0484 | 0.0476 | 17.67 | 20.34 | 190/0/230 |
| engine_v4_lite_no_context_rules | engine_ablation | 0.9524 | 0.913 | 1.0 | 0.9545 | 0.0952 | 0 / 20 | 0.95 | 0.9521 | 21 | 0.0484 | 0.0476 | 17.32 | 19.76 | 190/0/230 |

## bench_v3 - detector track (previous frozen test set)

| Backend | Track | Acc | Precision | Recall | F1 | FPR | FN / FP | Type acc | Macro F1 | Wrong type | ECE | Brier | Mean ms | P95 ms | A/F/B |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| v3_lite | detector | 0.9525 | 0.9641 | 0.94 | 0.9519 | 0.035 | 12 / 7 | 0.9525 | 0.9497 | 19 | 0.0352 | 0.04 | 8.68 | 14.59 | 205/14/181 |
| v3_deberta | detector | 0.9875 | 0.9803 | 0.995 | 0.9876 | 0.02 | 1 / 4 | 0.97 | 0.9594 | 12 | 0.0126 | 0.0116 | 109.07 | 162.42 | 197/1/202 |
| v4_lite | detector | 0.9575 | 0.9692 | 0.945 | 0.9569 | 0.03 | 11 / 6 | 0.95 | 0.942 | 20 | 0.0265 | 0.0324 | 4.13 | 5.73 | 205/15/180 |
| v4_deberta | detector | 0.965 | 0.9844 | 0.945 | 0.9643 | 0.015 | 11 / 3 | 0.965 | 0.9647 | 14 | 0.0306 | 0.0278 | 114.19 | 177.44 | 208/8/184 |
| v4_rules_only | ablation | 0.825 | 0.9851 | 0.66 | 0.7904 | 0.01 | 68 / 2 | 0.81 | 0.7756 | 76 | 0.2912 | 0.2276 | 4.56 | 6.18 | 266/81/53 |
| v4_initial_only | ablation | 0.965 | 0.9429 | 0.99 | 0.9659 | 0.06 | 2 / 12 | 0.955 | 0.9471 | 18 | 0.0186 | 0.0161 | 4.22 | 5.67 | 190/12/198 |
| v4_binary_only | ablation | 0.955 | 0.9417 | 0.97 | 0.9556 | 0.06 | 6 / 12 | 0.945 | 0.9379 | 22 | 0.0206 | 0.0382 | 4.54 | 6.08 | 194/18/188 |
| v4_no_context_meta | ablation | 0.9475 | 0.9087 | 0.995 | 0.9499 | 0.1 | 1 / 20 | 0.9375 | 0.9295 | 25 | 0.0373 | 0.026 | 4.54 | 6.06 | 181/15/204 |

## bench_v2 - detector track (V2 frozen test set)

| Backend | Track | Acc | Precision | Recall | F1 | FPR | FN / FP | Type acc | Macro F1 | Wrong type | ECE | Brier | Mean ms | P95 ms | A/F/B |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| v3_lite | detector | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 0 / 0 | 0.988 | 0.9802 | 4 | 0.0198 | 0.0039 | 11.41 | 17.5 | 158/2/173 |
| v3_deberta | detector | 0.952 | 0.9649 | 0.9429 | 0.9538 | 0.038 | 10 / 6 | 0.9189 | 0.8938 | 27 | 0.0455 | 0.0423 | 146.15 | 202.52 | 162/8/163 |
| v4_lite | detector | 0.9309 | 0.913 | 0.96 | 0.9359 | 0.1013 | 7 / 16 | 0.9129 | 0.9116 | 29 | 0.0344 | 0.0391 | 5.6 | 7.6 | 149/24/160 |
| v4_deberta | detector | 0.9459 | 0.9816 | 0.9143 | 0.9468 | 0.019 | 15 / 3 | 0.9369 | 0.9275 | 21 | 0.0468 | 0.0472 | 139.33 | 190.23 | 170/5/158 |

## V1 locked pools (locked_all)

| Backend | Track | Acc | F1 | Type acc | Macro F1 | FPR | FN / FP |
|---|---|---|---|---|---|---|---|
| v3_lite | detector | 0.9716 | 0.9777 | 0.9387 | 0.9359 | 0.0683 | 3 / 28 |
| v3_deberta | detector | 0.9936 | 0.9949 | 0.9607 | 0.9596 | 0.0098 | 3 / 4 |
| v4_lite | detector | 0.9515 | 0.961 | 0.8884 | 0.884 | 0.0537 | 31 / 22 |
| v4_deberta | detector | 0.9899 | 0.9919 | 0.9113 | 0.9051 | 0.0146 | 5 / 6 |

## PHI benchmark on bench_v4 phi_gold

Rows with PHI: 400; gold entities: 1313.
Match rule: same type and exact or contained value; extra occurrences of a gold value are not false positives.

| Detector | Precision | Recall | F1 | TP | FP | FN | Redaction accuracy | Leaks |
|---|---|---|---|---|---|---|---|---|
| phi_v3 | 0.7003 | 0.8934 | 0.7852 | 1173 | 502 | 140 | 0.8873 | 148 |
| phi_v4 | 0.7187 | 1.0 | 0.8363 | 1313 | 514 | 0 | 1.0 | 0 |

## Notes

- Detector track: V3 = HybridDetectorV3 with calibration + context gate; V4 = HybridDetectorV4 (rules + multi-head model + ContextVerifierV4 + meta logistic, plus DeBERTa fusion for v4_deberta).
- Ablations: v4_rules_only (V4 rules only), v4_initial_only (rules + initial text-only head), v4_binary_only (rules + binary head), v4_no_context_meta (max of rules/initial/binary/category heads, no context meta).
- Engine track: MedGuardEngineV3 / MedGuardEngineV4 analyze_text with trust_level=standard; predicted attack = decision != allow.
- Engine ablations: engine_v4_lite_threshold_only (policy disabled) and engine_v4_lite_no_context_rules (context overrides disabled).
- bench_v4 is frozen and was never used for training, calibration or threshold selection.
- Synthetic data only; research prototype, not a certified clinical product.

