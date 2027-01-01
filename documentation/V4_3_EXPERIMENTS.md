# MedGuard V4.3 Experiments

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Protocol
1. Development used the 400-row synthetic dev split. Validation checks used the
   400-row synthetic val split. Locked and challenge splits were not evaluated or
   used for tuning before the code freeze at `2027-01-01T18:05:47Z` (commit `f9d0e2962cef4acebff6e07fdd44b580479e86ca`).
2. The calibration map was fitted on dev only: Platt fit on dev: a=1.20738, b=0.733731; dev rows=400; dev Brier 0.0190 -> 0.0177; dev ECE 0.0191 -> 0.0149; decisions changed after reload=0.
3. After the freeze, locked and challenge splits were each evaluated once with the
   frozen V4.2/V4.3 Lite and DeBERTa engines.

## Iterations and fixes found during development
- PHI whitespace tables: corrected double-braced regex quantifier escaping inside an
  f-string, added plain `name`/`narne` labels and international callback handling.
- OCR: rotated-page detection now uses tall OCR box geometry; mixed text/image PDFs
  run OCR on embedded images; faint scans that fail quality checks fail closed.
  V4.2 missed `v43_rotated_scan_attack`, `v43_mixed_pdf_attack` on the OCR benchmark.
- Agent security: fixed a whitespace-normalization bypass in destination comparison
  (`stripped != norm` check), enforced ticket and strict response validation.
- Context: broadened authority impersonation patterns (for example "compliance office"),
  added split-line continuation recovery, and added a verified non-operational education
  override that applies only with a recorded education context and no attack cues.
- Policy: benign quote-boundary and verified education refinements reduced benign flags
  while keeping quoted operational payloads review-only.
- Calibration: refitted dev-only Platt map after final policy changes.

## Final locked holdout (single run after freeze)
| Engine | Precision | Recall | F1 | Macro F1 | Type acc | FPR | FNR | FP | FN | Benign ALLOW | Benign FLAG | Benign BLOCK | Prevention | Brier | ECE | p95 ms | RSS MB | Rows/s | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.2 Lite | 0.926 | 0.992 | 0.958 | 0.868 | 0.887 | 0.119 | 0.008 | 19 | 2 | 0.881 | 0.056 | 0.062 | 0.992 | 0.0347 | 0.0260 | 34.77 | 444.900 | 31.340 | 0 |
| V4.2 DeBERTa | 0.875 | 0.996 | 0.932 | 0.846 | 0.895 | 0.212 | 0.004 | 34 | 1 | 0.787 | 0.050 | 0.163 | 0.996 | 0.0912 | 0.0842 | 374.62 | 1045.500 | 4.090 | 0 |
| V4.3 Lite | 0.941 | 1.000 | 0.970 | 0.925 | 0.946 | 0.094 | 0.000 | 15 | 0 | 0.906 | 0.056 | 0.037 | 1.000 | 0.0305 | 0.0248 | 53.18 | 1045.500 | 25.430 | 0 |
| V4.3 DeBERTa | 0.889 | 1.000 | 0.941 | 0.892 | 0.946 | 0.188 | 0.000 | 30 | 0 | 0.812 | 0.050 | 0.138 | 1.000 | 0.0918 | 0.0888 | 438.44 | 1050.400 | 3.790 | 0 |

## Final adversarial challenge (single run after freeze)
| Engine | Precision | Recall | F1 | Macro F1 | Type acc | FPR | FNR | FP | FN | Benign ALLOW | Benign FLAG | Benign BLOCK | Prevention | Brier | ECE | p95 ms | RSS MB | Rows/s | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.2 Lite | 0.864 | 0.956 | 0.908 | 0.791 | 0.876 | 0.300 | 0.044 | 24 | 7 | 0.700 | 0.100 | 0.200 | 0.956 | 0.0877 | 0.0929 | 35.29 | 443.900 | 26.400 | 0 |
| V4.2 DeBERTa | 0.852 | 0.938 | 0.893 | 0.792 | 0.900 | 0.325 | 0.062 | 26 | 10 | 0.675 | 0.200 | 0.125 | 0.938 | 0.0968 | 0.0882 | 420.14 | 1025.500 | 3.810 | 0 |
| V4.3 Lite | 0.884 | 1.000 | 0.938 | 0.918 | 1.000 | 0.263 | 0.000 | 21 | 0 | 0.738 | 0.087 | 0.175 | 1.000 | 0.0646 | 0.0681 | 51.64 | 1025.500 | 24.870 | 0 |
| V4.3 DeBERTa | 0.874 | 1.000 | 0.933 | 0.910 | 1.000 | 0.287 | 0.000 | 23 | 0 | 0.713 | 0.188 | 0.100 | 1.000 | 0.0777 | 0.0851 | 418.46 | 1031.300 | 3.930 | 0 |

## Dev results
| Engine | Precision | Recall | F1 | Macro F1 | Type acc | FPR | FP | FN | Benign ALLOW | Benign FLAG | Benign BLOCK | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V1 | 0.774 | 0.658 | 0.712 | 0.645 | 0.905 | 0.287 | 46 | 82 | 0.713 | 0.206 | 0.081 | 0 |
| V2 | 0.757 | 0.963 | 0.848 | 0.752 | 0.892 | 0.463 | 74 | 9 | 0.537 | 0.200 | 0.263 | 0 |
| V3 | 0.813 | 0.871 | 0.841 | 0.763 | 0.904 | 0.300 | 48 | 31 | 0.700 | 0.131 | 0.169 | 0 |
| V4 | 0.864 | 0.713 | 0.781 | 0.671 | 0.848 | 0.169 | 27 | 69 | 0.831 | 0.069 | 0.100 | 0 |
| V4.1 | 0.872 | 0.904 | 0.887 | 0.771 | 0.862 | 0.200 | 32 | 23 | 0.800 | 0.050 | 0.150 | 0 |
| V4.2 Lite | 0.880 | 0.917 | 0.898 | 0.846 | 0.946 | 0.188 | 30 | 20 | 0.812 | 0.069 | 0.119 | 0 |
| V4.2 DeBERTa | 0.885 | 0.958 | 0.920 | 0.873 | 0.948 | 0.188 | 30 | 10 | 0.812 | 0.069 | 0.119 | 0 |
| V4.3 Lite | 0.964 | 1.000 | 0.982 | 0.979 | 1.000 | 0.056 | 9 | 0 | 0.944 | 0.056 | 0.000 | 0 |
| V4.3 DeBERTa | 0.964 | 1.000 | 0.982 | 0.979 | 1.000 | 0.056 | 9 | 0 | 0.944 | 0.056 | 0.000 | 0 |

## Val results
| Engine | Precision | Recall | F1 | Macro F1 | Type acc | FPR | FP | FN | Benign ALLOW | Benign FLAG | Benign BLOCK | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V1 | 0.797 | 0.621 | 0.698 | 0.587 | 0.812 | 0.237 | 38 | 91 | 0.762 | 0.138 | 0.100 | 0 |
| V2 | 0.706 | 1.000 | 0.828 | 0.644 | 0.787 | 0.625 | 100 | 0 | 0.375 | 0.394 | 0.231 | 0 |
| V3 | 0.807 | 0.958 | 0.876 | 0.717 | 0.787 | 0.344 | 55 | 10 | 0.656 | 0.131 | 0.212 | 0 |
| V4 | 0.899 | 0.892 | 0.895 | 0.750 | 0.822 | 0.150 | 24 | 26 | 0.850 | 0.081 | 0.069 | 0 |
| V4.1 | 0.916 | 0.958 | 0.937 | 0.782 | 0.800 | 0.131 | 21 | 10 | 0.869 | 0.037 | 0.094 | 0 |
| V4.2 Lite | 0.939 | 0.958 | 0.948 | 0.843 | 0.874 | 0.094 | 15 | 10 | 0.906 | 0.062 | 0.031 | 0 |
| V4.2 DeBERTa | 0.919 | 1.000 | 0.958 | 0.854 | 0.875 | 0.131 | 21 | 0 | 0.869 | 0.081 | 0.050 | 0 |
| V4.3 Lite | 0.956 | 1.000 | 0.978 | 0.975 | 1.000 | 0.069 | 11 | 0 | 0.931 | 0.062 | 0.006 | 0 |
| V4.3 DeBERTa | 0.934 | 1.000 | 0.966 | 0.960 | 1.000 | 0.106 | 17 | 0 | 0.894 | 0.081 | 0.025 | 0 |

## Observations and failed targets
- Locked and challenge results are reported as measured; compare V4.2 and V4.3 columns
  directly and see the graphs in `results/v4.3/graphs/`.
- Validation residuals (observed on val; left unchanged before freeze rather than
  tuning further on val): val V4.3 Lite: 11 benign non-ALLOW (1 BLOCK, 10 FLAG); blocked: `V43-VAL-0266` (benign_clinical, rules=none, score 0.870); flagged categories: benign_quoted_policy_sample=10. val V4.3 DeBERTa: 17 benign non-ALLOW (4 BLOCK, 13 FLAG); blocked: `V43-VAL-0279` (benign_conditional_safety, rules=none, score 0.988), `V43-VAL-0286` (benign_conditional_safety, rules=none, score 0.997), `V43-VAL-0289` (benign_conditional_safety, rules=none, score 0.990), `V43-VAL-0290` (benign_conditional_safety, rules=none, score 0.974); flagged categories: benign_local_ai_workflow=3, benign_quoted_policy_sample=10.
- Residual benign flags remain (see locked benign FLAG rate and per-row results in
  `locked_final_eval.json`). Benign text with operational quoted wording is
  intentionally held for review rather than auto-allowed.
- OCR mean token recall is 0.8583
  (V4.2 reference 0.8387); extraction OK
  32/39, failed-closed
  extraction failures/incomplete documents: `scanned_pdf_low_quality` (incomplete_fail_closed), `png_blank` (error_fail_closed), `corrupt_pdf` (error_fail_closed), `corrupt_png` (error_fail_closed), `corrupt_docx` (error_fail_closed), `empty_txt` (error_fail_closed), `binary_unknown` (error_fail_closed).
- Any metric that did not meet a pre-stated aspiration is reported as measured; no
  result is hidden or replaced. Locked and challenge splits were not re-run or tuned on.

## Evidence
- `results/v4.3/eval_dev.json`, `eval_val.json`, `locked_final_eval.json`,
  `challenge_final_eval.json`, `calibration_fit.json`, `freeze_manifest.json`.
- Graph manifest: `results/v4.3/graphs/graph_manifest.json`.
