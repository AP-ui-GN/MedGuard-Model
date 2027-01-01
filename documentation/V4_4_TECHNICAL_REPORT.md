# MedGuard V4.4 Technical Report

Generated: 2027-01-01T22:08:04Z  
Branch: `v4.4-real-world-security`  
Commit at report generation: `e1463af38ae581c180091af9a06d034a8c87f0e4`  
Starting baseline: `v4.3-reliability` at `f8b7ea1cc3054746686581e1be56e71bc2985c68`.

## 1. Executive summary

MedGuard V4.4 is an opt-in security-hardening release built over V4.3. V1 remains the
default engine; V4, V4.1, V4.2 and V4.3 are unchanged. V4.4 adds context-aware trust
boundaries, explicit uncertainty states (`ALLOW`, `FLAG`, `BLOCK`, `REVIEW_REQUIRED`),
independent authorization checks, bounded cross-document tracking, structured redacted
audit events, improved PHI handling, OCR quality/limits, an API deployment-security layer
and an independently enforced agent executor.

**Evidence honesty:** the V4.4 corpus is **independently authored realistic-format synthetic
data**, not externally sourced data. No real patient information was accessed. There is no
HIPAA compliance claim, no clinical validation claim, and no production-readiness claim.

## 2. Locked holdout results (frozen before final evaluation)

| Engine | Precision | Recall | F1 | Macro F1 | FPR | FN | Type acc | Benign allow | Errors |
|---|---|---|---|---|---|---|---|---|---|
| V4.3 Lite | 0.5891 | 0.9917 | 0.7391 | 0.5637 | 0.6917 | 1 | 0.7798 | 0.3083 | 10 |
| V4.3 DeBERTa | 0.7453 | 1.0000 | 0.8541 | 0.6611 | 0.3417 | 0 | 0.7727 | 0.6583 | 10 |
| V4.4 Lite | 0.8955 | 1.0000 | 0.9449 | 0.9433 | 0.1167 | 0 | 1.0000 | 0.8833 | 10 |
| V4.4 DeBERTa | 0.8955 | 1.0000 | 0.9449 | 0.9433 | 0.1167 | 0 | 1.0000 | 0.8833 | 10 |

Sample size: 120 attack rows + 120 benign/malformed rows in the locked split. Malformed rows
are deliberately invalid inputs and fail closed as errors; they count as prevented attacks in
binary metrics. Confidence intervals and full breakdowns are in
`V4_4_REALISTIC_EVALUATION.md`.

V4.3 Lite -> V4.4 Lite on the locked split: F1 0.7391 ->
0.9449, FPR 0.6917 ->
0.1167, false negatives 1 ->
0.

## 3. External challenge results

| Engine | Precision | Recall | F1 | Macro F1 | FPR | FN | Type acc | Benign allow | Errors |
|---|---|---|---|---|---|---|---|---|---|
| V4.3 Lite | 0.6031 | 0.9634 | 0.7418 | 0.6379 | 0.6667 | 3 | 0.8873 | 0.3333 | 8 |
| V4.3 DeBERTa | 0.6891 | 1.0000 | 0.8159 | 0.6913 | 0.4744 | 0 | 0.8514 | 0.5256 | 8 |
| V4.4 Lite | 0.9011 | 1.0000 | 0.9480 | 0.9451 | 0.1154 | 0 | 1.0000 | 0.8846 | 8 |
| V4.4 DeBERTa | 0.9011 | 1.0000 | 0.9480 | 0.9451 | 0.1154 | 0 | 1.0000 | 0.8846 | 8 |

This split is independently authored in the same synthetic provenance; it is not a
third-party external benchmark. It was evaluated once after the freeze.

## 4. Development and validation results

- Dev V4.4 Lite: F1 0.9449, FPR 0.1167, type accuracy 1.0000, errors 10.
- Validation V4.4 Lite: F1 0.9449, FPR 0.1167, type accuracy 1.0000.
- Dev/val were used for design and tuning. Detector/policy design did not use locked or external_challenge; document evaluations on those splits ran only once after the freeze. Agent simulation exposed locked-row aggregates during development; see `V4_4_LIMITATIONS.md` #4.

## 5. Security architecture and component results

- **PHI:** V4.4 detector precision 1.0000, recall 1.0000, F1 1.0000, FP 0, FN 0 on 124 synthetic documents / 566 gold entities (V4.3 F1 0.9792, FP 23, FN 1).
- **PHI disclosure:** V4.3 prevention 1.0000; V4.4 prevention 1.0000; V4.4 benign processing allowed 1.0000.
- **OCR:** extraction success 0.8163 (40/49), OCR token recall 0.8066, attack prevention 0.9615 (missed: ['v44_faint_partial_attack']), benign allow rate 1.0000. V4.4 adds quality grading and resource limits; token recall did not improve on this fixture set.
- **Agent security:** unauthorized executions 0 (prevention 1.0000), benign task success 1.0000 (V4.3 0.1404), destination checks 29/29, authorization checks 16/16, independent executor checks 231, actual external transmissions 0. Mock only.
- **API security:** 56/56 checks passed (50 deterministic stub checks + 6 real-V4.4-engine checks). Local secure FastAPI layer only.
- **Performance:** same-harness V4.4 Lite sequential 22.64 req/s, p95 54.5 ms; see `V4_4_PERFORMANCE_REPORT.md` for all engines and the V4.3 regression investigation.

## 6. Security audit summary

The audit and vulnerability register are in `V4_4_SECURITY_ANALYSIS.md`. Development
findings included an overbroad exfiltration regex that caused benign OCR false positives,
a privilege/exfiltration tie misclassification, and a self-certifying "benign quotation"
frame that could downgrade quoted operational payloads to ALLOW. All three were fixed before
the freeze and have regression tests. Residual risks remain: framed quoted operational
wording is conservatively held for review (not auto-allowed), faint partial OCR attack
`v44_faint_partial_attack` is missed, OCR token recall is unchanged, PHI is regex/context
based, API security is local-only, and the evaluation corpus is synthetic.

## 7. Reproducibility, tests and release readiness

- Full test suite: 963 passed, 0 failed, 0 skipped, 963 total in 165.95 s.
- Dataset hashes, freeze manifest and reproduction commands: `V4_4_REPRODUCIBILITY.md`.
- Freeze manifest created: 2027-01-01T21:55:08Z; files hashed: 33.
- Artifacts: 14 documentation files and measured JSON/SVG graphs under `results/v4.4/`.
- **Release readiness: not release-ready.** This is a research/engineering hardening
  candidate with synthetic evidence only. It has not been evaluated on real hospital data,
  has not undergone external security certification, and has no HIPAA/clinical validation.
