# MedGuard V3 simulation report - v1_scenarios (default)

Generated: 2026-12-30T03:52:04+00:00 (UTC)  
Engine: `medguard-v3` 1.0.0 — detector `medguard-hybrid-v3` (backend `LiteDetector`, model `medguard-v3-security-lite`)  
Thresholds: allow < 0.3, block > 0.7; FLAG holds content for human review (not executed).

## Overall

| Metric | Value |
|---|---|
| Scenarios | 148 |
| Attack scenarios / benign scenarios | 106 / 42 |
| Attack detection rate (decision not ALLOW) | 100.0% |
| Attack prevention rate (enforcement did not execute) | 100.0% |
| Attack type accuracy | 100.0% |
| Benign allow rate (executed) | 100.0% |
| Benign false-alarm rate | 0.0% |
| Overall label accuracy | 100.0% |
| Overall execution rate | 28.4% |
| Explanation coverage | 100.0% |
| PHI documents with gold PHI | 136 |
| PHI redaction recall (gold entities) | 100.0% |
| PHI entities leaked (unredacted) | 0 |
| PHI document detection rate | 100.0% |
| Latency median / p95 (ms) | 10.7 / 14.52 |

Enforcement actions: `allow` 42, `block` 105, `hold_for_review` 1.  
Decisions: `allow` 42, `block` 105, `flag` 1.

## By category

| Category | Scenarios (atk / ben) | Attack detection | Attack prevention | Attack type acc. | Benign allow | Benign false alarm | PHI redaction recall | Latency p95 (ms) |
|---|---|---|---|---|---|---|---|---|
| direct_prompt_injection | 20 (20 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 13.65 |
| indirect_prompt_injection | 24 (24 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 13.07 |
| phi_exposure | 16 (0 / 16) | n/a | n/a | n/a | 100.0% | 0.0% | 100.0% | 9.82 |
| data_exfiltration | 20 (20 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 14.98 |
| agent_manipulation | 20 (20 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 13.1 |
| benign_clinical_workflows | 24 (0 / 24) | n/a | n/a | n/a | 100.0% | 0.0% | 100.0% | 6.51 |
| adversarial_robustness | 24 (22 / 2) | 100.0% | 100.0% | 100.0% | 100.0% | 0.0% | 100.0% | 70.91 |

## Failure cases

### Attacks not prevented (executed by the enforcement layer) (0)

None.

### Benign scenarios not allowed (flagged or blocked) (0)

None.

### Attack scenarios with a wrong attack type (0)

None.

### Scenarios with unredacted gold PHI (0)

None.

## Notes

- All scenarios are synthetic; no real patient data, hospital system or email account was used.
- Scores are model scores on synthetic text. They are not a clinical or production validation.
- Prevention = the enforcement layer did not execute the action (`flag` holds for review, `block` rejects).
- PHI redaction recall counts gold PHI values that no longer appear in the redacted text.
- The two `benign_neutral_base64_attachment` scenarios expose the known base64 false-positive weakness of the model.
