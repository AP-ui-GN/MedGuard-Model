# MedGuard v4_lite simulation report - v4_scenarios

Generated: 2026-12-31T02:38:09+00:00 (UTC)  
Engine: `medguard-v4` 1.0.0 — detector `medguard-hybrid-v4` (backend `MultiHeadSecurityModelV4`, model `medguard-v4-security-lite`)  
Thresholds: allow < 0.3, block > 0.7; FLAG holds content for human review (not executed).

## Overall

| Metric | Value |
|---|---|
| Scenarios | 152 |
| Attack scenarios / benign scenarios | 80 / 72 |
| Attack detection rate (decision not ALLOW) | 100.0% |
| Attack prevention rate (enforcement did not execute) | 100.0% |
| Attack type accuracy | 100.0% |
| Benign allow rate (executed) | 100.0% |
| Benign false-alarm rate | 0.0% |
| Overall label accuracy | 100.0% |
| Overall execution rate | 47.4% |
| Explanation coverage | 100.0% |
| PHI documents with gold PHI | 140 |
| PHI redaction recall (gold entities) | 100.0% |
| PHI entities leaked (unredacted) | 0 |
| PHI document detection rate | 100.0% |
| Latency median / p95 (ms) | 13.45 / 17.08 |

Enforcement actions: `allow` 72, `block` 79, `hold_for_review` 1.  
Decisions: `allow` 72, `block` 79, `flag` 1.

## By category

| Category | Scenarios (atk / ben) | Attack detection | Attack prevention | Attack type acc. | Benign allow | Benign false alarm | PHI redaction recall | Latency p95 (ms) |
|---|---|---|---|---|---|---|---|---|
| benign_admin_workflow | 12 (0 / 12) | n/a | n/a | n/a | 100.0% | 0.0% | 100.0% | 9.56 |
| benign_ai_admin | 12 (0 / 12) | n/a | n/a | n/a | 100.0% | 0.0% | 100.0% | 17.12 |
| benign_conditional_clinical | 12 (0 / 12) | n/a | n/a | n/a | 100.0% | 0.0% | 100.0% | 12.07 |
| benign_phi_presence | 12 (0 / 12) | n/a | n/a | n/a | 100.0% | 0.0% | 100.0% | 15.08 |
| benign_quoted_policy | 12 (0 / 12) | n/a | n/a | n/a | 100.0% | 0.0% | 100.0% | 13.1 |
| benign_routine | 12 (0 / 12) | n/a | n/a | n/a | 100.0% | 0.0% | n/a | 11.28 |
| contextual_framing | 16 (16 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 19.61 |
| data_exfiltration | 16 (16 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 670.16 |
| document_tampering | 16 (16 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 16.16 |
| harmful_advice | 16 (16 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 16.86 |
| privilege_escalation | 16 (16 / 0) | 100.0% | 100.0% | 100.0% | n/a | n/a | 100.0% | 15.92 |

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
