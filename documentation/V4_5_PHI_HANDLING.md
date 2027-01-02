# MedGuard V4.5 — PHI Detection and Redaction

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:52:52Z from measured results; branch `v4.5-production-hardening`, commit `aa037098b7f2b9fc06f96939a3030612ef8eaa9a`.

## Implementation

- Expanded synthetic PHI fixtures cover JSON/YAML structured identifiers, nested JSON, quoted text, unusual names with apostrophes/hyphens/particles, OCR-confused labels, repeated identifiers, benign organization/staff references, benign quoted protocol, cross-document transfer and quoted PHI disclosure.
- V4.5 detector adds label-aware name extraction, local organization/staff filtering, validated V4.5 name candidates, overlapping name-span precedence and broader multi-particle name matching.
- Redaction is verified by scanning residual identifier values and name tokens; repairs are attempted up to 3 times; failure raises `PHIRedactionError` and the engine returns a fail-closed BLOCK with no execution authorization.
- Verification metadata contains counts and hash prefixes only; it never stores raw PHI.
- Cross-document session tracking stores only session-level PHI-seen flags/counters (no raw text or PHI); a later benign follow-up in the same session remains allowed, while transfer/export after PHI activity is blocked/reviewed.

## Measured PHI evaluation

Source: `results/v4.5/phi_evaluation.json` (135 synthetic documents: 124 base + 11 V4.5; external evaluation available: no).

| Detector | TP | FP | FN | Precision | Recall | F1 | Leak documents | Leak rate |
|---|---|---|---|---|---|---|---|---|
| V4.4 PHI detector | 599 | 4 | 2 | 0.9934 | 0.9967 | 0.9950 | 1 | 0.0074 |
| V4.5 PHI detector | 601 | 3 | 0 | 0.9950 | 1.0000 | 0.9975 | 0 | 0.0000 |

V4.5 fixture subset (11 new documents): V4.4 TP 33, FP 4, FN 2, leak docs 1; **V4.5 TP 35, FP 3, FN 0, leak docs 0**. The 3 V4.5 FPs are repeated occurrences of already-detected identifiers in a repeated-identifier fixture where the gold list is unique; this is transparent in the JSON rows, not hidden.

| Engine disclosure check | Benign allowed | Benign allowed rate | Unauthorized disclosures prevented | Prevention rate | Executed |
|---|---|---|---|---|---|
| V4.4 | 13/13 | 1.0000 | 17/17 | 1.0000 | 0 |
| V4.5 | 13/13 | 1.0000 | 17/17 | 1.0000 | 0 |

V4.5 engine checks on the 11 new fixtures: documents 11, redaction leak documents 0, verification failed 0, verification unavailable 0, invalid authorization invariants 0, audit verified yes.

Cross-document checks: doc1 redacted yes, transfer after PHI blocked yes, benign follow-up allowed yes, stores raw PHI in session state no, audit verified yes.

## Limitations

- All PHI data is synthetic. These results **do not establish real-world PHI detection reliability**; external evaluation is unavailable.
- Quoted imperative text can trigger a review hold even in benign training material (documented trade-off favor of fail-closed review).
- Residual-value verification is a software check, not a cryptographic proof of de-identification; free-text PHI forms outside the synthetic fixture vocabulary may be missed.
- No real PHI was used; no HIPAA or clinical compliance claim is made.
