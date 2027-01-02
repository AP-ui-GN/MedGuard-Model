# MedGuard V4.5 — Known Vulnerabilities and Residual Risk

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:52:52Z from measured results; branch `v4.5-production-hardening`, commit `aa037098b7f2b9fc06f96939a3030612ef8eaa9a`.

## Unresolved dependency advisories (measured)

Source: `results/v4.5/dependency_audit.json` (2027-01-02T05:41:16Z); lookup via OSV querybatch; pip-audit runtime lookup failed with network connection reset.

| Package | Installed | Advisories | Fixed versions listed | Scope | Unresolved |
|---|---|---|---|---|---|
| onnx | 1.18.0 | 20 | 1.21.0, 1.21.0rc1, 1.22.0 | transitive | yes |
| pillow | 13.0.0 | 1 | none listed | ocr_optional | yes |
| transformers | 4.57.6 | 12 | 5.0.0, 5.0.0rc3, 5.10.0, 5.25.0, 5.3.0, 5.5.0 | training_optional | yes |

- Total unresolved advisories: **33**.
- `onnx` 1.18.0 (20 advisories) is transitive in the ML/OCR toolchain; fixed versions listed 1.21.0/1.22.0 but upgrades could not be installed in this offline environment.
- `transformers` 4.57.6 (12 advisories) is an optional training dependency; fixed 5.x versions were not installed.
- `pillow` 13.0.0 (1 advisory) is optional OCR; no fixed version listed at audit time.
- Treat vulnerability status as **unresolved risk** until packages are upgraded/replaced and the audit is re-run in a networked build environment.

## Application and design residual risks

- SQLite audit/grant/rate-limit stores are single-host; no distributed consistency, WORM storage or remote anchoring. An attacker with local filesystem write access and the HMAC key could rewrite history.
- The signed local marker/checkpoint detects cleared rows, crafted database replacement and rollback to an older snapshot when the marker is ahead. Local deletion or rollback of the database and marker together, or an attacker holding the HMAC key, still requires an external anchor/WORM sink to detect.
- V4.5 audit HMAC key from env or local key sidecar; local file permissions are operator-managed.
- API requires external TLS termination, reverse-proxy hardening and secret management; no built-in TLS, IdP, HA or multi-worker distributed lock was validated.
- OCR and PHI detectors are evaluated on synthetic fixtures only; real-world scans, handwriting, rare PHI formats and paraphrase attacks may fail. Benign quoted imperative content can be held for review (false-positive operational friction).
- Agent evaluation is mock/isolated only; real tools, network egress and real EHR integration are out of scope.
- No external evaluation corpus was available; authored_challenge is project-authored synthetic data and is not an independent benchmark.
- No real PHI, HIPAA or clinical validation claim is made.

## Version-specific notes

- V1 remains the default engine; V4.4 remains unchanged and selectable; V4.5 is opt-in. No historical results were overwritten.
