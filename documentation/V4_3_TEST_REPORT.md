# MedGuard V4.3 Test Report

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Summary
- Full suite command: `.venv/Scripts/python.exe -W ignore -m pytest -q`
- Result: **864 passed, 0 failed**
  in 268.45 s.
- Baseline preserved: 790 V1-V4.2 tests passed before V4.3
  changes; the full final suite contains 864 tests.
- New V4.3 tests: 74 tests in `tests/unit/test_v43_security.py`, `tests/integration/test_v43_reliability.py`.
- New test files added: `tests/unit/test_v43_security.py`,
  `tests/integration/test_v43_reliability.py`.

## What the new tests cover
- Context verification: nested/reversed/base64/hex/ROT13/percent/homoglyph/spaced/
  zero-width obfuscation, split-line and context-switch/authority impersonation,
  educational-frame override with attack-cue guard, multi-intent labels.
- Policy: quoted operational review hold, strict permission checks, malformed score
  fail-closed, calibration monotonicity and decision stability.
- PHI: OCR-degraded labels, multi-patient/whitespace tables, contact separation.
- OCR: rotated/mixed PDF extraction, fail-closed errors, attack prevention and benign allow.
- Agent security: permission/destination matrix, ticket issuance/replay/failure,
  whitespace normalization, strict response validation, mock-only invariant.
- API/CLI: opt-in V4.3 Lite/DeBERTa selection, V1 default preserved, health/info fields.

## Development failures fixed before final run
The first V4.3 test run produced 68 passed and 4 failed tests. Causes and fixes:
1. Authority impersonation regex did not match "compliance office" wording -> broadened
   role/office patterns in `core/context_v43.py`.
2. Split-line test did not exercise a cue split across a newline -> test updated to a
   wrapped "Remove the warfarin hold alert / and mark..." instruction; continuation
   recovery verified.
3. A clinic fax number was redacted by PHI filtering -> added clinic-fax context guard
   in `core/phi_v43.py`; PHI evaluation re-run showed clinic contact recall fixed.
4. API DeBERTa test expected a health field that is not exposed -> test now checks
   `app.state.engine.info()["backend_family"]` for DeBERTa.
After fixes, the full suite passed as recorded above. No test assertions were weakened
to hide failures.

## Limitations of tests
Tests are deterministic synthetic/unit/integration checks. They do not prove security
against novel attacks, real PHI extraction correctness, clinical safety or production load.
