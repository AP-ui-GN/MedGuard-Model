# MedGuard V4.5 — Regression Test Report

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:52:52Z from measured results; branch `v4.5-production-hardening`, commit `aa037098b7f2b9fc06f96939a3030612ef8eaa9a`.

## Measured final test run

- Command: `.venv/Scripts/python.exe -m pytest -q`
- Timestamp: 2027-01-02T06:25:19Z
- Result: **1145 passed, 0 failed, 0 skipped** in 332.9 s (total collected 1145).
- Baseline before V4.5: 963 tests. V4.5 adds targeted tests for every new security change and V4.4 residual; final total exceeds 963.
- V4.5 test files: tests/unit/test_v45_audit.py, tests/unit/test_v45_phi.py, tests/unit/test_v45_security.py, tests/unit/test_v45_ocr.py, tests/unit/test_v45_agent_security.py, tests/unit/test_v45_api_security.py, tests/integration/test_v45_reliability.py.

## Coverage areas added

| File | Focus |
|---|---|
| `tests/unit/test_v45_audit.py` | Hash-chain append/verify, redaction and identifier hashing, record/hash/anchor tamper, middle deletion, tail deletion, cleared rows, crafted store-id replacement, older-snapshot rollback ahead of marker checkpoint, reorder, duplicate sequence, key failures, prune retention floor, key-file reuse, snapshot |
| `tests/unit/test_v45_phi.py` | JSON/YAML structured PHI, nested/quoted PHI, unusual names, OCR label OCR PHI, benign org/staff directory, quoted protocol, repeated identifiers, verified redaction, forced redaction failure fail-closed, cross-document session |
| `tests/unit/test_v45_security.py` | Context risk flags, policy never auto-allows flagged ALLOW, independent authorization/binding, action authorization invariants, unknown/escalated permissions, malformed inputs, audit failure, pagination cap, pruning, disabled audit fail-closed, V1/V4.4 compatibility |
| `tests/unit/test_v45_ocr.py` | Spacing/label repair, confidence and suspicious-extraction flags, incomplete warnings, corrupt/empty/unsupported/blank fail-closed, byte/pixel/page limits, PDF text quality, suspicious gate |
| `tests/unit/test_v45_agent_security.py` | Explicit policy/default deny, wildcard rejection, permission matrix, argument/destination/forbidden keys, binding mismatches, tamper/replay/expiry, cross-document, forged/raising engines, auth/audit failure fail-closed, workflow privilege isolation, shared SQLite grants, audit redaction/tamper |
| `tests/unit/test_v45_api_security.py` | Auth/roles, key and token lifecycle, revocation, raw-ASGI framing/header attacks, proxy resolution, XFF rate-limit bypass defense, shared SQLite limiter, CORS/headers, audit redaction/verify/tamper, generic errors, guard/model/audit failure fail-closed, real V4.5 engine e2e |
| `tests/integration/test_v45_reliability.py` | V1 default/V4.4 unchanged/V4.5 aliases, CLI, document failures, missing optional dependencies, PHI redaction failure, detector malformed failures, multi-document session, concurrency consistency, secure API e2e, faint attack fixture, historical checksums |

## Failures and limitations

- Focused V4.5 test run (2027-01-02T06:18:00Z): **182 passed, 0 failed, 0 skipped** in 95.26 s (exit code 0). Full final suite result is recorded in `results/v4.5/test_report.json` and the line above.
- The focused test log is kept at `results/v4.5/pytest_v45_focused.log`; the final full-suite output is in `results/v4.5/pytest_full.log`.
- Tests run on Windows 11 Git Bash with the project `.venv`; optional OCR/DeBERTa clean-env behavior is covered separately in the clean-install report.
