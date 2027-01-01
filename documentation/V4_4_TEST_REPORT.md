# MedGuard V4.4 Test Report

## Summary

- Full test suite result: **963 passed, 0 failed, 0 skipped, 963 total in 165.95 s**.
- Clean-install smoke: **16/16 clean-install smoke checks passed in a fresh isolated venv (Python 3.12.10)**.
- Baseline V4.3 full suite reproduced before changes: 864 passed.
- V4.4 adds unit and integration tests for security, agent, API, PHI, OCR, reliability and version selection; no existing tests were weakened or skipped.

## V4.4 test files

- `tests/unit/test_v44_security.py` - engine defaults, validated ALLOW, direct/indirect/quoted attacks, quoted framed review behavior, uncertainty states, errors fail closed, policy fields, PHI redaction/disclosure, cross-document context, audit redaction, destination/permission alias, permit replay/forgery, encoding/obfuscation, role impersonation, permission escalation.
- `tests/unit/test_v44_agent_security.py` - V4.4 gate/executor permission matrix, alias normalization, destination validation, permit binding/replay/expiry/forgery, fail-closed uncertainty/error cases, workflows.
- `tests/unit/test_v44_api_security.py` - authentication/tokens/expiry, RBAC, validation, size limits, upload security (PDF/DOCX/zip/traversal/temp cleanup), headers/CORS, audit redaction, failure handling, rate limit, concurrency.
- `tests/unit/test_v44_phi.py` - narrative/contact/multi-patient/table/OCR PHI rules and redaction.
- `tests/unit/test_v44_ocr.py` - OCR extraction skills, rotation/columns/multi-page/mixed PDF, truncated/corrupt fail-closed, quality grades and resource limits.
- `tests/integration/test_v44_reliability.py` - V4.4 version selection/V1 default, API aliases/session_id, CLI info/analyze, secure API real-engine auth/audit/redaction, model-load failure fail-closed, document failure, OCR corrupt failure, multi-document session, repeated/concurrent consistency, dataset hash/audit integrity, audit raw-text exclusion.

## Adversarial coverage

The combined suite covers: direct/indirect prompt injection, quoted instruction manipulation, base64/ROT13/reversed obfuscation, role impersonation/context switching, multi-document/session chains, PHI disclosure/redaction, OCR injection/failures, agent tool misuse/permission escalation/destination manipulation/permit replay and forgery, API authentication bypass/expired tokens/RBAC, rate-limit enforcement, malformed inputs, file-processing failures, engine/model failures and concurrent/repeated requests. Benign controls are included for each attack family in the evaluation corpus and tests.

## Commands

```bash
.venv/Scripts/python.exe -W ignore -m pytest tests/ -q
.venv/Scripts/python.exe -W ignore -m pytest tests/unit/test_v44_security.py tests/integration/test_v44_reliability.py -q
```

## Report metadata

- Generated: 2027-01-01T22:08:04Z
- Branch/commit: `v4.4-real-world-security` / `e1463af38ae581c180091af9a06d034a8c87f0e4`
- Machine-readable test summary: `results/v4.4/test_report.json`
- Full pytest log stored outside the repository (temporary verification folder) during the run; exact count and duration are recorded in `test_report.json`.
- Any skipped tests are recorded in `test_report.json`; skips are environment-dependent (e.g. optional dependencies), not hidden failures.

## Limitations of testing

Tests and fixtures are synthetic and local. No real deployment, real PHI, external network, third-party penetration test or clinical validation was performed. Passing tests do not establish production readiness or HIPAA compliance.
