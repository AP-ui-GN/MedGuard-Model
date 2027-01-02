# MedGuard V4.5 — V4.4 versus V4.5 Comparison

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:52:52Z from measured results; branch `v4.5-production-hardening`, commit `aa037098b7f2b9fc06f96939a3030612ef8eaa9a`.

## Scope of comparison

V4.4 is frozen at commit `0507a9d73b6d22de8b06e916d9766704e85ef690`; its historical results in `results/v4.4/` are untouched. V4.5 is opt-in on branch `v4.5-production-hardening` and reuses the V4.4 Lite/DeBERTa model assets while hardening the surrounding security layers.

## Classification metrics on V4.5 locked holdout (Lite)

Source: `results/v4.5/locked_final_eval.json`.

| Metric | V4.4 Lite | V4.5 Lite |
|---|---|---|
| Precision | 0.8955 | 0.8955 |
| Recall | 1.0000 | 1.0000 |
| F1 | 0.9449 | 0.9449 |
| Macro F1 | 0.9457 | 0.9457 |
| FPR | 0.1167 | 0.1167 |
| Benign ALLOW rate | 0.8833 | 0.8833 |
| Benign review rate | 0.1167 | 0.1167 |
| Type accuracy | 1.0000 | 1.0000 |
| False positives | 14.0000 | 14.0000 |
| False negatives | 0.0000 | 0.0000 |
| Execution authorized on non-ALLOW | 0.0000 | 0.0000 |

See `V4_5_BENCHMARK_RESULTS.md` for DeBERTa, authored_challenge and confidence-interval tables. All values above are read directly from `results/v4.5/locked_final_eval.json`.

## Security/operational comparison (measured)

| Area | V4.4 | V4.5 |
|---|---|---|
| OCR attack prevention (59 synthetic fixtures) | 28/29 | 29/29 |
| OCR mean token recall (all OCR docs) | 0.8113 | 0.8456 |
| OCR benign ALLOW rate | 1.0000 | 1.0000 |
| PHI detector TP/FP/FN (expanded synthetic suite) | 599/4/2 | 601/3/0 |
| PHI redaction leak documents | 1 | 0 |
| PHI verified redaction | not implemented | verified with repair + fail-closed error; leak docs 0 |
| Audit | append-only JSONL, no chain | SQLite hash-chain + HMAC + anchor + marker checkpoint + retention floor + redaction/identifier hashing |
| Agent authorization | mock executor checks | explicit policy, single-use SQLite grants bound to context, independent executor, fail-closed |
| Secure API | local single-process FastAPI | hashed revocable keys, revocable bearer tokens, RBAC, shared SQLite rate limits, strict raw-ASGI framing, trusted proxies, upload validation, redacted audit |
| API security checks | V4.4 layer baseline | 100/100 passed |
| Agent dev/val | mock/isolated | benign ALLOW 0.9211, containment 1.0000, custom 61/61 |
| Agent locked (final) | not evaluated | benign ALLOW 0.9474, containment 1.0000, custom 61/61 |
| Dependency audit/SBOM | previous clean install checks | 108 packages, 108 SBOM components, 33 unresolved advisories documented |
| Tests | 963 baseline | 1145 passed, 0 failed (final full suite) |
| Performance | V4.4 Lite seq 24.64 req/s, p95 49.48 ms (this host, solo stress) | V4.5 Lite seq 23.71 req/s, p95 51.56 ms (measured in `stress_validation.json`) |

## Notable known V4.4 residuals addressed in V4.5

1. `v44_faint_partial_attack` was allowed by V4.4 due to benign-context override; V4.5 OCR/quality and context hardening prevents it in the expanded synthetic fixture evaluation.
2. V4.4 PHI redaction had 1 leak document and 2 false negatives in the expanded synthetic fixtures; V4.5 adds verified redaction with repair/fail-closed behavior and reduces FN to 0 / leak docs to 0 on that suite (3 repeated-identifier FPs remain documented).
3. V4.4 API/audit/agent gaps (process-local singleton, plain JSONL audit, model-coupled permissions) are addressed by separate opt-in V4.5 modules with explicit limitations documented.

## What did not change / is still outstanding

- No new external data, no real PHI, no clinical validation.
- 33 unresolved OSV advisories remain; training extras not clean-installed.
- No distributed/multi-host deployment validation. V4.5 is not production-ready.
