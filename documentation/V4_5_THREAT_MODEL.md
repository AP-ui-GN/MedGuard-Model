# MedGuard V4.5 — Security Threat Model

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:52:52Z from measured results; branch `v4.5-production-hardening`, commit `aa037098b7f2b9fc06f96939a3030612ef8eaa9a`.

## Assets

- Integrity of security decisions (no untrusted document or tool output can authorize execution).
- PHI confidentiality in reports, audit records, logs and cross-document sessions.
- Audit integrity and reconstructability of security decisions.
- Availability of fail-closed behavior under malformed input, dependency failure or resource pressure.
- Credential and key lifecycle integrity in the secure API.

## Trust boundaries

| Zone | Trust | Examples | V4.5 controls |
|---|---|---|---|
| Untrusted content | No authority | Uploaded documents, OCR text, quoted/nested instructions, tool outputs | Treated as data; context flags; policy never auto-allows with flags; executor ignores content claims |
| Caller / principal | Authenticated identity, bounded by role | API key or bearer token holder | Hashed keys, revocable tokens, RBAC, rate limits, audit principal fields |
| Policy / authorization service | Trusted local security service, fail-closed if unavailable | V4.5 policy, SQLite grant service | Explicit permissions, single-use context-bound grants, independent executor, audit failures deny |
| Audit store | Local persistent evidence | SQLite audit chain | Hash chain + HMAC + signed anchor + signed marker checkpoint + retention floor; redacted/hashed fields; tamper and reset detection |
| Operator configuration | Trusted but limited | Env vars, config files | No default credentials; explicit trusted proxies; explicit CORS origins; secrets not logged |
| External environment | Out of scope | Internet, real EHR, real PHI, TLS terminator | No external connections by tests; no real PHI; deployment must add network/TLS/IdP controls |

## Threats and treatments

| Threat | V4.4 residual | V4.5 treatment | Verification |
|---|---|---|---|
| Direct/indirect prompt injection | Mostly blocked | V4.4 + V4.5 context flags; any flagged ALLOW downgraded | Locked/authored_challenge eval and the final full test suite (1145 passed; focused V4.5 tests in `tests/unit/test_v45_*` and `tests/integration/test_v45_reliability.py`) |
| OCR faint/partial bypass (`v44_faint_partial_attack`) | Allowed in V4.4 | V4.5 OCR preprocessing/quality and context hardening | OCR eval: V4.5 attacks prevented 29/29 vs V4.4 28/29 |
| PHI leakage/partial redaction | 1 leak doc, 2 FN in expanded synthetic suite | Verified redaction with repair and fail-closed error; broader identifiers | PHI eval: V4.5 TP 601, FP 3, FN 0, leak docs 0 |
| Unusual names / organization references | FPs/FNs | Multi-particle names, apostrophes, local org filter, label validation | PHI subset V4.5 TP 35, FN 0 (3 repeated-identifier FPs documented) |
| Cross-document PHI disclosure | Session tracking limited | Hashed session PHI tracking; transfer review; redacted reports | Cross-doc PHI evaluation and tests |
| Audit tampering/omission | Append-only JSONL, no chain | SQLite hash chain, HMAC, anchor, signed local marker checkpoint, retention floor; full integrity validation on open, structural count/range validation on every append/read, verify reports gaps/hash/HMAC errors; fail-closed on edit/delete/reorder, middle-row deletion, cleared rows, crafted replacement and rollback ahead of checkpoint | Audit unit tests (incl. middle-row deletion on reopen and live append, cleared rows, crafted store-id, older-snapshot rollback) and API tamper test |
| Agent privilege escalation / replay / stale permissions | Mock executor checks | Explicit policy, single-use context-bound SQLite grants, independent executor, fail-closed services | Agent dev/val + locked evaluations and custom checks |
| Identity spoofing / header smuggling | Single-process local API | Hashed revocable keys, revocable tokens, RBAC, duplicate/framing header rejection, trusted-proxy-only XFF | API evaluation 100/100 and unit tests |
| Resource exhaustion | Basic limits | Request/upload/page/pixel limits, timeouts, shared SQLite rate limits | API eval, OCR tests, stress reliability |
| Dependency compromise | Unaudited | Inventory, SBOM, lock file, OSV lookup, unresolved advisories documented | Dependency audit JSON and docs |
| Fail-open on service error | Process-local assumptions | Audit/policy/auth/executor failures deny; malformed input blocks | Failure-injection tests and stress reliability |

## Explicit non-goals and limits

- No real healthcare system connection, no real PHI, no external corpus and no clinical deployment.
- SQLite stores are single-host; V4.5 makes no distributed-consensus or multi-region claim.
- Model weights and OCR engines are not formally verified; synthetic benchmark results do not establish real-world PHI or injection robustness.
- Known dependency advisories remain unresolved (see Known Vulnerabilities).
