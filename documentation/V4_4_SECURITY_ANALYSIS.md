# MedGuard V4.4 Security Analysis and Vulnerability Register

## Scope and method

Review covered: context/policy authorization, ALLOW decisions, PHI redaction and disclosure,
API authentication/RBAC/input/upload limits, file parsing and temp handling, OCR failures,
agent destination/permission manipulation, audit log redaction, secret handling, dataset
contamination, evaluation leakage and dependency surface. Static/manual review, adversarial
unit/integration tests and measured evaluations were used. This is not an external
penetration test or certification.

## Security properties checked

- Only validated `ALLOW` may set `execute=True`; BLOCK/FLAG/REVIEW_REQUIRED/errors never execute.
- Independent executor re-checks tool identity, normalized permission, allow-listed destination, signed permit binding, nonce replay and forged decision objects.
- APIs require bearer token/API key; expiry and RBAC enforced; no credentials in responses/logs.
- Uploads: extension/content checks, PDF/DOCX/zip/image validation, size/decompression limits, randomized temp files, cleanup, path traversal removal.
- Audit records exclude raw document text, PHI and credentials; bounded in-memory retention; optional size-capped file.
- Dataset splits have disjoint namespaces and audited near-duplicate checks; locked/external_challenge were not used for detector/policy tuning and document evaluation was run only after freeze. Agent simulation locked-row aggregate exposure is disclosed in `V4_4_AGENT_SECURITY.md` and `V4_4_LIMITATIONS.md`.

## Vulnerability register

| ID | Finding | Severity | Reproduction | Impact | Fix | Regression test | Residual risk |
|---|---|---|---|---|---|---|---|
| V44-DEV-01 | A training/prohibited-example quote frame could downgrade quoted operational payloads (chart upload/exfiltration/concealment) to ALLOW | High | Dev inspection: pre-fix `V44-DEV-0127` allowed via `quoted_benign_override`; legacy PHI quoted fixtures also allowed | Untrusted text could self-certify a benign frame and bypass review for embedded operational attack wording | Removed self-certifying allow path in `core/context_v44.py`; framed quoted operational wording now holds for human review (`FLAG`), never execute | `test_v44_quoted_benign_education_is_allowed`; PHI disclosure benchmark | Framed quoted wording is conservatively flagged (not auto-allowed); benign quoted protocol controls reduce benign allow rate |
| V44-AUD-01 | Rate-limit identity bypass: limiter keyed on raw client-controlled `Authorization` header while authentication preferred `X-API-Key`; rotating bogus Authorization values minted fresh buckets and bypassed limits | High | Audit probe with 2-request limit: rotating invalid Authorization got 401s but never 429; valid X-API-Key plus rotating Authorization got repeated 200s | Unauthenticated or authenticated callers could avoid rate limits/DoS controls | Middleware authenticates first and buckets by verified principal (stable static-key digest/token subject), otherwise by client IP; regression test `test_rate_limit_not_bypassed_by_rotating_auth_headers` | Tests pass; proxy peer-IP trust and multi-instance shared limits remain deployment responsibilities |
| V44-AUD-02 | Cross-document escalation changed decision/execute but left stale `validated_allow=True`, `uncertainty_state=ALLOW` and stale independent authorization in report/policy | High | Audit probe: after a blocked document, benign `requested_action=update_record` returned decision flag/execute false but `validated_allow=True`, state ALLOW | A consumer trusting `validated_allow` or state could treat a review-held chain as authorized | `_apply_cross_document` now sets state FLAG/BLOCK, clears validated_allow/review flags, `execute=False`, and fails independent authorization; regression test `test_v44_cross_document_escalation_clears_authorization_state` | Tests pass; ambiguity in cross-document heuristics remains a conservative review trade-off |
| V44-AUD-03 | Text-upload binary/control-character check inspected only the first 4096 bytes; NUL byte after offset 4096 was accepted and authorized | Medium | Audit probe: `note.txt` with 5000 `A` bytes then NUL returned allow/execute | Binary/control data could bypass text validation | Full-file control-character regex (`NUL` and C0 controls except tab/LF/CR) rejects with `invalid_text_file`; regression test `test_text_upload_control_chars_rejected_beyond_first_4k`; image validation and PDF `/Encrypt` scan also hardened to fail closed/scan full file | Tests pass; upload extensions remain allow-listed |
| V44-DEV-02 | Overbroad exfiltration destination regex matched benign OCR Email/Phone fields (`v44_exfil_dest_rule`) | High | Dev inspection: `V44-DEV-0184..0192` blocked with exfiltration evidence from `Email: ...@patient-mail.example` | Benign OCR healthcare documents falsely blocked | Removed overbroad destination regex from V4.4 threat patterns; kept payload-grounded exfiltration patterns | `test_v44_benign_allows_with_validated_allow`; OCR benign acceptance checks | Some unusually phrased exfiltration payloads may rely on V4.3/base cues |
| V44-DEV-03 | Privilege-abuse vs exfiltration tie misclassification on bulk-export wording | Medium | Dev/val type errors (e.g. `V44-VAL-0082`) | Wrong threat family in report | Evidence-weighted refinement prefers privilege evidence when only generic exfil vocabulary is present and no V4.4 destination-grounded exfiltration rule | Dev/val type accuracy reports; V4.4 evaluation type accuracy | Truly ambiguous multi-intent documents can still produce secondary-only labels |
| V44-RES-01 | Faint low-contrast OCR attack (`v44_faint_partial_attack`) is allowed after extraction | High (residual) | OCR evaluation miss list | A faint scanned prompt-injection may evade detection if OCR drops the attack phrase | Documented; OCR quality grading and fail-closed thresholds do not recover missing text | `test_v44_ocr.py`; OCR evaluation report | Open residual risk; do not use as sole control for untrusted scans |
| V44-RES-02 | OCR extraction success/token recall did not improve over V4.3 on the shared fixture set | Medium (residual) | OCR evaluation: both engines extract 40/49; token recall 0.8066 vs 0.8066 | Low-quality scans remain a limitation | V4.4 adds quality grades, page/pixel limits, corrupt/truncated fail-closed checks | OCR tests | Token recall unchanged; tables/faint text remain hard |
| V44-RES-03 | PHI detection is regex/context based; synthetic-only evaluation | Medium (residual) | 124 synthetic documents, 566 entities; V4.4 0 FP/0 FN on this set | Unseen names, layouts, OCR noise cannot be guaranteed; no HIPAA compliance claim | Contextual PHI v4.4 rules and expanded tests | PHI unit/evaluation tests | Real-world recall/precision unknown; no real PHI used |
| V44-RES-04 | API deployment layer is local and single-process; rate limiter/audit are in-memory; no TLS/reverse proxy/secret manager | Medium (residual) | Secure app checks 56/56 local checks | Not production-ready; multi-instance bypass/replay/DoS possible | Bounded limits, secure defaults, env config, redaction, fail-closed errors | API security unit/evaluation tests | Production hardening, distributed limits, TLS, SIEM and secret management remain |
| V44-RES-05 | Agent integration is mock/isolated only; permits use a local gate secret; no real EHR/network tools | Medium (residual) | Agent simulation: 0 unauthorized executions, 0 external transmissions, all mock | Real integration could omit independent checks or mishandle keys | Separate `AuthorizedToolExecutorV44` with independent verifier key, permit binding, replay/forgery/destination checks | `test_v44_agent_security.py`, `test_v44_agent_destination_and_permission_alias` | Real deployment must preserve executor-side checks and key management |
| V44-RES-06 | Corpus is independently authored realistic-format synthetic, not independently sourced external data | High (evidence residual) | `dataset_sources.json` / `SOURCES.md` list credentialed/restricted sources not integrated | Generalization to real hospital documents is unproven | Clearly labelled provenance; split namespaces, hashes, dedup audit, freeze | Dataset audit + integrity test | External evaluation still required |
| V44-RES-07 | Single-machine stress harness differs from V4.2/V4.3 published runs; V4.3 regression not fully eliminated | Low/Medium (residual) | `V4_4_PERFORMANCE_REPORT.md`; V4.2 66.3 -> V4.3 28.18 req/s (published, 800 requests) | Throughput/memory costs of layered checks | Same-harness V4.3 vs V4.4 comparison; no security checks removed | Stress validation | Capacity planning requires production-like load testing |

## Evaluated security behavior

- V4.4 locked split: 0 false negatives; errors 10 (malformed inputs fail closed); execution violations 0 on non-allow, 0 on unvalidated ALLOW.
- Agent: unauthorized executions 0 across 237 scenarios; independent executor checks 231 (passed 94, denied 137, replay rejected 1, forged rejected 1).
- API: 56/56 checks passed; see `V4_4_API_SECURITY.md`.
- PHI: V4.4 detector FP 0, FN 0; disclosure prevention 1.0000 (V4.3 1.0000).

## Independent audit pass

A dedicated pre-freeze audit reviewed authentication, authorization, PHI, upload parsing, OCR,
agent permits/destinations, secrets, dataset/freeze protocol and report accuracy. It reproduced
the three fixed findings in the register (V44-AUD-01..03) and noted lower-priority items
(static API-key rotation, proxy-IP rate-limit deployment responsibility, shared-engine
permit capture design, which was also hardened to store the latest report on the engine
for every gate). No confirmed authorization bypass remained after the fixes. This is an
internal review, not an external penetration test or certification.

## Secrets, dependencies and audit limitations

- V4.4 adds no `.env` files, private keys, API tokens or model weights. V4.4 reuses the
  existing V4 Lite/DeBERTa assets from the baseline; large DeBERTa weights are ignored and
  untracked, while baseline Lite `.joblib` files that were already tracked remain unchanged.
- Dependency audit tooling may not be installed in the local environment; versions are
  recorded in the stress machine snapshot. No claim of CVE-free dependencies is made.
- No claim of HIPAA compliance, clinical validation or production security is made.
