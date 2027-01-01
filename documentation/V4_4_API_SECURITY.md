# MedGuard V4.4 API and Deployment Security

## Scope

Optional secure FastAPI deployment layer: `core/api_security_v44.create_secure_app`.
It is separate from the simple compatibility API in `core/api.py`. **This is a local test
deployment, not a production deployment.**

Evaluation result: **56/56 checks passed** (failed:
0); mode `deterministic_stub_plus_real_v44_lite`: 50
deterministic stub checks for failure/limit paths plus 6
real V4.4 Lite engine checks.

## Coverage by category

| Category | Passed | Total | Failed |
|---|---:|---:|---:|
| auth | 7 | 7 | 0 |
| rbac | 5 | 5 | 0 |
| input_validation | 5 | 5 | 0 |
| size_limits | 3 | 3 | 0 |
| upload_security | 13 | 13 | 0 |
| headers_cors | 7 | 7 | 0 |
| audit_logging | 4 | 4 | 0 |
| failure_handling | 4 | 4 | 0 |
| rate_limit | 1 | 1 | 0 |
| concurrency | 1 | 1 | 0 |
| real_engine | 6 | 6 | 0 |

## Implemented controls

- **Authentication:** HMAC-SHA256 signed expiring bearer tokens and hashed static API keys; missing/invalid/expired tokens rejected; unconfigured credentials fail closed; no secrets in responses/logs.
- **RBAC:** user vs admin roles; analysis for user/admin; monitoring and audit for admin only.
- **Limits:** request-size, upload-size, rate limiting keyed by verified principal (static-key digest or signed-token subject) or client IP for invalid/missing credentials, so rotating bogus headers cannot mint buckets; 429 + Retry-After; request timeouts (504); bounded concurrency behavior.
- **Validation:** JSON schema and field validation, empty text rejection, safe file names with path traversal prevention, content-type/extension and magic-byte checks, PDF/DOCX zip safety and decompression limits, image validation, base64 validation.
- **Upload handling:** randomized temporary names with cleanup; uploaded content is never executed; OCR/page/pixel limits enforced by the V4.4 engine.
- **Headers/CORS:** configured origin allow-list; security headers; request ID propagation; secure error payloads without stack traces or internals.
- **Audit:** structured events with request ID, engine version, decision, threat category, confidence band, policy/authorization outcome, error code, timestamp; raw text/PHI/credentials excluded; configurable retention and size-capped optional file.
- **Failure handling:** engine failures return 503 `engine_error` without internal details; model-loading failures fail closed; stub tests cover injected engine exceptions/timeouts.

## Local deployment and clean installation

- Tests launch the secure app in-process with FastAPI TestClient and verify startup/health,
  authorized/unauthorized requests, limits, concurrency, dependency/engine failures and
  audit redaction.
- Clean-install result: **16/16 clean-install smoke checks passed in a fresh isolated venv (Python 3.12.10)**. Fresh base+dev venv checks covered package install,
  V4.4 Lite model loading, API startup/auth/RBAC, benign ALLOW, malicious BLOCK,
  malformed-JSON secure error, engine-failure 503 fail-closed, audit redaction and CLI
  V1-default/V4.4 selection. OCR/PDF and DeBERTa optional dependencies were not installed in
  that clean venv; see `V4_4_REPRODUCIBILITY.md`.
- No claim is made that starting a local API means production deployment.

## Residual risks

- Single-process in-memory rate limiter and audit log; multi-instance deployments need shared
  state or gateway limits. Client IP uses the socket peer address, so deployments behind a
  proxy must configure trusted-proxy handling externally.
- Static API keys do not expire and have no runtime revocation endpoint; rotate them outside
  the service. Signed bearer tokens expire. Image upload validation requires Pillow and now
  fails closed when Pillow is unavailable. Uploaded PDFs are scanned for `/Encrypt` across the
  full file, not only a prefix.
- No TLS, reverse proxy, WAF, secret manager or external identity provider included.
- Local file-based deployment is not hardened for hostile multi-tenant hosting.
- Model/dependency supply chain, container hardening and penetration testing are out of scope.
- Cannot claim HIPAA compliance or production readiness.
