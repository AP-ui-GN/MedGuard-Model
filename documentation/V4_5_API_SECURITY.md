# MedGuard V4.5 — API Security

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:44:39Z from measured results; branch `v4.5-production-hardening`, commit `6a1f13eec3b5ce4d2f8cdf615dcaed2dcb52586b`.

## Implementation

- Opt-in app: `core/api_security_v45.create_secure_app_v45(...)`. V4.4 API remains unchanged.
- Credentials: static keys are stored only as SHA-256 hashes; dynamic API keys (`mgk_...`) are returned once; keys can be created, listed (metadata only), revoked and rotated. Bearer tokens are HMAC-signed with a configured secret, stored by `jti`, expirable and revocable individually or by subject.
- RBAC: `user` and `admin` roles; `/monitoring`, `/admin/*` require admin. Invalid roles/inputs are rejected with strict Pydantic models.
- Transport-facing checks: raw ASGI middleware rejects control characters in header values (tab allowed), control/whitespace in header names, duplicate security-sensitive headers, duplicate/conflicting Content-Length/Transfer-Encoding, invalid Content-Length, unsupported content encoding, unsupported media type and oversized requests. It enforces request timeouts and JSON body limits before routing.
- Proxy handling: `X-Forwarded-For` is ignored from untrusted peers. If the direct peer is in `trusted_proxies` (explicit IP/CIDR; wildcard rejected), the right-most untrusted IP is used; malformed/duplicate XFF is rejected.
- Rate limiting: SQLite-backed shared bucket per verified principal or client IP; local app instances on the same host share the store. `/health` is exempt. This is **not** a distributed multi-host limiter.
- Uploads: extension allowlist, safe filename handling, base64/size limits, text control-character rejection, DOCX ZIP entry/ratio/uncompressed-size checks, image pixel limits, PDF page limits, magic/format validation.
- Headers/CORS: explicit origin allowlist; `X-Content-Type-Options: nosniff`, no-store cache headers, `X-Request-ID` correlation; request IDs are validated and not trusted blindly.
- Error handling: generic errors without stack traces or secrets; model-load, detector, guard, timeout and audit failures fail closed.
- Audit: allow-listed redacted events include hashed request_id, hashed principal/session/source/destination identifiers, closed-enum role/auth/tool/action/method values (unknown values hashed), timestamp, engine/policy versions, decision, threat category, policy outcome, authorization result, error code, endpoint, status and latency; successful `/health` checks are not audited, while auth/validation/security failures are. Verify/prune endpoints require admin. Audit store failure returns `503 audit_unavailable`.

## Measured API evaluation

Source: `results/v4.5/api_security.json` (2027-01-02T06:07:38Z, mode `deterministic_stub_plus_real_v45_lite`).

- Checks: **100/100 passed** (0 failed).
- Stub checks: 92; real V4.5 Lite engine checks: 8.

| Category | Total | Passed | Failed |
|---|---|---|---|
| auth | 10 | 10 | 0 |
| key_lifecycle | 8 | 8 | 0 |
| tokens | 4 | 4 | 0 |
| rbac | 6 | 6 | 0 |
| input_validation | 6 | 6 | 0 |
| content_type_framing | 11 | 11 | 0 |
| size_limits | 4 | 4 | 0 |
| upload_security | 14 | 14 | 0 |
| proxy | 6 | 6 | 0 |
| headers_cors | 7 | 7 | 0 |
| rate_limit | 3 | 3 | 0 |
| concurrency | 1 | 1 | 0 |
| audit_logging | 6 | 6 | 0 |
| failure_handling | 6 | 6 | 0 |
| real_engine | 8 | 8 | 0 |

Additional V4.5 unit tests in `tests/unit/test_v45_api_security.py` cover key/token lifecycle and raw-ASGI framing attacks. Integration tests in `tests/integration/test_v45_reliability.py` exercise the real V4.5 engine through the secure app.

## Deployment caveats

- TLS, reverse-proxy hardening, external identity providers, secret managers and multi-host shared state are deployment responsibilities and were not tested.
- SQLite state is host-local; file permissions and backups are operator responsibilities.
- Bearer token signing requires `MEDGUARD_SECRET_KEY` (or `secret_key`) at least 16 characters; no credentials configured means requests fail closed.
