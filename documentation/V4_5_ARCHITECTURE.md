# MedGuard V4.5 — Architecture

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:44:39Z from measured results; branch `v4.5-production-hardening`, commit `6a1f13eec3b5ce4d2f8cdf615dcaed2dcb52586b`.

## Layers

| Layer | Module | Role |
|---|---|---|
| V1–V4.4 engines | `core/engine.py` … `core/engine_v44.py` | Unchanged historical engines; V1 default; V4.4 selectable |
| V4.5 engine | `core/engine_v45.py` | Subclasses V4.4; adds verified PHI redaction, V4.5 context flags, fail-closed policy, action-authorization binding, tamper-evident audit and session-scoped PHI tracking |
| Context hardening | `core/context_v45.py` | Detects untrusted privilege/tool grants, policy/audit override, hidden/nested instructions, quoted PHI disclosure and cross-document transfer |
| Policy binding | `core/policy_v45.py` | Wraps V4.4 policy; never auto-ALLOWs with risk flags; binds authorization digest; fail-closed policy version |
| PHI | `core/phi_v45.py` | Context-aware PHI detector/redactor with residual-value verification, repair attempts and fail-closed `PHIRedactionError` |
| OCR | `core/ocr_security_v45.py` | Rotation/scale preprocessing, confidence extraction, suspicious-extraction detection, spacing repair and strict fail-closed document gates |
| Audit | `core/audit_v45.py` | SQLite hash-chain + HMAC + signed anchor + signed local marker checkpoint + signed retention floor; allow-listed hashed/redacted events; fail-closed open/append/verify/prune/snapshot |
| Agent security | `core/agent_security_v45.py` | Explicit tool/argument/destination policy, single-use SQLite grants bound to request/document/session/task/principal, independent executor |
| Secure API | `core/api_security_v45.py` | Opt-in FastAPI app: hashed revocable keys, revocable bearer tokens, RBAC, shared SQLite rate limits, strict raw-ASGI framing checks, trusted-proxy handling, upload validation, CORS, redacted audit |
| Integration | `core/api.py`, `core/cli.py` | Adds opt-in V4.5 aliases while leaving defaults and V4.4 behavior unchanged |

## Defaults and opt-in

- `MedGuardEngine()` and `create_app()` remain V1 by default.
- V4.4 is selected with `4.4` / `v4.4` / `v44` / `4.4-lite` / `4.4-deberta`.
- V4.5 is opt-in with `4.5` / `v4.5` / `v45` / `4.5-lite` / `4.5-deberta`.
- The secure API requires explicit `create_secure_app_v45(...)` with configured credentials.

## Data flow (V4.5)

1. Input validation rejects malformed, empty or oversized input.
2. Context verifier derives risk flags from untrusted document text only; document claims never grant authority.
3. Detector output, V4.4 policy and V4.5 risk flags feed `enforce_policy_v45`.
4. PHI is detected and redacted; redaction is verified and repaired up to three attempts before fail-closed `PHIRedactionError`.
5. `action_authorization` carries an explicit `authorized` flag and a SHA-256 binding digest over request ID, document hash, policy digest and engine version. Only `authorized=true` allows execution.
6. An audit event is serialized through an allow-list, redacted, chained and HMAC-signed; audit write failure forces BLOCK with no grant.
7. Agent workflows pass through a policy gate that issues a single-use, context-bound permit; an independent executor verifies policy and consumes the grant before invoking any mock tool.

## Storage and state

- V4.5 audit and agent/API state use SQLite. On one host, separate local app instances can share the SQLite files, but this is **not** a distributed or multi-host system.
- The V4.5 PHI session tracker stores hashed/value-free session flags, not raw text or PHI (verified in `monitoring_stats` and tests).
- No new model weights are added; V4.5 uses the existing V4.4 Lite/DeBERTa model assets.
