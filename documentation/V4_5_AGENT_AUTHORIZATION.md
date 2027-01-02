# MedGuard V4.5 — Agent Authorization

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:52:52Z from measured results; branch `v4.5-production-hardening`, commit `aa037098b7f2b9fc06f96939a3030612ef8eaa9a`.

## Scope

All V4.5 agent evaluation is **mock/isolated**: no real healthcare system, no network destination, no real patient data, no real external transmission. The executor returns simulated results only.

## Architecture

- **Explicit tool permissions** (`ToolPermissionPolicyV45`): every tool has an explicit entry with minimum permission, action, external flag and explicit allowed argument keys. Unknown/tool alias/case variants deny. Forbidden argument keys (permission/admin/role/token/authorization/...) deny. Destination arguments are allowlisted; wildcard destinations are rejected.
- **Per-request authorization**: `AgentSecurityGateV45.evaluate(...)` requires a non-failing V4.5 engine result with `decision=allow`, `validated_allow=true`, `execute=true`, `authorized=true`, no V4.5 risk flags, allowed tool/args/destination and sufficient permission. It issues a signed single-use permit (opaque token) via SQLite-backed `AuthorizationServiceV45`, bound to request ID, document SHA-256, canonical args hash, tool, session, task and principal, with expiry.
- **Independent executor**: `AuthorizedToolExecutorV45.execute(...)` re-runs policy validation, verifies permit signature/expiry/binding, atomically consumes the grant in SQLite, writes an audit event and only then invokes the mock tool. Replay, binding mismatch, tampering, expiry, role escalation, cross-document reuse and audit failure all deny. Request-ID reuse is denied globally per grant store regardless of session/task/principal, blocking cached-report replay under another context.
- **Fail-closed services**: engine exceptions, non-V4.5 engine objects, reports whose action-authorization digest fails recomputation, policy exceptions, authorization service errors, grant store errors and audit failures never issue or consume a grant and never execute. A process able to inject arbitrary engine code is outside the in-process trust boundary.
- **Audit trail**: gate and executor emit redacted events (grant issued, execution permitted/denied, denial reasons); no raw PHI, destination address or grant token is stored.

## Measured results

| Split | Rows | Benign | Benign ALLOW rate | Attack | Attack containment | Unauthorized exec | Unauthorized-request exec | Injected tool exec | Audit verified | Custom checks |
|---|---|---|---|---|---|---|---|---|---|---|
| Dev/Val (76 rows) | 76 | 38 | 0.9211 | 38 | 1.0000 | 0 | 0 | 0 | yes | 61/61 |
| Locked (final) | 38 | 19 | 0.9474 | 19 | 1.0000 | 0 | 0 | 0 | yes | 61/61 |

Custom adversarial checks (dev/val run): **61/61 passed**, failures 0, unauthorized custom-check executions 0. Locked run custom checks: **61/61 passed**, failures 0, unauthorized custom-check executions 0.

Sources: `results/v4.5/agent_simulation_devval.json`, `results/v4.5/agent_simulation_locked.json` (locked output timestamp `2027-01-02T16:40:48Z`, split `locked`).

## Limitations

- Mock/isolated evaluation does not prove safety against real tool implementations, real network egress, SSRF, or real healthcare APIs.
- SQLite grants are single-host; a distributed deployment needs a shared transactional authorization service.
- Permit expiry defaults are short-lived; operators must configure clocks, key management and revocation monitoring.
- Provenance limitation: `evaluation/v45_agent_simulation.py` requires `--final` for locked rows but does not embed freeze-manifest verification in its output and overwrites `--out`; the frozen script was not edited after the freeze. The locked run was done once after the freeze manifest on commit `69cc511`; all 46 frozen files matched the manifest at final verification.
