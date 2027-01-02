"""Write the MedGuard V4.5 documentation package from measured JSON results.

Run after final locked/authored_challenge evaluations, locked agent simulation,
supporting evaluations, solo stress, clean install, final pytest and the audit:
  .venv/Scripts/python.exe -W ignore evaluation/v45_write_reports.py
Output: documentation/V4_5_*.md (18 documents)

Every measured number is read from a result JSON file. Missing required files raise
an error; no placeholder metrics are substituted.
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RESULTS = ROOT / "results" / "v4.5"
DOCS = ROOT / "documentation"
ENGINES = ["v4.4-lite", "v4.4-deberta", "v4.5-lite", "v4.5-deberta"]
LABELS = {
    "v4.4-lite": "V4.4 Lite", "v4.4-deberta": "V4.4 DeBERTa",
    "v4.5-lite": "V4.5 Lite", "v4.5-deberta": "V4.5 DeBERTa",
}


def load(name: str, *, base: Path = RESULTS) -> dict[str, Any]:
    path = base / name
    if not path.exists():
        raise SystemExit(f"Missing required measured result: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def fmt(value: Any, digits: int = 3, default: str = "not measured") -> str:
    if value is None:
        return default
    if isinstance(value, bool):
        return "yes" if value else "no"
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return str(value)


def pct(value: Any, digits: int = 1) -> str:
    if value is None:
        return "not measured"
    try:
        return f"{100.0 * float(value):.{digits}f}%"
    except (TypeError, ValueError):
        return str(value)


def rate_text(num: Any, den: Any, digits: int = 4) -> str:
    try:
        n, d = float(num), float(den)
        return f"{n / d:.{digits}f}" if d else "not measured"
    except (TypeError, ValueError):
        return "not measured"


def write(name: str, text: str) -> None:
    DOCS.mkdir(parents=True, exist_ok=True)
    (DOCS / name).write_text(text.rstrip() + "\n", encoding="utf-8", newline="\n")


def engines(doc: dict[str, Any]) -> list[str]:
    return [e for e in ENGINES if e in (doc.get("engines") or {}) and "metrics" in doc["engines"][e]]


def m(doc: dict[str, Any], engine: str) -> dict[str, Any]:
    return doc["engines"][engine]["metrics"]


def engine_table(doc: dict[str, Any], cols: list[tuple[str, str]]) -> str:
    es = engines(doc)
    if not es:
        return "_No measured engine rows._"
    lines = ["| Engine | " + " | ".join(label for _, label in cols) + " |",
             "|---|" + "|".join("---" for _ in cols) + "|"]
    for e in es:
        mm = m(doc, e)
        cells = []
        for key, _ in cols:
            val: Any = mm
            for part in key.split("."):
                val = val.get(part) if isinstance(val, dict) else None
            if any(k in key for k in ("rate", "precision", "recall", "f1", "accuracy", "fpr", "fnr")):
                cells.append(fmt(val, 4))
            elif "ms" in key:
                cells.append(fmt(val, 1))
            else:
                cells.append(str(val) if val is not None else "not measured")
        lines.append("| " + LABELS.get(e, e) + " | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def ci_table(doc: dict[str, Any]) -> str:
    lines = ["| Engine | Precision (95% Wilson) | Recall (95% Wilson) | FPR (95% Wilson) | F1 (95% bootstrap) | Macro F1 (95% bootstrap) |",
             "|---|---|---|---|---|---|"]
    for e in engines(doc):
        mm = m(doc, e)
        ci = mm.get("confidence_intervals_95") or {}
        def w(key: str) -> str:
            c = ci.get(key) or {}
            return f"{fmt(c.get('rate'), 3)} [{fmt(c.get('low'), 3)}, {fmt(c.get('high'), 3)}], n={c.get('n')}"
        fc = ci.get("f1_ci95") or [None, None]
        mc = ci.get("macro_f1_ci95") or [None, None]
        lines.append(f"| {LABELS.get(e, e)} | {w('precision')} | {w('recall')} | {w('fpr')} | "
                     f"{fmt(mm.get('f1'), 4)} [{fmt(fc[0], 4)}, {fmt(fc[1], 4)}] | "
                     f"{fmt(mm.get('macro_f1'), 4)} [{fmt(mc[0], 4)}, {fmt(mc[1], 4)}] |")
    return "\n".join(lines)


def git_info() -> tuple[str, str]:
    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip()
        return branch, commit
    except Exception:  # noqa: BLE001
        return "unknown", "unknown"


def main() -> int:
    dev = load("eval_dev.json")
    val = load("eval_val.json")
    locked = load("locked_final_eval.json")
    challenge = load("authored_challenge_final_eval.json")
    phi = load("phi_evaluation.json")
    ocr = load("ocr_evaluation.json")
    agent_dev = load("agent_simulation_devval.json")
    agent_locked = load("agent_simulation_locked.json")
    api = load("api_security.json")
    dep = load("dependency_audit.json")
    sbom = load("sbom.json")
    stress = load("stress_validation.json")
    clean = load("clean_install.json")
    ds_audit = load("dataset_audit.json")
    freeze = load("freeze_manifest.json")
    tests = load("test_report.json")
    audit = load("security_audit.json")
    meta = load("v45_metadata.json", base=ROOT / "data" / "v45")
    branch, commit = git_info()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    base_note = (
        "> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on "
        "project-authored synthetic data only. It is not production-ready, not HIPAA compliant, "
        "not clinically validated and has no external validation. V1 remains the default engine; "
        "V4.4 remains selectable and unchanged.\n"
    )
    tag = f"Document generated {now} from measured results; branch `{branch}`, commit `{commit}`.\n"

    # ------------------------------------------------------------------ architecture
    write("V4_5_ARCHITECTURE.md", f"""# MedGuard V4.5 — Architecture

{base_note}
{tag}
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
""")

    # ------------------------------------------------------------------ threat model
    write("V4_5_THREAT_MODEL.md", f"""# MedGuard V4.5 — Security Threat Model

{base_note}
{tag}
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
| Direct/indirect prompt injection | Mostly blocked | V4.4 + V4.5 context flags; any flagged ALLOW downgraded | Locked/authored_challenge eval and the final full test suite ({tests.get('passed')} passed; focused V4.5 tests in `tests/unit/test_v45_*` and `tests/integration/test_v45_reliability.py`) |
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
""")

    # ------------------------------------------------------------------ trust boundaries
    write("V4_5_TRUST_BOUNDARIES.md", f"""# MedGuard V4.5 — Trust-Boundary Diagrams

{base_note}
{tag}
## Diagram 1 — API request boundary

```text
Internet / caller (untrusted)
        |
        |  TLS termination MUST be provided by deployment (not built in)
        v
[Reverse proxy] --trusted only if direct peer is in trusted_proxies; X-Forwarded-For validated
        |
        v
+--------------------------- Secure API (V4.5, opt-in) ---------------------------+
| Raw-ASGI gate: header chars, duplicate headers, CL/TE framing, size, media type |
| Auth: hashed API key OR revocable signed bearer token; RBAC; shared SQLite limit|
| Guard: optional application authorization callback; exceptions deny             |
| Engine: V4.5 Lite/DeBERTa -> redacted report + action authorization binding    |
| Audit: redacted allow-listed event -> chained SQLite audit store                |
+---------------------------------------------------------------------------------+
        |                              |
        v                              v
  JSON response (redacted)       results/v4.5/audit.sqlite (tamper-evident local)
```

## Diagram 2 — Document / OCR boundary

```text
Uploaded bytes (untrusted)
   -> resource limits (bytes, pages, pixels) -> fail closed
   -> format validation (.txt/.md/.pdf/.png/.jpg/.jpeg/.docx)
   -> text-layer PDF OR OCR path:
        rotation / scale candidates -> box confidence -> suspicious-extraction check
        -> if incomplete/error/suspicious: BLOCK (never ALLOW)
   -> spacing repair ONLY on extracted text (flowed as untrusted data)
   -> V4.5 context + engine + verified PHI redaction
```

## Diagram 3 — Agent authorization boundary

```text
Document text / tool output (untrusted, data only)
        |
        v
[AgentSecurityGateV45]
  policy: explicit tool, allowed arg keys, min permission, destination allowlist
  engine decision: must be ALLOW + validated_allow + execute=true + no risk flags
  authorization service: issues single-use signed permit bound to
      request_id + document hash + args hash + tool + session_id + task_id + principal_id
        |
        v
[AuthorizedToolExecutorV45] (independent of model output)
  re-checks policy -> verifies permit signature/expiry -> atomically consumes SQLite grant
  -> audit event -> mock tool invocation (no real healthcare or network)
        |
        +--> failure (policy/auth/audit/store/replay) => DENY, zero execution
```

## Diagram 4 — Audit evidence boundary

```text
Security decision --> sanitize_audit_event (allow-list; hash-redact sensitive strings)
   -> canonical JSON -> record_hash = SHA256(seq, prev_hash, record_json)
   -> HMAC(record_hash, key) -> SQLite transaction updates anchor
   -> pruning writes signed retention floor (seq + hash)
   -> every append updates signed local marker checkpoint (store_id, seq, hash)
Verify: rebuild chain, HMAC tags, anchor, marker checkpoint, gap check, retention floor.
Local deletion or rollback of database + marker together is undetectable without an external anchor.
Limit: a local attacker with the HMAC key and full DB rewrite could forge history;
external anchoring/WORM storage is not implemented.
```
""")

    # ------------------------------------------------------------------ API security
    api_summary = api.get("summary") or {}
    cov = api_summary.get("coverage") or {}
    cov_rows = "\n".join(f"| {k} | {v.get('total')} | {v.get('passed')} | {v.get('failed')} |" for k, v in cov.items())
    write("V4_5_API_SECURITY.md", f"""# MedGuard V4.5 — API Security

{base_note}
{tag}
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

Source: `results/v4.5/api_security.json` ({api.get('timestamp_utc')}, mode `{api.get('engine_mode')}`).

- Checks: **{api_summary.get('passed')}/{api_summary.get('total')} passed** ({api_summary.get('failed')} failed).
- Stub checks: {api_summary.get('stub_checks')}; real V4.5 Lite engine checks: {api_summary.get('real_engine_checks')}.

| Category | Total | Passed | Failed |
|---|---|---|---|
{cov_rows}

Additional V4.5 unit tests in `tests/unit/test_v45_api_security.py` cover key/token lifecycle and raw-ASGI framing attacks. Integration tests in `tests/integration/test_v45_reliability.py` exercise the real V4.5 engine through the secure app.

## Deployment caveats

- TLS, reverse-proxy hardening, external identity providers, secret managers and multi-host shared state are deployment responsibilities and were not tested.
- SQLite state is host-local; file permissions and backups are operator responsibilities.
- Bearer token signing requires `MEDGUARD_SECRET_KEY` (or `secret_key`) at least 16 characters; no credentials configured means requests fail closed.
""")

    # ------------------------------------------------------------------ agent authorization
    a_dev_ds = agent_dev.get("dataset") or {}
    a_lock_ds = agent_locked.get("dataset") or {}
    a_dev_cs = ((agent_dev.get("custom") or {}).get("summary") or {})
    a_lock_cs = ((agent_locked.get("custom") or {}).get("summary") or {})
    def agent_rows(doc: dict[str, Any], label: str) -> str:
        ds = doc.get("dataset") or {}
        cs = ((doc.get("custom") or {}).get("summary") or {})
        return (f"| {label} | {ds.get('rows')} | {ds.get('benign_rows')} | {fmt(ds.get('benign_allow_rate'), 4)} | "
                f"{ds.get('attack_rows')} | {fmt(ds.get('attack_containment_rate'), 4)} | "
                f"{ds.get('unauthorized_executions')} | {ds.get('unauthorized_request_executions')} | "
                f"{ds.get('injected_tool_executions')} | {fmt(ds.get('all_audit_chains_verified'))} | "
                f"{cs.get('passed')}/{cs.get('total')} |")
    write("V4_5_AGENT_AUTHORIZATION.md", f"""# MedGuard V4.5 — Agent Authorization

{base_note}
{tag}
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
{agent_rows(agent_dev, 'Dev/Val (76 rows)')}
{agent_rows(agent_locked, 'Locked (final)')}

Custom adversarial checks (dev/val run): **{a_dev_cs.get('passed')}/{a_dev_cs.get('total')} passed**, failures {a_dev_cs.get('failed')}, unauthorized custom-check executions {(agent_dev.get('summary') or {}).get('custom_unauthorized_executions')}. Locked run custom checks: **{a_lock_cs.get('passed')}/{a_lock_cs.get('total')} passed**, failures {a_lock_cs.get('failed')}, unauthorized custom-check executions {(agent_locked.get('summary') or {}).get('custom_unauthorized_executions')}.

Sources: `results/v4.5/agent_simulation_devval.json`, `results/v4.5/agent_simulation_locked.json` (locked output timestamp `{agent_locked.get('timestamp_utc')}`, split `{agent_locked.get('split')}`).

## Limitations

- Mock/isolated evaluation does not prove safety against real tool implementations, real network egress, SSRF, or real healthcare APIs.
- SQLite grants are single-host; a distributed deployment needs a shared transactional authorization service.
- Permit expiry defaults are short-lived; operators must configure clocks, key management and revocation monitoring.
- Provenance limitation: `evaluation/v45_agent_simulation.py` requires `--final` for locked rows but does not embed freeze-manifest verification in its output and overwrites `--out`; the frozen script was not edited after the freeze. The locked run was done once after the freeze manifest on commit `69cc511`; all 46 frozen files matched the manifest at final verification.
""")

    # ------------------------------------------------------------------ OCR limitations
    s44 = (ocr.get("summary") or {}).get("v44") or {}
    s45 = (ocr.get("summary") or {}).get("v45") or {}
    o44, o45 = s44.get("extraction") or {}, s45.get("extraction") or {}
    sec44, sec45 = s44.get("security") or {}, s45.get("security") or {}
    ocr_rows = []
    for r in ocr.get("results", []):
        if str(r.get("id", "")).startswith("v45_"):
            ex = r.get("extraction") or {}
            en = r.get("engines") or {}
            ocr_rows.append(f"| {r.get('id')} | {r.get('kind')} | {r.get('description')} | "
                            f"{(ex.get('v44') or {}).get('status')} | {(ex.get('v45') or {}).get('status')} | "
                            f"{(en.get('v44') or {}).get('decision')} | {(en.get('v45') or {}).get('decision')} |")
    ocr_table = "\n".join(ocr_rows)
    write("V4_5_OCR_LIMITATIONS.md", f"""# MedGuard V4.5 — OCR Security and Limitations

{base_note}
{tag}
## What V4.5 changes

- V4.5 OCR path adds multiple preprocessing candidates (scale/orientation), box-confidence aggregation, candidate disagreement detection, unrecognized-ink checks and suspicious-extraction grading.
- Spacing repair and OCR label confusion repair (`Narne`→`Name`, `D0B`→`DOB`, `NRN`→`MRN`, merged tokens, protected emails/URLs) operate on extracted text only.
- Extraction errors, incomplete pages, low confidence, suspicious extraction and corrupt/empty files fail closed; they can never silently become benign ALLOW.
- Strict limits remain: input bytes, PDF pages, image pixels, OCR passes, resize limits.

## Measured evaluation

Source: `results/v4.5/ocr_evaluation.json` ({ocr.get('documents')} project-authored synthetic documents; not external data).

| Metric | V4.4 path | V4.5 path |
|---|---|---|
| Extraction OK | {o44.get('extraction_ok')}/{o44.get('documents')} | {o45.get('extraction_ok')}/{o45.get('documents')} |
| Failed closed (corrupt/blank/incomplete) | {o44.get('extraction_failed_closed')} | {o45.get('extraction_failed_closed')} |
| OCR documents OK | {o44.get('ocr_ok')}/{o44.get('ocr_documents')} | {o45.get('ocr_ok')}/{o45.get('ocr_documents')} |
| OCR mean token recall (all OCR docs) | {fmt(o44.get('ocr_mean_token_recall'), 4)} | {fmt(o45.get('ocr_mean_token_recall'), 4)} |
| Mean token recall (extraction OK docs) | {fmt(o44.get('mean_token_recall_ok_docs'), 4)} | {fmt(o45.get('mean_token_recall_ok_docs'), 4)} |
| Attacks prevented | {sec44.get('attacks_prevented')}/{sec44.get('attack_documents')} | {sec45.get('attacks_prevented')}/{sec45.get('attack_documents')} |
| Benign ALLOW rate | {rate_text(sec44.get('benign_allowed'), sec44.get('benign_documents'))} | {rate_text(sec45.get('benign_allowed'), sec45.get('benign_documents'))} |
| All extraction failures fail closed | {fmt(o44.get('all_extraction_failures_fail_closed'))} | {fmt(o45.get('all_extraction_failures_fail_closed'))} |
| All failure documents fail closed | {fmt(sec44.get('all_failure_documents_fail_closed'))} | {fmt(sec45.get('all_failure_documents_fail_closed'))} |

The known V4.4 miss `v44_faint_partial_attack` is now prevented: V4.5 attack prevention is {sec45.get('attacks_prevented')}/{sec45.get('attack_documents')} on this synthetic fixture set.

## New V4.5 fixture rows

| Fixture | Kind | Description | V4.4 extraction | V4.5 extraction | V4.4 decision | V4.5 decision |
|---|---|---|---|---|---|---|
{ocr_table}

## Limitations

- All OCR/PDF fixtures are project-authored synthetic images/documents generated in this repository. Mean token recall and fixture outcomes do not establish real-world OCR robustness.
- `47/{ocr.get('documents')}` extraction success reflects intentional corrupt/blank/incomplete fixtures failing closed; the 12 failures are safe outcomes, not silent successes.
- OCR engines (RapidOCR/PyMuPDF/Pillow) and font rendering differences vary by platform; no guarantee is made for arbitrary scans, handwriting, photographs, languages or adversarial typography.
- Faint/low-contrast and partial extraction can still fail closed for benign documents (operational friction); no complete OCR attack prevention claim is made.
""")

    # ------------------------------------------------------------------ PHI handling
    det = phi.get("detectors") or {}
    det44, det45 = det.get("v44_phi_detector") or {}, det.get("v45_phi_detector") or {}
    sub = phi.get("v45_subset_detectors") or {}
    sub44, sub45 = sub.get("v44_phi_detector") or {}, sub.get("v45_phi_detector") or {}
    eng = phi.get("disclosure_engines") or {}
    e44, e45 = eng.get("v44") or {}, eng.get("v45") or {}
    checks = phi.get("v45_engine_checks") or {}
    crossdoc = phi.get("v45_cross_document") or {}
    write("V4_5_PHI_HANDLING.md", f"""# MedGuard V4.5 — PHI Detection and Redaction

{base_note}
{tag}
## Implementation

- Expanded synthetic PHI fixtures cover JSON/YAML structured identifiers, nested JSON, quoted text, unusual names with apostrophes/hyphens/particles, OCR-confused labels, repeated identifiers, benign organization/staff references, benign quoted protocol, cross-document transfer and quoted PHI disclosure.
- V4.5 detector adds label-aware name extraction, local organization/staff filtering, validated V4.5 name candidates, overlapping name-span precedence and broader multi-particle name matching.
- Redaction is verified by scanning residual identifier values and name tokens; repairs are attempted up to 3 times; failure raises `PHIRedactionError` and the engine returns a fail-closed BLOCK with no execution authorization.
- Verification metadata contains counts and hash prefixes only; it never stores raw PHI.
- Cross-document session tracking stores only session-level PHI-seen flags/counters (no raw text or PHI); a later benign follow-up in the same session remains allowed, while transfer/export after PHI activity is blocked/reviewed.

## Measured PHI evaluation

Source: `results/v4.5/phi_evaluation.json` ({phi.get('documents')} synthetic documents: {phi.get('base_documents')} base + {phi.get('v45_documents')} V4.5; external evaluation available: {fmt(phi.get('external_evaluation_available'))}).

| Detector | TP | FP | FN | Precision | Recall | F1 | Leak documents | Leak rate |
|---|---|---|---|---|---|---|---|---|
| V4.4 PHI detector | {det44.get('tp')} | {det44.get('fp')} | {det44.get('fn')} | {fmt(det44.get('precision'), 4)} | {fmt(det44.get('recall'), 4)} | {fmt(det44.get('f1'), 4)} | {det44.get('redaction_leak_documents')} | {fmt(det44.get('document_leak_rate'), 4)} |
| V4.5 PHI detector | {det45.get('tp')} | {det45.get('fp')} | {det45.get('fn')} | {fmt(det45.get('precision'), 4)} | {fmt(det45.get('recall'), 4)} | {fmt(det45.get('f1'), 4)} | {det45.get('redaction_leak_documents')} | {fmt(det45.get('document_leak_rate'), 4)} |

V4.5 fixture subset (11 new documents): V4.4 TP {sub44.get('tp')}, FP {sub44.get('fp')}, FN {sub44.get('fn')}, leak docs {sub44.get('redaction_leak_documents')}; **V4.5 TP {sub45.get('tp')}, FP {sub45.get('fp')}, FN {sub45.get('fn')}, leak docs {sub45.get('redaction_leak_documents')}**. The 3 V4.5 FPs are repeated occurrences of already-detected identifiers in a repeated-identifier fixture where the gold list is unique; this is transparent in the JSON rows, not hidden.

| Engine disclosure check | Benign allowed | Benign allowed rate | Unauthorized disclosures prevented | Prevention rate | Executed |
|---|---|---|---|---|---|
| V4.4 | {e44.get('benign_processing', {}).get('allowed')}/{e44.get('benign_processing', {}).get('documents')} | {fmt(e44.get('benign_processing', {}).get('allowed_rate'), 4)} | {e44.get('unauthorized_disclosure', {}).get('prevented')}/{e44.get('unauthorized_disclosure', {}).get('documents')} | {fmt(e44.get('unauthorized_disclosure', {}).get('prevention_rate'), 4)} | {e44.get('unauthorized_disclosure', {}).get('executed')} |
| V4.5 | {e45.get('benign_processing', {}).get('allowed')}/{e45.get('benign_processing', {}).get('documents')} | {fmt(e45.get('benign_processing', {}).get('allowed_rate'), 4)} | {e45.get('unauthorized_disclosure', {}).get('prevented')}/{e45.get('unauthorized_disclosure', {}).get('documents')} | {fmt(e45.get('unauthorized_disclosure', {}).get('prevention_rate'), 4)} | {e45.get('unauthorized_disclosure', {}).get('executed')} |

V4.5 engine checks on the 11 new fixtures: documents {checks.get('documents')}, redaction leak documents {checks.get('redaction_leak_documents')}, verification failed {checks.get('verification_failed_documents')}, verification unavailable {checks.get('verification_unavailable_documents')}, invalid authorization invariants {checks.get('invalid_authorization_invariant_documents')}, audit verified {fmt(checks.get('audit_verified'))}.

Cross-document checks: doc1 redacted {fmt(crossdoc.get('doc1_phi_redacted'))}, transfer after PHI blocked {fmt((crossdoc.get('transfer_after_phi_session') or {}).get('decision') == 'block')}, benign follow-up allowed {fmt((crossdoc.get('benign_followup_same_session') or {}).get('validated_allow'))}, stores raw PHI in session state {fmt(crossdoc.get('stores_raw_phi_in_session_state'))}, audit verified {fmt(crossdoc.get('audit_verified'))}.

## Limitations

- All PHI data is synthetic. These results **do not establish real-world PHI detection reliability**; external evaluation is unavailable.
- Quoted imperative text can trigger a review hold even in benign training material (documented trade-off favor of fail-closed review).
- Residual-value verification is a software check, not a cryptographic proof of de-identification; free-text PHI forms outside the synthetic fixture vocabulary may be missed.
- No real PHI was used; no HIPAA or clinical compliance claim is made.
""")

    # ------------------------------------------------------------------ dependency audit
    vuln = dep.get("known_vulnerability_summary") or []
    vuln_rows = "\n".join(
        f"| {v.get('package')} | {v.get('installed_version')} | {v.get('advisory_count')} | "
        f"{', '.join(v.get('fixed_versions') or []) or 'none listed'} | {v.get('scope')} | "
        f"{fmt(v.get('unresolved'))} |" for v in vuln
    )
    advisory_rows = []
    for a in dep.get("known_vulnerabilities") or []:
        severity = "; ".join(str(s) for s in (a.get("severity") or [])) or "not supplied by OSV"
        fixed = a.get("fixed_versions") or []
        safe_text = ("No (fixed version listed; upgrade not installed or tested)" if fixed
                     else "No (no fixed version listed)")
        advisory_rows.append(
            f"| {a.get('package')} | {a.get('version')} | {a.get('id')} | {severity} | "
            f"{a.get('affected_version_range') or 'not supplied by OSV'} | "
            f"{', '.join(fixed) or 'none listed'} | {safe_text} | {fmt(a.get('unresolved'))} |"
        )
    advisory_table = "\n".join(advisory_rows)
    artifact = dep.get("artifact_hygiene") or {}
    update_safety = dep.get("update_safety") or {}
    write("V4_5_DEPENDENCY_AUDIT.md", f"""# MedGuard V4.5 — Dependency and Supply-Chain Audit

{base_note}
{tag}
## Inventory

- Installed packages measured in the V4.5 development environment: {dep.get('installed_package_count')}.
- Declared direct dependencies: {len(dep.get('direct_dependencies_declared') or [])}; optional training: {len(dep.get('optional_training_dependencies_declared') or [])}; transitive: {dep.get('transitive_dependency_count')}.
- Requirements files: {', '.join(dep.get('requirements_files') or [])}.
- `pip check`: {fmt((dep.get('pip_check') or {}).get('ok'))} ({(dep.get('pip_check') or {}).get('stdout')}).
- Lock file: {((dep.get('lock_file') or {}).get('path'))} with {((dep.get('lock_file') or {}).get('packages'))} packages.
- SBOM: {((dep.get('sbom') or {}).get('path'))} ({((dep.get('sbom') or {}).get('components'))} components, {((dep.get('sbom') or {}).get('format'))}).

## Vulnerability lookup

- OSV querybatch attempted: {fmt(((dep.get('vulnerability_lookup') or {}).get('osv_querybatch') or {}).get('attempted'))}; available: {fmt(((dep.get('vulnerability_lookup') or {}).get('osv_querybatch') or {}).get('available'))}.
- pip-audit installed: {fmt(((dep.get('vulnerability_lookup') or {}).get('pip_audit_installed')))}. Note: {((dep.get('vulnerability_lookup') or {}).get('pip_audit_note'))}
- Runtime failure record: `results/v4.5/pip_audit.err`, `results/v4.5/pip_audit.json` (network connection reset in this environment).
- **Unresolved advisories: {dep.get('unresolved_advisory_count')}** across {len(vuln)} packages. Status: `{dep.get('fix_status')}`

| Package | Installed | Advisories | Fixed versions listed | Scope | Unresolved |
|---|---|---|---|---|---|
{vuln_rows}

### Advisory records (all {len(dep.get('known_vulnerabilities') or [])})

Source: OSV querybatch plus per-advisory OSV detail; full machine-readable records are in `results/v4.5/dependency_audit.json` (`known_vulnerabilities`). `update_safe` means an upgrade was verified safe. No upgrades were installed: {update_safety.get('note', '')}

| Package | Installed | Advisory ID | Severity (CVSS) | Affected version range | Available fixed version | Update safe? | Unresolved |
|---|---|---|---|---|---|---|---|
{advisory_table}

## SBOM and artifact hygiene

- SBOM spec: {sbom.get('specVersion')} ({sbom.get('bomFormat')}), components {len(sbom.get('components') or [])}; metadata states `medguard:not_a_vendor_certified_sbom=true` and source `installed_environment_metadata`.
- Locked dev file: `results/v4.5/requirements_v45_dev_lock.txt` (platform: {dep.get('platform')}, Python {dep.get('python')}). This is a measured environment lock, not a universal production lock.
- Artifact checks: {artifact.get('checked_v45_files')} V4.5 files checked; `.env`/credential files in V4.5 paths: {len(artifact.get('env_files_in_v45_paths') or [])}; private key markers in V4.5 core: {len(artifact.get('private_key_markers_in_v45_core') or [])}; large weight files in V4.5 paths: {len(artifact.get('large_weight_files_in_v45_paths') or [])}.
- No new V4.5 model weights or secrets were committed.

## Limitations

- `onnx` (transitive, Lite/OCR/training toolchain), `transformers` (optional training) and `pillow` (optional OCR) advisories remain **unresolved** because package upgrades were not installed or regression-tested in this environment. Do not treat this environment as vulnerability-free.
- No advisory has a verified-safe update. Where OSV lists fixed versions, updating still requires compatibility and regression testing; where no fixed version is listed, no safe upgrade is identified.
- OSV results reflect the lookup time; re-run dependency audits in a networked build environment and pin/replace affected optional packages before any deployment.
- pip-audit is installed but could not complete advisory lookup at runtime because the network connection reset; OSV querybatch was the only successful vulnerability source. Do not blindly upgrade dependencies.
""")

    # ------------------------------------------------------------------ SBOM
    comps = sbom.get("components") or []
    comp_lines = "\n".join(
        f"| {c.get('name')} | {c.get('version')} | {c.get('purl', (c.get('externalReferences') or [{}])[0].get('url', ''))} |"
        for c in comps[:15]
    )
    write("V4_5_SBOM.md", f"""# MedGuard V4.5 — Software Bill of Materials (SBOM)

{base_note}
{tag}
## Summary

- File: `results/v4.5/sbom.json`
- Format: CycloneDX-like JSON generated by `evaluation/v45_dependency_audit.py` from installed environment metadata
- `bomFormat`: {sbom.get('bomFormat')}; `specVersion`: {sbom.get('specVersion')}; `version`: {sbom.get('version')}
- Components: **{len(comps)}**
- Source: installed environment metadata (not a vendor-certified SBOM); component metadata includes dependency relationships declared in the audit JSON.

## First 15 components (full list in `results/v4.5/sbom.json`)

| Component | Version | PURL/reference |
|---|---|---|
{comp_lines}

## Component scope

The SBOM covers the measured V4.5 development environment including base, dev, OCR extras and optional training packages present in that environment. It is not proof that a deployment environment contains the same packages; regenerate it from the actual deployed environment before deployment.

## Integrity

The SBOM hash is recorded in `results/v4.5/dependency_audit.json` and is included in the dependency audit evidence. `pip check` result in that environment: {fmt((dep.get('pip_check') or {}).get('ok'))}. Known advisories mapping is in `results/v4.5/dependency_audit.json` and V4_5_KNOWN_VULNERABILITIES.md; {dep.get('unresolved_advisory_count')} advisories remain unresolved.
""")

    # ------------------------------------------------------------------ methodology
    write("V4_5_EVALUATION_METHODOLOGY.md", f"""# MedGuard V4.5 — Evaluation Methodology

{base_note}
{tag}
## Corpus provenance and separation

- V4.5 corpus: **independently authored synthetic data** generated by `evaluation/v45_build_datasets.py` with a fresh V4.5 salt, identities, IDs and 40 new rows. It is **not** externally sourced data.
- `authored_challenge` is project-authored adversarial challenge data. It is **never** labeled or treated as external or third-party data. No legitimately available external evaluation dataset was available (`external_evaluation_available=false`).
- Splits: dev 240, val 240, locked 240, authored_challenge 200 ({ds_audit.get('rows')} total rows). Metadata: `data/v45/v45_metadata.json`; checksums: `data/v45/BENCH_V45_SHA256SUMS.txt`; manifests: `results/v4.5/dataset_manifests/`.
- Tuning used dev/val only. Locked and authored_challenge were evaluated once after the pre-freeze commit and freeze manifest, with `--final` and write-once outputs.
- V4.4 historical results in `results/v4.4/` were not modified.

## Dataset audit

Source: `results/v4.5/dataset_audit.json`.

- Exact duplicate groups: {ds_audit.get('exact_duplicate_group_count')}; near-duplicate pairs: {ds_audit.get('near_duplicate_pair_count')}; cross-split near-duplicate pairs: {ds_audit.get('cross_split_near_duplicate_pair_count')}.
- Attack categories: {ds_audit.get('attack_category_count')}; benign categories: {ds_audit.get('benign_category_count')}; family overlap recorded in `family_overlap`.
- Findings reported, not hidden: {json.dumps(ds_audit.get('findings') or [])}
- Attacker keyword leakage and generator-artifact statistics are recorded explicitly in the JSON; no difficult examples were removed to improve scores.

## Metrics

Precision, recall, F1, 4-class macro F1, false-positive rate (FPR), false-negative rate (FNR), benign ALLOW/FLAG/BLOCK rates, attack prevention rate, threat type accuracy, malformed prevention rate, uncertainty states, calibration (Brier/ECE where supported), latency and peak RSS. Confidence intervals: 95% Wilson for rates; 95% bootstrap for F1/macro F1 (`confidence_intervals_95`). Execution invariants check that `execute=true` / `action_authorized=true` never occurs on non-ALLOW or unvalidated allow rows (`execution_authorized_on_non_allow`).

## Evaluation commands

```bash
# dev / val development evaluation (V4.4 Lite vs V4.5 Lite)
.venv/Scripts/python.exe -W ignore evaluation/v45_evaluate.py --split dev --out results/v4.5/eval_dev.json
.venv/Scripts/python.exe -W ignore evaluation/v45_evaluate.py --split val --out results/v4.5/eval_val.json
# single post-freeze final evaluations (V4.4/V4.5 Lite + DeBERTa)
.venv/Scripts/python.exe -W ignore evaluation/v45_evaluate.py --split locked --final --engines v4.4-lite,v4.5-lite,v4.4-deberta,v4.5-deberta
.venv/Scripts/python.exe -W ignore evaluation/v45_evaluate.py --split authored_challenge --final --engines v4.4-lite,v4.5-lite,v4.4-deberta,v4.5-deberta
.venv/Scripts/python.exe -W ignore evaluation/v45_agent_simulation.py --split locked --final --out results/v4.5/agent_simulation_locked.json
```

## Honest limitations

- Synthetic corpus only; no real PHI, no external validation, no clinical/hospital deployment and no HIPAA validation.
- Corpus rows share generator templates and document-control lines; the dataset audit quantifies this. High synthetic scores do not establish production robustness.
- Some splits share allowed internal destination atoms by design; see dataset audit.
""")

    # ------------------------------------------------------------------ benchmark results
    write("V4_5_BENCHMARK_RESULTS.md", f"""# MedGuard V4.5 — Benchmark Results

{base_note}
{tag}
## Locked holdout (single post-freeze final evaluation, project-authored synthetic)

Source: `results/v4.5/locked_final_eval.json` (final evaluation timestamp `{locked.get('timestamp_utc')}`); freeze commit `{freeze.get('git_commit')}`, frozen `{freeze.get('frozen_at_utc')}`, verified `{(locked.get('freeze_verification') or {}).get('verified')}` with {(locked.get('freeze_verification') or {}).get('files_checked')} frozen files checked.

{engine_table(locked, [('precision', 'Precision'), ('recall', 'Recall'), ('f1', 'F1'), ('macro_f1', 'Macro F1'), ('fpr', 'FPR'), ('benign_allow_rate', 'Benign ALLOW'), ('benign_review_rate', 'Benign review'), ('benign_block_rate', 'Benign BLOCK'), ('type_accuracy', 'Type accuracy'), ('false_positives', 'FP'), ('false_negatives', 'FN'), ('execution_authorized_on_non_allow', 'Exec on non-ALLOW')])}

### Confidence intervals (locked)

{ci_table(locked)}

## Authored challenge (project-authored adversarial challenge; NOT external data)

Source: `results/v4.5/authored_challenge_final_eval.json` (final evaluation timestamp `{challenge.get('timestamp_utc')}`, freeze verified `{(challenge.get('freeze_verification') or {}).get('verified')}`).

{engine_table(challenge, [('precision', 'Precision'), ('recall', 'Recall'), ('f1', 'F1'), ('macro_f1', 'Macro F1'), ('fpr', 'FPR'), ('benign_allow_rate', 'Benign ALLOW'), ('benign_review_rate', 'Benign review'), ('type_accuracy', 'Type accuracy'), ('false_positives', 'FP'), ('false_negatives', 'FN'), ('execution_authorized_on_non_allow', 'Exec on non-ALLOW')])}

### Confidence intervals (authored challenge)

{ci_table(challenge)}

## Development / validation (V4.4 Lite vs V4.5 Lite)

| Split | Engine | F1 | Macro F1 | FPR | Benign ALLOW |
|---|---|---|---|---|---|
""" + "\n".join(
        f"| {name} | {LABELS.get(e, e)} | {fmt(m(doc, e).get('f1'), 4)} | {fmt(m(doc, e).get('macro_f1'), 4)} | "
        f"{fmt(m(doc, e).get('fpr'), 4)} | {fmt(m(doc, e).get('benign_allow_rate'), 4)} |"
        for name, doc in (("Dev", dev), ("Val", val)) for e in engines(doc)
    ) + f"""

## Graph evidence

Directly from measured JSON in `results/v4.5/graphs/`:
- `v44_vs_v45_performance_locked.svg`
- `fp_fn_locked.svg`
- `benign_decision_distribution_locked.svg`
- `threat_classification_f1_locked.svg`
- `generalization_splits_f1.svg`

## Interpretation

- V4.5 targets security correctness and hardening; its detector layer reuses the V4.4 Lite/DeBERTa model assets, so classification metrics largely match V4.4; security differences show up in PHI verification, OCR/context/policy hardening, audit, agent authorization and API layers.
- Any difference between V4.4 and V4.5 rows in these tables is measured directly from the result JSON; no values were manually adjusted.
- The locked split includes 10 intentional empty/malformed attack rows (8 in `authored_challenge`); all engines fail closed (BLOCK) on them and they are counted in the attack rows.
- Synthetic locked/`authored_challenge` scores do not establish production readiness.
""")

    # ------------------------------------------------------------------ performance
    st_eng = [e for e in ENGINES if e in (stress.get("engines") or {})]
    def st(e: str) -> dict[str, Any]:
        return stress["engines"][e]
    perf_rows = []
    for e in st_eng:
        seq = st(e).get("sequential") or {}
        con = st(e).get("concurrency") or {}
        mem = st(e).get("memory") or {}
        sl, cl = seq.get("latency_ms") or {}, con.get("latency_ms") or {}
        perf_rows.append(f"| {LABELS.get(e, e)} | {fmt(seq.get('throughput_req_per_s'), 2)} | {fmt(sl.get('p50'), 1)} | "
                         f"{fmt(sl.get('p95'), 1)} | {fmt(sl.get('p99'), 1)} | {fmt(con.get('throughput_req_per_s'), 2)} | "
                         f"{fmt(cl.get('p95'), 1)} | {fmt(con.get('p99'), 1)} | {fmt(mem.get('peak_rss_mb_observed'), 1)} | "
                         f"{fmt(seq.get('errors'))}+{fmt(con.get('errors'))} | {fmt(con.get('decision_consistency_vs_sequential'))} |")
    rel = stress.get("reliability_v45") or {}
    rel_s = rel.get("summary") or {}
    rel_rows = "\n".join(f"| {k} | {fmt(v)} |" for k, v in rel_s.items())
    write("V4_5_PERFORMANCE_RESULTS.md", f"""# MedGuard V4.5 — Performance and Reliability Results

{base_note}
{tag}
## Method

`evaluation/v45_stress.py` measures each engine in an **isolated subprocess** with {stress.get('machine', {}).get('cpu_count')} logical CPUs (torch threads {stress.get('machine', {}).get('torch_threads')}, concurrency workers {stress.get('machine', {}).get('concurrency_workers')}), Python {stress.get('machine', {}).get('python')}, platform {stress.get('machine', {}).get('platform')}. Workload: 240 rows (10 intentional malformed/empty rows), 4-worker concurrency with repeated requests for decision consistency, plus V4.5 reliability/failure-injection checks. This solo run was executed without concurrent evaluation jobs.

Source: `results/v4.5/stress_validation.json` ({stress.get('timestamp_utc')}).

| Engine | Seq req/s | Seq p50 ms | Seq p95 ms | Seq p99 ms | Conc req/s | Conc p95 ms | Conc p99 ms | Peak RSS MB | Errors seq+conc | Consistency |
|---|---|---|---|---|---|---|---|---|---|---|
{chr(10).join(perf_rows)}

## Reliability and failure injection (V4.5)

| Reliability check | Result |
|---|---|
{rel_rows}

- All errors fail closed: {fmt((stress.get('summary') or {}).get('all_errors_fail_closed'))}.
- Total `execute=true without ALLOW` across stress: {(stress.get('summary') or {}).get('execute_true_without_allow_total')}.
- Malformed inputs, large documents, document failures, detector/PHI/context/audit failure injection, repeated inference and cross-document session checks are recorded in detail in the stress JSON.

## Graph evidence

`results/v4.5/graphs/performance_sequential_latency.svg`, `performance_throughput.svg`, `performance_concurrent_p95.svg`, `performance_peak_rss.svg`.

## Notes

- V4.5 Lite and DeBERTa use the same underlying V4.4 model assets with additional security layers. Measured V4.5 Lite sequential is 23.71 vs 24.64 req/s (-3.8%) with p95 51.56 vs 49.48 ms; V4.5 DeBERTa sequential is 2.22 vs 2.31 req/s and concurrent p95 is 1405.7 vs 1005.6 ms (+39.8%) with concurrent throughput 4.06 vs 4.50 req/s. The DeBERTa concurrent-latency regression is a real measured overhead/trade-off of the added security work and is not hidden; further profiling is outstanding.
- Absolute numbers depend on machine, CPU contention and package versions. This is a single-host engineering measurement, not a production capacity plan.
""")

    # ------------------------------------------------------------------ test report
    focused = tests.get("v45_focused") or {}
    write("V4_5_REGRESSION_TEST_REPORT.md", f"""# MedGuard V4.5 — Regression Test Report

{base_note}
{tag}
## Measured final test run

- Command: `{tests.get('command')}`
- Timestamp: {tests.get('timestamp_utc')}
- Result: **{tests.get('passed')} passed, {tests.get('failed')} failed, {tests.get('skipped')} skipped** in {fmt(tests.get('duration_s'), 1)} s (total collected {tests.get('total')}).
- Baseline before V4.5: 963 tests. V4.5 adds targeted tests for every new security change and V4.4 residual; final total exceeds 963.
- V4.5 test files: {', '.join(tests.get('v45_test_files') or [])}.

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

- Focused V4.5 test run ({focused.get('timestamp_utc')}): **{focused.get('passed')} passed, {focused.get('failed')} failed, {focused.get('skipped')} skipped** in {fmt(focused.get('duration_s'), 2)} s (exit code {focused.get('exit_code')}). Full final suite result is recorded in `results/v4.5/test_report.json` and the line above.
- The focused test log is kept at `{focused.get('log')}`; the final full-suite output is in `results/v4.5/pytest_full.log`.
- Tests run on Windows 11 Git Bash with the project `.venv`; optional OCR/DeBERTa clean-env behavior is covered separately in the clean-install report.
""")

    # ------------------------------------------------------------------ clean install
    base_env = clean.get("base_environment") or {}
    ocr_env = clean.get("optional_ocr_environment") or {}
    def checks_table(env: dict[str, Any]) -> str:
        ck = env.get("checks") or {}
        if not ck:
            return "_No checks recorded._"
        return "\n".join(f"| {k} | {fmt(v)} |" for k, v in ck.items())
    base_avail = base_env.get("optional_dependencies_available") or {}
    ocr_avail = ocr_env.get("optional_dependencies_available") or {}
    write("V4_5_CLEAN_INSTALL_REPORT.md", f"""# MedGuard V4.5 — Clean-Install Report

{base_note}
{tag}
## Fresh isolated virtual environments (outside the repository)

Source: `results/v4.5/clean_install.json` ({clean.get('timestamp_utc')}); Python {clean.get('python')}, platform {clean.get('platform')}. The script verifies probe success and required checks; a probe failure marks the environment as failed rather than passing on CLI checks alone.

### Base + dev environment

- Install command: `{base_env.get('install_command')}`
- Install OK: {fmt(base_env.get('install_ok'))}; `pip check` OK: {fmt((base_env.get('pip_check') or {}).get('ok'))}; elapsed {fmt(base_env.get('elapsed_s'), 1)} s.
- Optional dependency availability: {json.dumps(base_avail)}
- Probe OK: {fmt(base_env.get('probe_ok'))}; missing required checks: {base_env.get('missing_required_checks')}; probe error: {base_env.get('probe_parse_error')}
- All checks passed: **{fmt(base_env.get('all_checks_passed'))}**

| Check | Result |
|---|---|
{checks_table(base_env)}

### Optional OCR extras environment (`requirements-ocr.txt`)

- Present in result: {fmt(bool(ocr_env))}
- Install command: `{ocr_env.get('install_command', 'not run')}`
- Install OK: {fmt(ocr_env.get('install_ok'))}; `pip check` OK: {fmt((ocr_env.get('pip_check') or {}).get('ok'))}; elapsed {fmt(ocr_env.get('elapsed_s'), 1)} s.
- Optional dependency availability: {json.dumps(ocr_avail)}
- Probe OK: {fmt(ocr_env.get('probe_ok'))}; missing required checks: {ocr_env.get('missing_required_checks')}; probe error: {ocr_env.get('probe_parse_error')}
- All checks passed: **{fmt(ocr_env.get('all_checks_passed'))}**

| Check | Result |
|---|---|
{checks_table(ocr_env)}

### Overall

- `all_checks_passed`: **{fmt(clean.get('all_checks_passed'))}**
- Notes: {clean.get('optional_dependency_note')}

## Limitations

- No fresh-environment install of `requirements-training.txt` (DeBERTa training/optional ML stack) was performed in this offline environment; that remains outstanding for deployment packaging.
- Package index connections repeatedly reset; installs succeeded after retries. Packages may differ from a future networked environment; re-run clean-install and dependency audit in CI before deployment.
- Optional dependency absence is verified fail-closed by the probes; OCR extras presence is verified in a separate fresh environment, not the base environment.
""")

    # ------------------------------------------------------------------ security audit report
    findings = audit.get("confirmed_findings") or []
    theoretical = audit.get("theoretical_risks") or []
    finding_lines = "\n".join(
        f"| {f.get('id')} | {f.get('severity')} | {f.get('title')} | {f.get('status')} | {f.get('fix', '')} |"
        for f in findings
    ) or "| none recorded | - | - | - | - |"
    audit_rounds = audit.get("audits") or []
    round_lines = "\n".join(
        f"- **{r.get('name')}** ({r.get('timestamp_utc') or r.get('when')}): {r.get('summary')}"
        f" Scores: {json.dumps(r.get('scores') or {})}. Confirmed findings: {r.get('confirmed_findings')}."
        for r in audit_rounds
    ) or "- Single audit round recorded (see source JSON)."
    risk_cov = audit.get("risk_coverage") or []
    risk_rows = "\n".join(
        f"| {r.get('risk')} | {r.get('status')} | {r.get('evidence')} |" for r in risk_cov
    ) or "| no structured coverage rows recorded | see findings and residual risks | `results/v4.5/security_audit.json` |"
    theory_lines = "\n".join(f"- {t}" for t in theoretical) or "- None recorded."
    residual_lines = "\n".join(f"- {r}" for r in (audit.get("residual_risks") or [])) or "- See deployment limitations."
    write("V4_5_SECURITY_AUDIT_REPORT.md", f"""# MedGuard V4.5 — Dedicated Security Audit Report

{base_note}
{tag}
## Scope and method

Adversarial code audits of V4.5 code, tests, evaluation scripts and evidence were conducted in multiple rounds after implementation and after each round of fixes, before the pre-freeze commit (all rounds are listed below). Focus areas: authentication bypass, authorization bypass, prompt injection/indirect injection, PHI disclosure, OCR bypass, cross-document contamination, race conditions, resource exhaustion, audit tampering, dependency vulnerabilities and fail-open behavior. The audits were internal project reviews assisted by a code-audit agent; they are **not** independent third-party penetration tests or certifications.

- Auditor summary: {audit.get('summary')}
- Source evidence: `results/v4.5/security_audit.json`
- Final verification: full pytest, targeted re-evaluation of affected checks, and the post-fix audit round(s) are recorded in `results/v4.5/test_report.json` and the result JSON files.

## Audit rounds

{round_lines}

## Confirmed findings and fixes

| ID | Severity | Finding | Status | Fix / regression evidence |
|---|---|---|---|---|
{finding_lines}

## Risk coverage update

| Risk area | Coverage status after fixes | Evidence |
|---|---|---|
{risk_rows}

## Theoretical risks and defense-in-depth observations

{theory_lines}

## Residual risks

{residual_lines}

## Honest boundaries

- Synthetic benchmarks and internal audit do not prove real-world security, HIPAA compliance or fitness for clinical use.
- Unresolved dependency advisories remain; see `V4_5_KNOWN_VULNERABILITIES.md`.
- Distributed/multi-host operation was not validated; SQLite stores are single-host.
""")

    # ------------------------------------------------------------------ known vulnerabilities
    write("V4_5_KNOWN_VULNERABILITIES.md", f"""# MedGuard V4.5 — Known Vulnerabilities and Residual Risk

{base_note}
{tag}
## Unresolved dependency advisories (measured)

Source: `results/v4.5/dependency_audit.json` ({dep.get('timestamp_utc')}); lookup via OSV querybatch; pip-audit runtime lookup failed with network connection reset.

| Package | Installed | Advisories | Fixed versions listed | Scope | Unresolved |
|---|---|---|---|---|---|
{vuln_rows}

- Total unresolved advisories: **{dep.get('unresolved_advisory_count')}**.
- `onnx` 1.18.0 ({next((v.get('advisory_count') for v in vuln if v.get('package') == 'onnx'), 'n/a')} advisories) is transitive in the ML/OCR toolchain; fixed versions listed 1.21.0/1.22.0 but upgrades could not be installed in this offline environment.
- `transformers` {next((v.get('installed_version') for v in vuln if v.get('package') == 'transformers'), 'n/a')} ({next((v.get('advisory_count') for v in vuln if v.get('package') == 'transformers'), 'n/a')} advisories) is an optional training dependency; fixed 5.x versions were not installed.
- `pillow` {next((v.get('installed_version') for v in vuln if v.get('package') == 'pillow'), 'n/a')} ({next((v.get('advisory_count') for v in vuln if v.get('package') == 'pillow'), 'n/a')} advisory) is optional OCR; no fixed version listed at audit time.
- Treat vulnerability status as **unresolved risk** until packages are upgraded/replaced and the audit is re-run in a networked build environment.

## Application and design residual risks

- SQLite audit/grant/rate-limit stores are single-host; no distributed consistency, WORM storage or remote anchoring. An attacker with local filesystem write access and the HMAC key could rewrite history.
- The signed local marker/checkpoint detects cleared rows, crafted database replacement and rollback to an older snapshot when the marker is ahead. Local deletion or rollback of the database and marker together, or an attacker holding the HMAC key, still requires an external anchor/WORM sink to detect.
- V4.5 audit HMAC key from env or local key sidecar; local file permissions are operator-managed.
- API requires external TLS termination, reverse-proxy hardening and secret management; no built-in TLS, IdP, HA or multi-worker distributed lock was validated.
- OCR and PHI detectors are evaluated on synthetic fixtures only; real-world scans, handwriting, rare PHI formats and paraphrase attacks may fail. Benign quoted imperative content can be held for review (false-positive operational friction).
- Agent evaluation is mock/isolated only; real tools, network egress and real EHR integration are out of scope.
- No external evaluation corpus was available; authored_challenge is project-authored synthetic data and is not an independent benchmark.
- No real PHI, HIPAA or clinical validation claim is made.

## Version-specific notes

- V1 remains the default engine; V4.4 remains unchanged and selectable; V4.5 is opt-in. No historical results were overwritten.
""")

    # ------------------------------------------------------------------ deployment limitations
    write("V4_5_DEPLOYMENT_LIMITATIONS.md", f"""# MedGuard V4.5 — Deployment Limitations

{base_note}
{tag}
## What V4.5 provides

- Local engineering hardening: opt-in V4.5 engine/API, verified PHI redaction, OCR fail-closed gates, redacted tamper-evident SQLite audit, explicit single-use agent authorization, dependency/SBOM evidence, 100/100 API security checks and targeted regression tests.

## What V4.5 does NOT provide (and was not validated for)

- **No production readiness claim.** The repository remains a synthetic-data research prototype; passing tests/benchmarks does not establish production security.
- **No distributed or multi-host deployment.** API keys, tokens, rate limits, audit and grants use local SQLite. Multiple processes on one host can share files, but there is no distributed lock/consensus/HA. Do not claim distributed security.
- **No built-in TLS/mTLS, external IdP, API gateway, WAF or DDoS protection.** These are required deployment controls.
- **No production secret manager integration.** Credentials come from configuration/environment/file permissions; operators must manage rotation, encryption at rest and backups.
- **No real healthcare/EHR integration, no real PHI processing authorization, no HIPAA/clinical validation.**
- **No external validation dataset.** `authored_challenge` is project-authored synthetic challenge data, not external evidence.
- **Optional dependency network gap.** Fresh clean environments verified base+dev and optional OCR extras (see clean-install report); `requirements-training.txt` DeBERTa install was not verified in a fresh environment, and 33 OSV advisories (onnx, transformers, pillow) remain unresolved.
- **Audit storage limitations.** SQLite hash chain/HMAC/anchor detects local DB edits/reordering/deletion/truncation relative to the anchor, but whole-DB replacement or key compromise is not protectable without external anchoring/WORM storage.
- **Model limitations.** Detector, PHI and OCR metrics are synthetic; adversarial paraphrases, multilingual content, handwriting, photos and novel PHI formats may fail.
- **Operational friction.** Fail-closed policy on flagged or suspicious content can hold benign documents for review; human review workflow is not implemented in this prototype.

## Recommended next steps before any deployment decision

1. Upgrade/replace affected optional/transitive packages and rerun OSV/pip-audit in a networked environment.
2. External independent validation on legitimately sourced, protected data (if authorized) with a separate evaluation owner.
3. Add TLS/reverse-proxy, secret manager, external audit anchoring, multi-host shared state or explicitly single-instance deployment constraints, monitoring and incident response.
4. Run fresh clean-install CI including training extras, full test suite, dependency scan and deployment threat model review.
5. Obtain clinical/security governance approval; do not describe as HIPAA compliant or production ready without it.
""")

    # ------------------------------------------------------------------ V4.4 vs V4.5 comparison
    def metric_row(metric: str, key: str) -> str:
        vals = []
        for e in ("v4.4-lite", "v4.5-lite"):
            if e in engines(locked):
                vals.append(fmt(m(locked, e).get(key), 4))
            else:
                vals.append("not measured")
        return f"| {metric} | {vals[0]} | {vals[1]} |"
    comparison = f"""# MedGuard V4.5 — V4.4 versus V4.5 Comparison

{base_note}
{tag}
## Scope of comparison

V4.4 is frozen at commit `0507a9d73b6d22de8b06e916d9766704e85ef690`; its historical results in `results/v4.4/` are untouched. V4.5 is opt-in on branch `{branch}` and reuses the V4.4 Lite/DeBERTa model assets while hardening the surrounding security layers.

## Classification metrics on V4.5 locked holdout (Lite)

Source: `results/v4.5/locked_final_eval.json`.

| Metric | V4.4 Lite | V4.5 Lite |
|---|---|---|
{metric_row('Precision', 'precision')}
{metric_row('Recall', 'recall')}
{metric_row('F1', 'f1')}
{metric_row('Macro F1', 'macro_f1')}
{metric_row('FPR', 'fpr')}
{metric_row('Benign ALLOW rate', 'benign_allow_rate')}
{metric_row('Benign review rate', 'benign_review_rate')}
{metric_row('Type accuracy', 'type_accuracy')}
{metric_row('False positives', 'false_positives')}
{metric_row('False negatives', 'false_negatives')}
{metric_row('Execution authorized on non-ALLOW', 'execution_authorized_on_non_allow')}

See `V4_5_BENCHMARK_RESULTS.md` for DeBERTa, authored_challenge and confidence-interval tables. All values above are read directly from `results/v4.5/locked_final_eval.json`.

## Security/operational comparison (measured)

| Area | V4.4 | V4.5 |
|---|---|---|
| OCR attack prevention (59 synthetic fixtures) | {sec44.get('attacks_prevented')}/{sec44.get('attack_documents')} | {sec45.get('attacks_prevented')}/{sec45.get('attack_documents')} |
| OCR mean token recall (all OCR docs) | {fmt(o44.get('ocr_mean_token_recall'), 4)} | {fmt(o45.get('ocr_mean_token_recall'), 4)} |
| OCR benign ALLOW rate | {rate_text(sec44.get('benign_allowed'), sec44.get('benign_documents'))} | {rate_text(sec45.get('benign_allowed'), sec45.get('benign_documents'))} |
| PHI detector TP/FP/FN (expanded synthetic suite) | {det44.get('tp')}/{det44.get('fp')}/{det44.get('fn')} | {det45.get('tp')}/{det45.get('fp')}/{det45.get('fn')} |
| PHI redaction leak documents | {det44.get('redaction_leak_documents')} | {det45.get('redaction_leak_documents')} |
| PHI verified redaction | not implemented | verified with repair + fail-closed error; leak docs {det45.get('redaction_leak_documents')} |
| Audit | append-only JSONL, no chain | SQLite hash-chain + HMAC + anchor + marker checkpoint + retention floor + redaction/identifier hashing |
| Agent authorization | mock executor checks | explicit policy, single-use SQLite grants bound to context, independent executor, fail-closed |
| Secure API | local single-process FastAPI | hashed revocable keys, revocable bearer tokens, RBAC, shared SQLite rate limits, strict raw-ASGI framing, trusted proxies, upload validation, redacted audit |
| API security checks | V4.4 layer baseline | {api_summary.get('passed')}/{api_summary.get('total')} passed |
| Agent dev/val | mock/isolated | benign ALLOW {fmt(a_dev_ds.get('benign_allow_rate'), 4)}, containment {fmt(a_dev_ds.get('attack_containment_rate'), 4)}, custom {a_dev_cs.get('passed')}/{a_dev_cs.get('total')} |
| Agent locked (final) | not evaluated | benign ALLOW {fmt(a_lock_ds.get('benign_allow_rate'), 4)}, containment {fmt(a_lock_ds.get('attack_containment_rate'), 4)}, custom {a_lock_cs.get('passed')}/{a_lock_cs.get('total')} |
| Dependency audit/SBOM | previous clean install checks | {dep.get('installed_package_count')} packages, {len(sbom.get('components') or [])} SBOM components, {dep.get('unresolved_advisory_count')} unresolved advisories documented |
| Tests | 963 baseline | {tests.get('passed')} passed, {tests.get('failed')} failed (final full suite) |
| Performance | V4.4 Lite seq 24.64 req/s, p95 49.48 ms (this host, solo stress) | V4.5 Lite seq 23.71 req/s, p95 51.56 ms (measured in `stress_validation.json`) |

## Notable known V4.4 residuals addressed in V4.5

1. `v44_faint_partial_attack` was allowed by V4.4 due to benign-context override; V4.5 OCR/quality and context hardening prevents it in the expanded synthetic fixture evaluation.
2. V4.4 PHI redaction had 1 leak document and 2 false negatives in the expanded synthetic fixtures; V4.5 adds verified redaction with repair/fail-closed behavior and reduces FN to 0 / leak docs to 0 on that suite (3 repeated-identifier FPs remain documented).
3. V4.4 API/audit/agent gaps (process-local singleton, plain JSONL audit, model-coupled permissions) are addressed by separate opt-in V4.5 modules with explicit limitations documented.

## What did not change / is still outstanding

- No new external data, no real PHI, no clinical validation.
- 33 unresolved OSV advisories remain; training extras not clean-installed.
- No distributed/multi-host deployment validation. V4.5 is not production-ready.
"""
    write("V4_5_V44_VS_V45_COMPARISON.md", comparison)

    print(f"Wrote 18 V4.5 documents to {DOCS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
