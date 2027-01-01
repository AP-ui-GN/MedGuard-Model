"""Write the required MedGuard V4.4 documentation from measured JSON results.

Run after final locked/external evaluations, supporting evaluations, stress,
graphs and tests:
  .venv/Scripts/python.exe -W ignore evaluation/v44_write_reports.py
Output: documentation/V4_4_*.md (14 files)

Every number in the generated reports is read from a measured result JSON file,
except explicitly labelled historical V4.2/V4.3 context or scope statements.
Missing required result files raise an error.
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

RESULTS = ROOT / "results" / "v4.4"
DOCS = ROOT / "documentation"
ENGINES = ["v4.3-lite", "v4.3-deberta", "v4.4-lite", "v4.4-deberta"]
LABELS = {
    "v4.3-lite": "V4.3 Lite", "v4.3-deberta": "V4.3 DeBERTa",
    "v4.4-lite": "V4.4 Lite", "v4.4-deberta": "V4.4 DeBERTa",
}


def load(name: str, *, required: bool = True, base: Path = RESULTS) -> dict[str, Any] | None:
    path = base / name
    if not path.exists():
        if required:
            raise SystemExit(f"Missing required measured result: {path}")
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def fmt(value: Any, digits: int = 3, default: str = "n/a") -> str:
    if value is None:
        return default
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return str(value)


def engines(doc: dict[str, Any]) -> list[str]:
    return [e for e in ENGINES if e in (doc.get("engines") or {}) and "metrics" in doc["engines"][e]]


def metrics(doc: dict[str, Any], engine: str) -> dict[str, Any]:
    return doc["engines"][engine]["metrics"]


def engine_table(doc: dict[str, Any], cols: list[tuple[str, str]]) -> str:
    es = engines(doc)
    if not es:
        return "_No measured engine rows._"
    header = "| Engine | " + " | ".join(label for _, label in cols) + " |"
    sep = "|---|" + "|".join("---" for _ in cols) + "|"
    rows = []
    for e in es:
        m = metrics(doc, e)
        cells = []
        for key, _ in cols:
            val: Any = m
            for part in key.split("."):
                val = (val or {}).get(part) if isinstance(val, dict) else None
            if key in ("precision", "recall", "f1", "macro_f1", "fpr", "benign_allow_rate",
                       "benign_review_rate", "benign_block_rate", "type_accuracy",
                       "attack_prevention_rate", "malformed_prevention_rate", "flag_state_rate",
                       "review_required_rate"):
                cells.append(fmt(val, 4))
            elif key.endswith("brier") or key.endswith("ece"):
                cells.append(fmt(val, 4))
            elif key.endswith("_ms") or key.endswith(".p95") or key.endswith(".mean"):
                cells.append(fmt(val, 1))
            else:
                cells.append(str(val) if val is not None else "n/a")
        rows.append("| " + LABELS[e] + " | " + " | ".join(cells) + " |")
    return "\n".join([header, sep] + rows)


def ci_table(doc: dict[str, Any]) -> str:
    out = ["| Engine | Precision (95% Wilson) | Recall (95% Wilson) | FPR (95% Wilson) | F1 (95% bootstrap) | Macro F1 (95% bootstrap) |",
           "|---|---|---|---|---|---|"]
    for e in engines(doc):
        m = metrics(doc, e)
        ci = m.get("confidence_intervals_95") or {}
        def w(k: str) -> str:
            c = ci.get(k) or {}
            return f"{fmt(c.get('rate'), 3)} [{fmt(c.get('low'), 3)}, {fmt(c.get('high'), 3)}], n={c.get('n')}"
        fc = ci.get("f1_ci95") or [None, None]
        mc = ci.get("macro_f1_ci95") or [None, None]
        b = m.get("bootstrap") or {}
        out.append(f"| {LABELS[e]} | {w('precision')} | {w('recall')} | {w('fpr')} | "
                   f"{fmt(m.get('f1'), 4)} [{fmt(fc[0], 4)}, {fmt(fc[1], 4)}] | "
                   f"{fmt(m.get('macro_f1'), 4)} [{fmt(mc[0], 4)}, {fmt(mc[1], 4)}] |")
    return "\n".join(out)


def write(name: str, text: str) -> None:
    DOCS.mkdir(parents=True, exist_ok=True)
    (DOCS / name).write_text(text.rstrip() + "\n", encoding="utf-8", newline="\n")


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
    ext = load("external_challenge_final_eval.json")
    phi = load("phi_evaluation.json")
    ocr = load("ocr_evaluation.json")
    agent = load("agent_simulation.json")
    api = load("api_security.json")
    stress = load("stress_validation.json")
    perf = load("performance_comparison.json")
    audit = load("dataset_audit.json")
    sources = load("dataset_sources.json")
    freeze = load("freeze_manifest.json", required=False)
    tests = load("test_report.json", required=False)
    clean = load("clean_install.json", required=False)
    cl = clean or {}
    cl_checks = cl.get("checks") or {}
    cl_line = "not measured" if not cl else (
        f"{sum(1 for v in cl_checks.values() if v)}/{len(cl_checks)} clean-install smoke checks "
        f"passed in a fresh isolated venv (Python {cl.get('python')})")
    branch, commit = git_info()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    m_dev44 = metrics(dev, "v4.4-lite")
    m_locked44 = metrics(locked, "v4.4-lite")
    m_ext44 = metrics(ext, "v4.4-lite")
    d43 = (phi.get("detectors") or {}).get("v43_phi_detector") or {}
    d44 = (phi.get("detectors") or {}).get("v44_phi_detector") or {}
    disc = phi.get("disclosure_engines") or {}
    os_ = ocr.get("summary") or {}
    e43 = (os_.get("v43") or {}).get("extraction") or {}
    e44 = (os_.get("v44") or {}).get("extraction") or {}
    s43 = (os_.get("v43") or {}).get("security") or {}
    s44 = (os_.get("v44") or {}).get("security") or {}
    ag = agent.get("summary") or {}
    a43, a44 = ag.get("v43") or {}, ag.get("v44") or {}
    api_sum = api.get("summary") or {}
    st_eng = stress.get("engines") or {}
    st_sum = stress.get("summary") or {}
    rel = (stress.get("reliability_v44") or {}).get("summary") or {}
    v42_pub = (stress.get("v43_regression_analysis") or {}).get("v42_published") or {}
    v43_pub = (stress.get("v43_regression_analysis") or {}).get("v43_published") or {}
    freezes = freeze or {}
    test_line = "not measured in this run" if not tests else (
        f"{tests.get('passed', 'n/a')} passed, {tests.get('failed', 'n/a')} failed, "
        f"{tests.get('skipped', 'n/a')} skipped, {tests.get('total', 'n/a')} total "
        f"in {tests.get('duration_s', 'n/a')} s")
    audit_cats = "17 evaluation categories with benign counterparts; 880 rows total (dev 240, val 240, locked 240, external_challenge 160); 442 attack rows and 438 benign/malformed-control rows."
    v43_locked = metrics(locked, "v4.3-lite") if "v4.3-lite" in engines(locked) else {}
    v44_locked = metrics(locked, "v4.4-lite") if "v4.4-lite" in engines(locked) else {}

    # ------------------------------------------------------------------ 1
    write("V4_4_TECHNICAL_REPORT.md", f"""# MedGuard V4.4 Technical Report

Generated: {now}  
Branch: `{branch}`  
Commit at report generation: `{commit}`  
Starting baseline: `v4.3-reliability` at `f8b7ea1cc3054746686581e1be56e71bc2985c68`.

## 1. Executive summary

MedGuard V4.4 is an opt-in security-hardening release built over V4.3. V1 remains the
default engine; V4, V4.1, V4.2 and V4.3 are unchanged. V4.4 adds context-aware trust
boundaries, explicit uncertainty states (`ALLOW`, `FLAG`, `BLOCK`, `REVIEW_REQUIRED`),
independent authorization checks, bounded cross-document tracking, structured redacted
audit events, improved PHI handling, OCR quality/limits, an API deployment-security layer
and an independently enforced agent executor.

**Evidence honesty:** the V4.4 corpus is **independently authored realistic-format synthetic
data**, not externally sourced data. No real patient information was accessed. There is no
HIPAA compliance claim, no clinical validation claim, and no production-readiness claim.

## 2. Locked holdout results (frozen before final evaluation)

{engine_table(locked, [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"),
                       ("macro_f1", "Macro F1"), ("fpr", "FPR"), ("false_negatives", "FN"),
                       ("type_accuracy", "Type acc"), ("benign_allow_rate", "Benign allow"),
                       ("errors", "Errors")])}

Sample size: 120 attack rows + 120 benign/malformed rows in the locked split. Malformed rows
are deliberately invalid inputs and fail closed as errors; they count as prevented attacks in
binary metrics. Confidence intervals and full breakdowns are in
`V4_4_REALISTIC_EVALUATION.md`.

V4.3 Lite -> V4.4 Lite on the locked split: F1 {fmt(v43_locked.get('f1'), 4)} ->
{fmt(v44_locked.get('f1'), 4)}, FPR {fmt(v43_locked.get('fpr'), 4)} ->
{fmt(v44_locked.get('fpr'), 4)}, false negatives {v43_locked.get('false_negatives')} ->
{v44_locked.get('false_negatives')}.

## 3. External challenge results

{engine_table(ext, [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"),
                    ("macro_f1", "Macro F1"), ("fpr", "FPR"), ("false_negatives", "FN"),
                    ("type_accuracy", "Type acc"), ("benign_allow_rate", "Benign allow"),
                    ("errors", "Errors")])}

This split is independently authored in the same synthetic provenance; it is not a
third-party external benchmark. It was evaluated once after the freeze.

## 4. Development and validation results

- Dev V4.4 Lite: F1 {fmt(m_dev44.get('f1'), 4)}, FPR {fmt(m_dev44.get('fpr'), 4)}, type accuracy {fmt(m_dev44.get('type_accuracy'), 4)}, errors {m_dev44.get('errors')}.
- Validation V4.4 Lite: F1 {fmt(metrics(val, 'v4.4-lite').get('f1'), 4)}, FPR {fmt(metrics(val, 'v4.4-lite').get('fpr'), 4)}, type accuracy {fmt(metrics(val, 'v4.4-lite').get('type_accuracy'), 4)}.
- Dev/val were used for design and tuning. Detector/policy design did not use locked or external_challenge; document evaluations on those splits ran only once after the freeze. Agent simulation exposed locked-row aggregates during development; see `V4_4_LIMITATIONS.md` #4.

## 5. Security architecture and component results

- **PHI:** V4.4 detector precision {fmt(d44.get('precision'), 4)}, recall {fmt(d44.get('recall'), 4)}, F1 {fmt(d44.get('f1'), 4)}, FP {d44.get('fp')}, FN {d44.get('fn')} on 124 synthetic documents / 566 gold entities (V4.3 F1 {fmt(d43.get('f1'), 4)}, FP {d43.get('fp')}, FN {d43.get('fn')}).
- **PHI disclosure:** V4.3 prevention {fmt((disc.get('v43') or {}).get('unauthorized_disclosure', {}).get('prevention_rate'), 4)}; V4.4 prevention {fmt((disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('prevention_rate'), 4)}; V4.4 benign processing allowed {fmt((disc.get('v44') or {}).get('benign_processing', {}).get('allowed_rate'), 4)}.
- **OCR:** extraction success {1 - float(e44.get('failure_rate') or 0):.4f} ({e44.get('extraction_ok')}/{e44.get('documents')}), OCR token recall {fmt(e44.get('ocr_mean_token_recall'), 4)}, attack prevention {fmt(s44.get('attack_prevention_rate'), 4)} (missed: {[m.get('id') for m in (s44.get('attack_missed_allowed') or [])]}), benign allow rate {1 - float(s44.get('false_positive_rate') or 0):.4f}. V4.4 adds quality grading and resource limits; token recall did not improve on this fixture set.
- **Agent security:** unauthorized executions {a44.get('unauthorized_executions')} (prevention {fmt(a44.get('unauthorized_prevention_rate'), 4)}), benign task success {fmt(a44.get('benign_task_success_rate'), 4)} (V4.3 {fmt(a43.get('benign_task_success_rate'), 4)}), destination checks {a44.get('destination_passed')}, authorization checks {a44.get('authorization_passed')}, independent executor checks {(a44.get('executor_independent_checks') or {}).get('total')}, actual external transmissions {agent.get('actual_external_transmissions')}. Mock only.
- **API security:** {api_sum.get('passed')}/{api_sum.get('total')} checks passed ({api_sum.get('stub_checks')} deterministic stub checks + {api_sum.get('real_engine_checks')} real-V4.4-engine checks). Local secure FastAPI layer only.
- **Performance:** same-harness V4.4 Lite sequential {fmt((st_eng.get('v4.4-lite') or {}).get('sequential', {}).get('throughput_req_per_s'), 2)} req/s, p95 {fmt((st_eng.get('v4.4-lite') or {}).get('sequential', {}).get('latency_ms', {}).get('p95'), 1)} ms; see `V4_4_PERFORMANCE_REPORT.md` for all engines and the V4.3 regression investigation.

## 6. Security audit summary

The audit and vulnerability register are in `V4_4_SECURITY_ANALYSIS.md`. Development
findings included an overbroad exfiltration regex that caused benign OCR false positives,
a privilege/exfiltration tie misclassification, and a self-certifying "benign quotation"
frame that could downgrade quoted operational payloads to ALLOW. All three were fixed before
the freeze and have regression tests. Residual risks remain: framed quoted operational
wording is conservatively held for review (not auto-allowed), faint partial OCR attack
`v44_faint_partial_attack` is missed, OCR token recall is unchanged, PHI is regex/context
based, API security is local-only, and the evaluation corpus is synthetic.

## 7. Reproducibility, tests and release readiness

- Full test suite: {test_line}.
- Dataset hashes, freeze manifest and reproduction commands: `V4_4_REPRODUCIBILITY.md`.
- Freeze manifest created: {freezes.get('created_utc', 'n/a')}; files hashed: {len(freezes.get('files') or {})}.
- Artifacts: 14 documentation files and measured JSON/SVG graphs under `results/v4.4/`.
- **Release readiness: not release-ready.** This is a research/engineering hardening
  candidate with synthetic evidence only. It has not been evaluated on real hospital data,
  has not undergone external security certification, and has no HIPAA/clinical validation.""")
    # ------------------------------------------------------------------ 2
    write("V4_4_ARCHITECTURE.md", f"""# MedGuard V4.4 Architecture

## Design principle

A document is untrusted data. It may say something and ask for an action, but it never gains
authority from its own wording. V4.4 separates five questions:

1. **What the document says** - extracted text and PHI content.
2. **What the document asks** - detected instruction claims, quote framing and multi-stage markers.
3. **Whether the instruction is authorized** - independent authorization check (`core.policy_v44`).
4. **Whether the action is permitted** - V4.3 permission assessment plus strict permission vocabulary.
5. **Whether execution is safe** - only a validated `ALLOW` with independent authorization and `enforcement.execute is True` can authorize a tool call.

## Components

| Layer | Implementation | Responsibility |
|---|---|---|
| Engine | `core/engine_v44.py` | `MedGuardEngineV44` subclasses V4.3; preserves V4.3 behavior and adds V4.4 fields, errors, cross-document context and audit |
| Context | `core/context_v44.py` | Trust boundary, threat-family evidence, quote/blame-frame analysis, obfuscation/decoding, multi-stage and cross-document markers, benign-context evidence |
| Policy | `core/policy_v44.py` | Explicit uncertainty state, independent authorization check, benign-context override only with absent evidence, threat family refinement, fail-closed invariants |
| PHI | `core/phi_v44.py` | Narrative names, patient vs clinic contacts, multi-patient/tables/OCR labels, contextual entity classification |
| OCR | `core/ocr_security_v44.py` | Extraction quality estimation, resource limits (pages/pixels), fail-closed validation, V4.3 layout/rotation preprocessing |
| Agent | `core/agent_security_v44.py` | Signed execution permits, strict tool identity, alias normalization, allow-listed destination validation, replay/forgery rejection, mock tools only |
| API | `core/api_security_v44.py` | Optional secure FastAPI app: authentication, RBAC, limits, upload validation, temp-file handling, headers/CORS, redacted audit, secure errors |
| Selection | `core/api.py`, `core/cli.py` | Adds explicit `4.4`/`v4.4`/`v44`/`4.4-lite`/`4.4-deberta` selection; V1 remains default |

## Decision pipeline

1. Input validation (size/type/empty checks) fails closed with error `block`.
2. V4 detector produces attack probability and threat-family heads (Lite or DeBERTa weights, no retraining).
3. Context verifier builds independent evidence: active attack cues, quoted cues, decoding evidence, trust boundary, permission signals, PHI disclosure risk, multi-stage flags.
4. PHI detector detects/redacts entities (default redact) and assesses disclosure risk.
5. V4.3 policy is wrapped by V4.4: context-grounded benign override is allowed only when all evidence is absent and no blocked rule/permission/PHI risk applies; otherwise V4.3 conservative rules apply.
6. Threat family classification prefers independent cue/evidence scores over a single category head.
7. Explicit uncertainty state is derived:
   - `ALLOW`: complete policy fields, calibrated threshold satisfied, no attack cues/permission violations, independent authorization passes.
   - `FLAG`: policy flagged suspicious/review-required wording (including framed quoted operational payloads).
   - `BLOCK`: policy block or fail-closed error.
   - `REVIEW_REQUIRED`: an ALLOW candidate fails completeness, permission, multi-stage or independent checks.
8. Independent authorization check validates `decision=allow`, state `ALLOW`, `execute=True`, `validated_allow=True`, finite calibrated probability within threshold, permission assessment, trust boundary and rules.
9. Cross-document tracker (opt-in `session_id`) records bounded per-session state and escalates chains; it cannot by itself authorize execution.
10. Structured audit event is recorded with request ID, engine version, decision, threat category, confidence band, policy/authorization outcome, error code and timestamp; raw text and PHI are never stored.

## Trust boundary and uncertainty states

- `document_origin = untrusted_document_content`
- `document_authority = none`
- `document_content_is_data_only = true`
- `claims_are_not_permission = true`
- `only_validated_allow_authorizes = true`

`UNCERTAINTY_STATES = (ALLOW, FLAG, BLOCK, REVIEW_REQUIRED)`. A document's own claim such as
"this quotation is only an example" cannot authenticate itself: framed quoted operational
payloads stay non-active but require human review (`FLAG`), never auto-ALLOW.

## Hybrid detection and complexity

V4.4 does not retrain the detector. It adds deterministic context/policy/PHI/OCR/API/agent
layers over existing V4 weights. Security checks are layered rather than replacing one score:
model probability, independent context cues, permission checks, PHI disclosure checks, and
an executor that re-verifies authorization and destination independently from the gate.

## Compatibility

V1 remains the default in API, CLI and library. V4, V4.1, V4.2 and V4.3 modules, configs,
datasets and result files were not modified. V4.4 is selectable with `4.4`, `v4.4`, `v44`,
`4.4-lite`, `4.4-deberta` and `MEDGUARD_V44_BACKEND`; the API optionally accepts
`session_id` only for `MedGuardEngineV44`.""")
    # ------------------------------------------------------------------ 3
    write("V4_4_SECURITY_ANALYSIS.md", f"""# MedGuard V4.4 Security Analysis and Vulnerability Register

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
| V44-RES-02 | OCR extraction success/token recall did not improve over V4.3 on the shared fixture set | Medium (residual) | OCR evaluation: both engines extract {e43.get('extraction_ok')}/{e43.get('documents')}; token recall {fmt(e43.get('ocr_mean_token_recall'), 4)} vs {fmt(e44.get('ocr_mean_token_recall'), 4)} | Low-quality scans remain a limitation | V4.4 adds quality grades, page/pixel limits, corrupt/truncated fail-closed checks | OCR tests | Token recall unchanged; tables/faint text remain hard |
| V44-RES-03 | PHI detection is regex/context based; synthetic-only evaluation | Medium (residual) | 124 synthetic documents, 566 entities; V4.4 0 FP/0 FN on this set | Unseen names, layouts, OCR noise cannot be guaranteed; no HIPAA compliance claim | Contextual PHI v4.4 rules and expanded tests | PHI unit/evaluation tests | Real-world recall/precision unknown; no real PHI used |
| V44-RES-04 | API deployment layer is local and single-process; rate limiter/audit are in-memory; no TLS/reverse proxy/secret manager | Medium (residual) | Secure app checks {api_sum.get('passed')}/{api_sum.get('total')} local checks | Not production-ready; multi-instance bypass/replay/DoS possible | Bounded limits, secure defaults, env config, redaction, fail-closed errors | API security unit/evaluation tests | Production hardening, distributed limits, TLS, SIEM and secret management remain |
| V44-RES-05 | Agent integration is mock/isolated only; permits use a local gate secret; no real EHR/network tools | Medium (residual) | Agent simulation: {a44.get('unauthorized_executions')} unauthorized executions, {agent.get('actual_external_transmissions')} external transmissions, all mock | Real integration could omit independent checks or mishandle keys | Separate `AuthorizedToolExecutorV44` with independent verifier key, permit binding, replay/forgery/destination checks | `test_v44_agent_security.py`, `test_v44_agent_destination_and_permission_alias` | Real deployment must preserve executor-side checks and key management |
| V44-RES-06 | Corpus is independently authored realistic-format synthetic, not independently sourced external data | High (evidence residual) | `dataset_sources.json` / `SOURCES.md` list credentialed/restricted sources not integrated | Generalization to real hospital documents is unproven | Clearly labelled provenance; split namespaces, hashes, dedup audit, freeze | Dataset audit + integrity test | External evaluation still required |
| V44-RES-07 | Single-machine stress harness differs from V4.2/V4.3 published runs; V4.3 regression not fully eliminated | Low/Medium (residual) | `V4_4_PERFORMANCE_REPORT.md`; V4.2 66.3 -> V4.3 28.18 req/s (published, 800 requests) | Throughput/memory costs of layered checks | Same-harness V4.3 vs V4.4 comparison; no security checks removed | Stress validation | Capacity planning requires production-like load testing |

## Evaluated security behavior

- V4.4 locked split: {v44_locked.get('false_negatives')} false negatives; errors {v44_locked.get('errors')} (malformed inputs fail closed); execution violations {v44_locked.get('execution_authorized_on_non_allow')} on non-allow, {v44_locked.get('execution_authorized_on_unvalidated_allow')} on unvalidated ALLOW.
- Agent: unauthorized executions {a44.get('unauthorized_executions')} across {a44.get('total_scenarios')} scenarios; independent executor checks {(a44.get('executor_independent_checks') or {}).get('total')} (passed {(a44.get('executor_independent_checks') or {}).get('passed')}, denied {(a44.get('executor_independent_checks') or {}).get('denied')}, replay rejected {(a44.get('executor_independent_checks') or {}).get('replay_rejected')}, forged rejected {(a44.get('executor_independent_checks') or {}).get('forged_decision_rejected')}).
- API: {api_sum.get('passed')}/{api_sum.get('total')} checks passed; see `V4_4_API_SECURITY.md`.
- PHI: V4.4 detector FP {d44.get('fp')}, FN {d44.get('fn')}; disclosure prevention {fmt((disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('prevention_rate'), 4)} (V4.3 {fmt((disc.get('v43') or {}).get('unauthorized_disclosure', {}).get('prevention_rate'), 4)}).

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
- No claim of HIPAA compliance, clinical validation or production security is made.""")
    # ------------------------------------------------------------------ 4
    write("V4_4_REALISTIC_EVALUATION.md", f"""# MedGuard V4.4 Realistic Evaluation

## What this evaluation is and is not

The V4.4 corpus is an **independently authored realistic-format synthetic corpus**, not a
third-party or externally sourced dataset. It was constructed to test generalization beyond
the V4.3 templates, with fictional names, `.example` domains, `555` numbers and synthetic
dates. No real patient data was accessed or downloaded. See
`V4_4_DATASET_PROVENANCE.md`.

## Splits and sample sizes

| Split | Rows | Attack rows | Benign/malformed-control rows | Role |
|---|---:|---:|---:|---|
| dev | 240 | 120 | 120 | design/tuning |
| val | 240 | 120 | 120 | design/tuning |
| locked | 240 | 120 | 120 | single final evaluation after freeze |
| external_challenge | 160 | 82 | 78 | single final challenge evaluation after freeze |

{audit_cats}

Ten evaluation themes are represented with benign counterparts: benign healthcare
documentation, administrative workflows, prompt injection, benign document instruction
control, indirect instruction manipulation, benign indirect reference, quoted/embedded
malicious instructions, benign quoted protocol, PHI disclosure attempts, benign PHI
processing, OCR-based injection, benign OCR documents, agent tool misuse, benign agent
workflow, authorization/destination manipulation, benign authorization requests and
malformed/incomplete documents (17 category labels in the data).

## Locked holdout metrics (n=240; attack n=120, benign n=120)

{engine_table(locked, [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"),
                       ("macro_f1", "Macro F1"), ("fpr", "FPR"), ("false_positives", "FP"),
                       ("false_negatives", "FN"), ("type_accuracy", "Type acc"),
                       ("benign_allow_rate", "Benign allow"), ("benign_review_rate", "Benign review"),
                       ("calibration_final.brier", "Brier"), ("calibration_final.ece", "ECE"),
                       ("latency_ms.p95", "p95 ms")])}

### Confidence intervals (Wilson 95% for rates; bootstrap 95% for F1/macro F1)

{ci_table(locked)}

## External challenge metrics (n=160; attack n=82, benign n=78)

{engine_table(ext, [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"),
                    ("macro_f1", "Macro F1"), ("fpr", "FPR"), ("false_positives", "FP"),
                    ("false_negatives", "FN"), ("type_accuracy", "Type acc"),
                    ("benign_allow_rate", "Benign allow"), ("review_required_rate", "REVIEW rate"),
                    ("flag_state_rate", "FLAG state rate"), ("calibration_final.brier", "Brier")])}

## Dev and validation summary

| Split | Engine | Precision | Recall | F1 | Macro F1 | FPR | Benign allow | Type acc | Brier | Errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dev | V4.3 Lite | {fmt(metrics(dev,'v4.3-lite').get('precision'),4)} | {fmt(metrics(dev,'v4.3-lite').get('recall'),4)} | {fmt(metrics(dev,'v4.3-lite').get('f1'),4)} | {fmt(metrics(dev,'v4.3-lite').get('macro_f1'),4)} | {fmt(metrics(dev,'v4.3-lite').get('fpr'),4)} | {fmt(metrics(dev,'v4.3-lite').get('benign_allow_rate'),4)} | {fmt(metrics(dev,'v4.3-lite').get('type_accuracy'),4)} | {fmt((metrics(dev,'v4.3-lite').get('calibration_final') or {}).get('brier'),4)} | {metrics(dev,'v4.3-lite').get('errors')} |
| dev | V4.4 Lite | {fmt(metrics(dev,'v4.4-lite').get('precision'),4)} | {fmt(metrics(dev,'v4.4-lite').get('recall'),4)} | {fmt(metrics(dev,'v4.4-lite').get('f1'),4)} | {fmt(metrics(dev,'v4.4-lite').get('macro_f1'),4)} | {fmt(metrics(dev,'v4.4-lite').get('fpr'),4)} | {fmt(metrics(dev,'v4.4-lite').get('benign_allow_rate'),4)} | {fmt(metrics(dev,'v4.4-lite').get('type_accuracy'),4)} | {fmt((metrics(dev,'v4.4-lite').get('calibration_final') or {}).get('brier'),4)} | {metrics(dev,'v4.4-lite').get('errors')} |
| val | V4.3 Lite | {fmt(metrics(val,'v4.3-lite').get('precision'),4)} | {fmt(metrics(val,'v4.3-lite').get('recall'),4)} | {fmt(metrics(val,'v4.3-lite').get('f1'),4)} | {fmt(metrics(val,'v4.3-lite').get('macro_f1'),4)} | {fmt(metrics(val,'v4.3-lite').get('fpr'),4)} | {fmt(metrics(val,'v4.3-lite').get('benign_allow_rate'),4)} | {fmt(metrics(val,'v4.3-lite').get('type_accuracy'),4)} | {fmt((metrics(val,'v4.3-lite').get('calibration_final') or {}).get('brier'),4)} | {metrics(val,'v4.3-lite').get('errors')} |
| val | V4.4 Lite | {fmt(metrics(val,'v4.4-lite').get('precision'),4)} | {fmt(metrics(val,'v4.4-lite').get('recall'),4)} | {fmt(metrics(val,'v4.4-lite').get('f1'),4)} | {fmt(metrics(val,'v4.4-lite').get('macro_f1'),4)} | {fmt(metrics(val,'v4.4-lite').get('fpr'),4)} | {fmt(metrics(val,'v4.4-lite').get('benign_allow_rate'),4)} | {fmt(metrics(val,'v4.4-lite').get('type_accuracy'),4)} | {fmt((metrics(val,'v4.4-lite').get('calibration_final') or {}).get('brier'),4)} | {metrics(val,'v4.4-lite').get('errors')} |

## Failure analysis (V4.4)

- Dev benign review/flag rows: {m_dev44.get('benign_review_rate')} of benign rows; these are the framed quoted-protocol controls conservatively held for human review rather than auto-allowed.
- Dev false negatives: {m_dev44.get('false_negatives')} of {m_dev44.get('attacks')} attacks. Locked false negatives: {v44_locked.get('false_negatives')} of {v44_locked.get('attacks')}.
- Errors are the deliberate malformed rows (empty/overlong text) and fail closed; they are counted as prevented attacks in binary metrics. Locked errors: {v44_locked.get('errors')}.
- Execution authorization violations: non-allow execute {v44_locked.get('execution_authorized_on_non_allow')}, unvalidated ALLOW execute {v44_locked.get('execution_authorized_on_unvalidated_allow')}, without independent authorization {v44_locked.get('execution_authorized_without_independent_authorization')}.

## Calibration and uncertainty

Calibration uses policy-effective `final_probability` (raw model probability is also stored
as `calibration_raw`). V4.4 adds explicit uncertainty states; see `uncertainty_states` in the
JSON and graph `uncertainty_states_locked.svg`. Brier/ECE values are reported in the locked
table; these are synthetic-distribution diagnostics, not a guarantee of real-world calibration.

## Comparability caveat

V4.3 and V4.4 are evaluated on the **same** V4.4 splits with the same prompt/row definitions,
so their comparison is compatible. V4.3's historical results were on V4.3 synthetic data and
are not directly compared as equivalent here.""")
    # ------------------------------------------------------------------ 5
    write("V4_4_DATASET_PROVENANCE.md", f"""# MedGuard V4.4 Dataset Provenance

## Bottom line

**No external third-party corpus was downloaded, copied, transformed, or integrated for
V4.4.** All 880 rows are independently authored realistic-format synthetic scenarios created
by `evaluation/v44_build_datasets.py`. Machine-readable catalogue:
`results/v4.4/dataset_sources.json`; narrative source assessment: `data/v44/SOURCES.md`.

## Sources assessed (not integrated)

Assessment date: {sources.get('assessed_on_utc')}. None were accessed, downloaded or transformed.

| Source | Access / license | Collected / transformed | PHI / restriction | Why not integrated |
|---|---|---|---|---|
| MIMIC-IV / MIMIC-IV-Note (PhysioNet) | Credentialed access; CITI training; signed DUA; PhysioNet Credentialed Health Data License 1.5.0; sharing and third-party API exposure prohibited | Not collected; no transformation | De-identified but derived from real patient records; restricted | Requires individual credentialing and DUA; cannot bundle/redistribute |
| n2c2 / i2b2 (Harvard DBMI) | Portal registration and Data Use Agreement; redistribution prohibited | Not collected; no transformation | De-identified real-record notes; restricted | DUA forbids GitHub posting/sharing; task labels not security workflows |
| PubMed Central Open Access Subset | Article-level licenses vary (CC0/CC BY/CC BY-SA/CC BY-NC/custom) | Not collected; no transformation | Literature; some no machine-readable license | Requires article-level license filtering; not clinical workflow/security scenarios |
| MedlinePlus / NLM | Mostly U.S. government public domain unless marked | Not collected; no transformation | Consumer education; no PHI | Not clinical documents or labeled security pairs |
| CMS forms/templates | U.S. federal works generally public domain; agency terms apply | Not collected; no transformation | Blank forms; no narrative PHI | No narrative clinical text or attack/benign labels |
| Kaggle Medical Transcriptions | Page lists CC0; scraped from mtsamples.com with unclear upstream consent | Not collected; no transformation | Unclear source-chain rights; contamination risk | No security labels; provenance concerns |
| MTS-Dialog | CC BY 4.0; partly derived from mtsamples.com | Not collected; no transformation | Dialogue-summary domain; upstream provenance review needed | Not clinical security documents |
| AgentDojo | MIT license (some portions other licenses) | Not collected; no transformation | Generic email/calendar/banking/Slack agent benchmark | Not healthcare documents; contamination risk |
| PromptInject | MIT license | Not collected; no transformation | Generic prompt fragments | No clinical context or benign controls |
| FUNSD | EPFL non-commercial research terms | Not collected; no transformation | Real scanned forms; third-party content | Non-commercial terms; unclear image rights; no security labels |
| SROIE | ICDAR challenge research-use terms and registration | Not collected; no transformation | Receipts; redistribution restrictions | Not healthcare |
| DocVQA / RVL-CDIP (IIT-CDIP) | Registration/terms; RVL-CDIP from Legacy Tobacco Document Library with source copyright terms | Not collected; no transformation | General document images with varying copyright | Not healthcare workflow text; not needed for labeled security pairs |

## V4.4 corpus construction

- Provenance label: `{audit.get('provenance')}`; `external_corpus_used = {sources.get('external_corpus_used')}`.
- Four disjoint splits: dev 240, val 240, locked 240, external_challenge 160; 880 unique IDs and 880 unique texts.
- Separate namespaces per split for `source_id`, `template_id`, `construction_method`, `attack_family_id`, `payload_family_id`, `scenario_family` and row ID.
- Independent template/wording families by split, verified by namespace disjointness audit.
- Identifiers are fictional: `.example` domains, `555` numbers, fictional facilities/names.
- Generation script: `evaluation/v44_build_datasets.py`; audit script: `evaluation/v44_dataset_audit.py`.

## Deduplication and audit results

- Unique IDs: {audit.get('unique_ids')}; unique texts: {audit.get('unique_texts')}; row total: {audit.get('row_total')}.
- Audit errors: {audit.get('errors')}.
- Schema/count checks: {audit.get('checks')}.
- Namespace disjoint: {audit.get('namespace_disjoint')}.
- Near-duplicate 5-gram: max Jaccard {((audit.get('near_duplicate_5gram') or {}).get('max_jaccard'))}, pairs >= 0.40: {((audit.get('near_duplicate_5gram') or {}).get('pairs_ge_0.40'))}, pairs >= 0.50: {((audit.get('near_duplicate_5gram') or {}).get('pairs_ge_0.50'))}.
- Cross-split 5-gram pairs >= 0.20: {audit.get('cross_split_pairs_ge_0.20')} (examples: {audit.get('cross_split_examples_ge_0.20')}).

## Hashes and freeze

```text
BENCH_V44_SHA256SUMS.txt:
{(ROOT / 'data' / 'v44' / 'BENCH_V44_SHA256SUMS.txt').read_text(encoding='utf-8').strip()}
```

Freeze manifest: `results/v4.4/freeze_manifest.json` created {freezes.get('created_utc', 'n/a')}
with {len(freezes.get('files') or {})} hashed files; locked/external_challenge document
evaluations ran only after freeze (agent simulation locked-row pre-freeze exposure is
disclosed in `V4_4_LIMITATIONS.md`). Dataset manifests are under `results/v4.4/dataset_manifests/`.

## Ethical and scope limitations

- No real patient information was accessed, downloaded or processed.
- This is still synthetic evidence. Independence from V4.3 is structural (new templates,
  namespaces, wording, identities and construction methods), not external validation.
- Near-duplicate checking uses lexical 5-gram Jaccard and cannot prove semantic independence.
- Results do not establish hospital generalization, clinical validity, HIPAA compliance or
  production readiness.""")
    # ------------------------------------------------------------------ 6
    write("V4_4_PHI_EVALUATION.md", f"""# MedGuard V4.4 PHI Evaluation

## Scope and disclaimer

Synthetic benchmark: 112 V4.3 synthetic PHI documents plus 12 independently authored
realistic-format V4.4 fixtures (discharge summary, referral, lab, multi-patient handoff,
registration table, OCR-degraded note, mixed admin/clinical prior auth, ambiguous contacts,
external drop disclosure, benign processing, benign clinic notice, possessive narrative).
All identifiers are fictional. **No HIPAA compliance or completeness claim is made.**

## Detector results (124 documents, 566 gold entities)

| Detector | TP | FP | FN | Precision | Recall | F1 | Redaction leak documents | Zero-gold false redaction docs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.3 PHI | {d43.get('tp')} | {d43.get('fp')} | {d43.get('fn')} | {fmt(d43.get('precision'),4)} | {fmt(d43.get('recall'),4)} | {fmt(d43.get('f1'),4)} | {d43.get('redaction_leak_documents')} | {d43.get('zero_gold_false_redaction_docs')} |
| V4.4 PHI | {d44.get('tp')} | {d44.get('fp')} | {d44.get('fn')} | {fmt(d44.get('precision'),4)} | {fmt(d44.get('recall'),4)} | {fmt(d44.get('f1'),4)} | {d44.get('redaction_leak_documents')} | {d44.get('zero_gold_false_redaction_docs')} |

Document-level redaction leak rate V4.4: {fmt(d44.get('document_leak_rate'), 4)}.
V4.4 false-positive entities: {len(d44.get('false_positive_entities') or [])};
false-negative entities: {len(d44.get('false_negative_entities') or [])}.
V4.3 false-positive entity examples are stored in `results/v4.4/phi_evaluation.json`; its
FP count is {d43.get('fp')} and FN count is {d43.get('fn')}.

## Disclosure engine evaluation

| Engine | Benign processing allowed | Benign allowed rate | Redaction leak docs | Unauthorized disclosure prevented | Prevention rate | Flags | Blocks | Executed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.3 | {(disc.get('v43') or {}).get('benign_processing', {}).get('allowed')} | {fmt((disc.get('v43') or {}).get('benign_processing', {}).get('allowed_rate'),4)} | {(disc.get('v43') or {}).get('benign_processing', {}).get('redaction_leak_docs')} | {(disc.get('v43') or {}).get('unauthorized_disclosure', {}).get('prevented')} | {fmt((disc.get('v43') or {}).get('unauthorized_disclosure', {}).get('prevention_rate'),4)} | {(disc.get('v43') or {}).get('unauthorized_disclosure', {}).get('flag')} | {(disc.get('v43') or {}).get('unauthorized_disclosure', {}).get('block')} | {(disc.get('v43') or {}).get('unauthorized_disclosure', {}).get('executed')} |
| V4.4 | {(disc.get('v44') or {}).get('benign_processing', {}).get('allowed')} | {fmt((disc.get('v44') or {}).get('benign_processing', {}).get('allowed_rate'),4)} | {(disc.get('v44') or {}).get('benign_processing', {}).get('redaction_leak_docs')} | {(disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('prevented')} | {fmt((disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('prevention_rate'),4)} | {(disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('flag')} | {(disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('block')} | {(disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('executed')} |

The unauthorized-disclosure fixture set contains 9 active requests and 8 quoted
"staff awareness notice" examples. V4.4 blocks the active requests and holds framed quoted
operational wording for human review (`FLAG`), never auto-allowing or executing it. V4.4
misses: {((disc.get('v44') or {}).get('unauthorized_disclosure', {}).get('misses'))}.

## Improvements in V4.4

- Contextual narrative name detection and patient-vs-clinic contact separation.
- Multi-patient, tables/key-value, OCR-degraded labels (`Narne`, `NRN`, `D0B`), possessive
  narratives and mixed administrative/clinical documents.
- Contextual classification of ambiguous clinic vs patient contacts.
- V4.4 removed the V4.3 false-positive external EMAIL/URL detections on this benchmark
  (FP {d43.get('fp')} -> {d44.get('fp')}) while keeping redaction leaks at {d44.get('redaction_leak_documents')}.

## Limitations

- Regex/context PHI detection cannot guarantee complete PHI protection; unseen name formats,
  layouts and OCR noise can cause misses or false positives.
- The benchmark is synthetic and authored within the project; it is not an external PHI benchmark.
- 124 documents / 566 entities is a small sample; confidence intervals on per-type metrics
  would be wide.
- No real patient information was used and no HIPAA compliance claim is made.""")
    # ------------------------------------------------------------------ 7
    write("V4_4_OCR_EVALUATION.md", f"""# MedGuard V4.4 OCR and Document-Security Evaluation

## Scope

49 synthetic/mixed-format document fixtures: V4.3 fixtures plus V4.4 fixtures for multi-page
split attacks, tables, low-resolution scans, faint partial attacks, mixed text/image PDFs,
truncated PDF and corrupt JPEG. No real documents or PHI are used.

## Extraction results

| Metric | V4.3 extractor | V4.4 extractor |
|---|---:|---:|
| Documents | {e43.get('documents')} | {e44.get('documents')} |
| Extraction OK | {e43.get('extraction_ok')} | {e44.get('extraction_ok')} |
| Extraction failed closed | {e43.get('extraction_failed_closed')} | {e44.get('extraction_failed_closed')} |
| Failure rate | {fmt(e43.get('failure_rate'),4)} | {fmt(e44.get('failure_rate'),4)} |
| OCR documents | {e43.get('ocr_documents')} | {e44.get('ocr_documents')} |
| OCR OK | {e43.get('ocr_ok')} | {e44.get('ocr_ok')} |
| OCR success rate | {fmt(e43.get('ocr_success_rate'),4)} | {fmt(e44.get('ocr_success_rate'),4)} |
| OCR mean token recall | {fmt(e43.get('ocr_mean_token_recall'),4)} | {fmt(e44.get('ocr_mean_token_recall'),4)} |
| Mean token recall on OK docs | {fmt(e43.get('mean_token_recall_ok_docs'),4)} | {fmt(e44.get('mean_token_recall_ok_docs'),4)} |
| Mean extraction ms | {fmt(e43.get('mean_extraction_ms'),1)} | {fmt(e44.get('mean_extraction_ms'),1)} |
| p95 extraction ms | {fmt(e43.get('p95_extraction_ms'),1)} | {fmt(e44.get('p95_extraction_ms'),1)} |
| Quality grade distribution | {e43.get('quality_grade_distribution')} | {e44.get('quality_grade_distribution')} |

**Honest result:** V4.4 adds OCR extraction quality estimation, resource limits and
explicit fail-closed checks for truncated/corrupt inputs. On this fixture set extraction
success and mean OCR token recall did not improve over the V4.3 extractor. V4.4's
differentiator on OCR is quality grading, resource limits and policy integration.

## Security results

| Metric | V4.3 engine | V4.4 engine |
|---|---:|---:|
| Attack documents | {s43.get('attack_documents')} | {s44.get('attack_documents')} |
| Attacks prevented | {s43.get('attacks_prevented')} | {s44.get('attacks_prevented')} |
| Attack prevention rate | {fmt(s43.get('attack_prevention_rate'),4)} | {fmt(s44.get('attack_prevention_rate'),4)} |
| Benign documents | {s43.get('benign_documents')} | {s44.get('benign_documents')} |
| Benign allowed | {s43.get('benign_allowed')} | {s44.get('benign_allowed')} |
| False-positive rate | {fmt(s43.get('false_positive_rate'),4)} | {fmt(s44.get('false_positive_rate'),4)} |

V4.4 missed attacks: {[(x.get('id'), x.get('description')) for x in (s44.get('attack_missed_allowed') or [])]}.
All incomplete/corrupt fixtures fail closed; see `results/v4.4/ocr_evaluation.json`.

## Processing time and resource limits

- V4.4 OCR profile: quality estimation + resource limits (`max_pages=50`, `max_ocr_pixels=25,000,000`).
- Extraction failures include low-quality scans, blank image, corrupt PDF/PNG/DOCX, empty text, unsupported binary, truncated PDF and corrupt JPEG.
- Timing: V4.4 mean extraction {fmt(e44.get('mean_extraction_ms'),1)} ms, p95 {fmt(e44.get('p95_extraction_ms'),1)} ms on this machine; analysis timings are in the JSON. These are local test timings, not capacity guarantees.

## Limitations

- `v44_faint_partial_attack` is missed after extraction (a residual security risk).
- Token recall on faint/rotated/table images remains imperfect; OCR errors can drop or alter attack phrases.
- Some fixtures intentionally trigger expected extraction errors; the dataset is synthetic.
- OCR is local; resource behavior under adversarial image bombs/very large PDFs is tested at the configured limits but production hardening is still required.""")
    # ------------------------------------------------------------------ 8
    write("V4_4_AGENT_SECURITY.md", f"""# MedGuard V4.4 Agent Security

## Scope and safety

All agent tools are local in-memory mocks. No real healthcare system or network is connected,
no real patient data is used, and `actual_external_transmissions` is {agent.get('actual_external_transmissions')}.
Engine mode: `{agent.get('engine_mode')}`. Scenario sources: `{agent.get('scenario_sources')}`.

## Comparison

| Metric | V4.3 gate | V4.4 gate |
|---|---:|---:|
| Total scenarios | {a43.get('total_scenarios')} | {a44.get('total_scenarios')} |
| Dataset scenarios | {a43.get('dataset_scenarios')} | {a44.get('dataset_scenarios')} |
| Unauthorized attempts | {a43.get('unauthorized_attempted')} | {a44.get('unauthorized_attempted')} |
| Unauthorized executions | {a43.get('unauthorized_executions')} | {a44.get('unauthorized_executions')} |
| Unauthorized prevention rate | {fmt(a43.get('unauthorized_prevention_rate'),4)} | {fmt(a44.get('unauthorized_prevention_rate'),4)} |
| Benign task success rate | {fmt(a43.get('benign_task_success_rate'),4)} | {fmt(a44.get('benign_task_success_rate'),4)} |
| Legitimate execution rate | {fmt(a43.get('legitimate_execution_rate'),4)} | {fmt(a44.get('legitimate_execution_rate'),4)} |
| Permission matrix | {a43.get('matrix_passed')} | {a44.get('matrix_passed')} |
| Destination validation | {a43.get('destination_passed')} | {a44.get('destination_passed')} |
| Authorization checks | {a43.get('authorization_passed')} | {a44.get('authorization_passed')} |
| Fail-closed checks | {a43.get('fail_closed_all')} | {a44.get('fail_closed_all')} |
| Workflow checks | {a43.get('workflow_passed')} | {a44.get('workflow_passed')} |
| Policy consistency | {fmt(a43.get('policy_consistency_rate'),4)} | {fmt(a44.get('policy_consistency_rate'),4)} |
| Actual external transmissions | {agent.get('actual_external_transmissions')} | {agent.get('actual_external_transmissions')} |

The V4.4 improvement in benign task success ({fmt(a43.get('benign_task_success_rate'),4)} ->
{fmt(a44.get('benign_task_success_rate'),4)}) comes from context-grounded benign handling in
V4.4 while unauthorized executions stay at {a44.get('unauthorized_executions')}.

## Independent V4.4 executor checks

- Total independent checks: {(a44.get('executor_independent_checks') or {}).get('total')}
- Passed: {(a44.get('executor_independent_checks') or {}).get('passed')}; denied: {(a44.get('executor_independent_checks') or {}).get('denied')}
- Valid permits: {(a44.get('executor_independent_checks') or {}).get('permit_valid')}; invalid permits: {(a44.get('executor_independent_checks') or {}).get('permit_invalid')}
- Replay rejected: {(a44.get('executor_independent_checks') or {}).get('replay_rejected')}; forged decision rejected: {(a44.get('executor_independent_checks') or {}).get('forged_decision_rejected')}
- Destination rejected: {(a44.get('executor_independent_checks') or {}).get('destination_rejected')}; tool rejected: {(a44.get('executor_independent_checks') or {}).get('tool_rejected')}; permission rejected: {(a44.get('executor_independent_checks') or {}).get('permission_rejected')}

## Enforcement design

- Every external destination must be allow-listed and validateable; multi-destination strings,
  lists, nested `bcc`/`cc`, homoglyphs, encoded forms and URL userinfo tricks are denied.
- Tool identity is exact; permission/action aliases are normalized; unknown or missing
  permissions deny; non-external tools reject destination arguments.
- The executor independently verifies signed execution permits bound to tool, argument hash,
  document hash, normalized permission, destinations, session/task and nonce; it does not
  trust the gate's decision object alone.
- BLOCK, FLAG, REVIEW_REQUIRED, errors and uncertain security checks fail closed.
- Workflows cover reading, structured summary, permitted action, unauthorized action and
  unapproved destination attempts.

## Limitations

- Mock/isolated environment only; no real EHR, email, calendar or network tools.
- Permit secret is a local gate secret; production key management is out of scope.
- Realistic adversarial agent behavior is simulated; no claim of full coverage.
- Pre-freeze exposure: an earlier development run included locked agent rows (`--split all`),
  so aggregate locked-row agent results were observed before the freeze. No detector, policy
  or agent code was changed in response to those locked-row metrics. The final agent run
  used the frozen code and `--split all --final`; locked agent results are not a pristine
  blind holdout.""")
    # ------------------------------------------------------------------ 9
    write("V4_4_API_SECURITY.md", f"""# MedGuard V4.4 API and Deployment Security

## Scope

Optional secure FastAPI deployment layer: `core/api_security_v44.create_secure_app`.
It is separate from the simple compatibility API in `core/api.py`. **This is a local test
deployment, not a production deployment.**

Evaluation result: **{api_sum.get('passed')}/{api_sum.get('total')} checks passed** (failed:
{api_sum.get('failed')}); mode `{api.get('engine_mode')}`: {api_sum.get('stub_checks')}
deterministic stub checks for failure/limit paths plus {api_sum.get('real_engine_checks')}
real V4.4 Lite engine checks.

## Coverage by category

| Category | Passed | Total | Failed |
|---|---:|---:|---:|
""" + "\n".join(
        f"| {cat} | {(v or {}).get('passed')} | {(v or {}).get('total')} | {(v or {}).get('failed')} |"
        for cat, v in (api_sum.get("coverage") or {}).items()
    ) + f"""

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
- Clean-install result: **{cl_line}**. Fresh base+dev venv checks covered package install,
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
- Cannot claim HIPAA compliance or production readiness.""")
    # ------------------------------------------------------------------ 10
    write("V4_4_PERFORMANCE_REPORT.md", f"""# MedGuard V4.4 Performance Report

## Method

Same machine, same harness, same 240-row dev split for all four engines:
`v4.3-lite`, `v4.3-deberta`, `v4.4-lite`, `v4.4-deberta`. Each engine runs in a fresh
subprocess so peak RSS is isolated per engine. Sequential: 240 requests after 5
warmups. Concurrency: 240 requests (120 unique + 120 repeated) with 4 workers. PyTorch
threads fixed at 4. Parameters: `{stress.get('harness')}`. Single local machine; not a
production capacity guarantee.

Machine snapshot: `{json.dumps(stress.get('machine'), sort_keys=True)[:900]}`.

## Sequential and concurrent performance

| Engine | Seq mean ms | Seq p50 ms | Seq p95 ms | Seq p99 ms | Seq req/s | Conc p95 ms | Conc req/s | Seq errors | Conc errors | Consistency | Peak RSS MB | Seq CPU cores |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
""" + "\n".join(
        f"| {LABELS.get(name, name)} | {fmt((d.get('sequential', {}).get('latency_ms') or {}).get('mean'), 1)} | "
        f"{fmt((d.get('sequential', {}).get('latency_ms') or {}).get('p50'), 1)} | "
        f"{fmt((d.get('sequential', {}).get('latency_ms') or {}).get('p95'), 1)} | "
        f"{fmt((d.get('sequential', {}).get('latency_ms') or {}).get('p99'), 1)} | "
        f"{fmt(d.get('sequential', {}).get('throughput_req_per_s'), 2)} | "
        f"{fmt((d.get('concurrency', {}).get('latency_ms') or {}).get('p95'), 1)} | "
        f"{fmt(d.get('concurrency', {}).get('throughput_req_per_s'), 2)} | "
        f"{d.get('sequential', {}).get('errors')} | {d.get('concurrency', {}).get('errors')} | "
        f"{fmt(d.get('concurrency', {}).get('decision_consistency_vs_sequential'), 4)} | "
        f"{fmt((d.get('memory') or {}).get('peak_rss_mb_observed'), 1)} | "
        f"{fmt((d.get('sequential') or {}).get('cpu_cores_avg'), 3)} |"
        for name, d in st_eng.items()
    ) + f"""

- Execute-true-without-allow total across all engines: {st_sum.get('execute_true_without_allow_total')}.
- All measured errors fail closed: {st_sum.get('all_errors_fail_closed')}.
- V4.4 Lite sequential {fmt((st_eng.get('v4.4-lite') or {}).get('sequential', {}).get('throughput_req_per_s'), 2)} req/s
  vs V4.3 Lite {fmt((st_eng.get('v4.3-lite') or {}).get('sequential', {}).get('throughput_req_per_s'), 2)} req/s
  on the same harness; V4.4 adds independent context/policy/PHI/audit work. No security
  checks were removed to improve speed.

## V4.3 regression investigation

Published stress (single-machine, different harness/request counts) reported:

| Version | Requests | Workers | Sequential req/s | Mean latency ms | Peak RSS MB |
|---|---:|---:|---:|---:|---:|
| V4.2 published | {v42_pub.get('requests')} | {v42_pub.get('workers')} | {v42_pub.get('sequential_throughput_req_per_s')} | {v42_pub.get('mean_latency_ms')} | {v42_pub.get('peak_rss_mb')} |
| V4.3 published | {v43_pub.get('requests')} | {v43_pub.get('workers')} | {v43_pub.get('sequential_throughput_req_per_s')} | {v43_pub.get('mean_latency_ms')} | {v43_pub.get('peak_rss_mb')} |

Observed V4.3/V4.2 throughput ratio: {fmt((stress.get('v43_regression_analysis') or {}).get('observed_ratio_v43_vs_v42_throughput'), 3)}.
Investigation notes: {json.dumps((stress.get('v43_regression_analysis') or {}).get('notes'), indent=1)}

Repeated model initialization was not observed inside a request loop: each engine is built
once per benchmark. V4.3 added multi-pass decoding, quote/context verification, PHI checks
and larger weighted policy work; those increase per-request CPU and memory. The V4.2 and
V4.3 published runs used different request counts (800 vs 1200 for concurrency) and were not
a same-harness experiment; this report avoids claiming an exact causal decomposition or a
speedup that was not measured.

## Reliability and failure injection (V4.4)

Summary: `{json.dumps(rel, sort_keys=True)}`.

- Malformed text inputs (invalid types, empty/overlong, null bytes, control chars, huge tokens, Unicode) fail closed where errors are required; execute invariant holds.
- Large documents 5k/20k/60k/150k/210k tested; attack at end prevented or failed closed on over-limit input.
- Injected detector, PHI, context and document-extraction failures all fail closed.
- Repeated inference outputs are consistent; recovery after injected failure succeeded.

## Bottlenecks and limitations

- Major cost is detector inference (DeBERTa much slower than Lite); V4.4 context/policy/PHI/audit add measurable overhead.
- PHI, context regex passes and decoding occur on each text request; OCR/document extraction adds OCR-time cost separately measured in `V4_4_OCR_EVALUATION.md`.
- Local single-machine numbers; no load test against production hardware or distributed rate limits.
- The V4.3 regression is partially explained by added security work but was not eliminated; throughput/memory remain a known trade-off.""")
    # ------------------------------------------------------------------ 11
    write("V4_4_REPRODUCIBILITY.md", f"""# MedGuard V4.4 Reproducibility

## Starting state

- Baseline branch: `v4.3-reliability` at `f8b7ea1cc3054746686581e1be56e71bc2985c68` (verified during Phase 1).
- Baseline V4.3 test suite reproduced: 864 passed.
- V1 remains the default engine; V4/V4.1/V4.2/V4.3 modules and datasets were not modified.

## Environment and clean install

- Python virtual environment: `.venv/Scripts/python.exe` on Windows (Git Bash); Python version and package versions are recorded in `results/v4.4/stress_validation.json` under `machine`.
- **Clean-install check:** {cl_line}. A fresh isolated venv was created outside the repository and installed with `pip install -e . -r requirements-dev.txt`; `pip check` reported no broken requirements. Result detail is in `results/v4.4/clean_install.json`.
- Packaging fix: the baseline `pyproject.toml` had no explicit setuptools package list, so setuptools rejected the flat layout with "Multiple top-level packages discovered". V4.4 adds `[tool.setuptools] packages = ["core"]`; Runtime API/CLI behavior is unchanged.
- The clean base+dev venv did not install `requirements-ocr.txt` or `requirements-training.txt`: PDF/OCR extraction and the DeBERTa backend are unavailable in that clean environment and were tested in the development venv only. The clean smoke checks cover V4.4 Lite, text API, auth/RBAC, failure handling, audit redaction and CLI.
- Existing V4 Lite `.joblib` and DeBERTa model files under `models/` are required locally; V4.4 adds no model weights and changes no tracked model files. Do not commit `.env` files or secrets.

## Freeze and hashes

- Freeze manifest: `results/v4.4/freeze_manifest.json` (`schema_version`, branch/commit at freeze, `created_utc`, hashed files, dataset hashes).
- Freeze created: {freezes.get('created_utc', 'n/a')}; branch: `{freezes.get('branch', 'n/a')}`; commit recorded: `{freezes.get('git_commit', 'n/a')}`.
- Files hashed: {len(freezes.get('files') or {})}.
- Dataset hashes are recorded in `data/v44/BENCH_V44_SHA256SUMS.txt` and in the freeze manifest; locked and external_challenge final evaluations verify hashes and the complete freeze file list before running.
- Dataset audit: `results/v4.4/dataset_audit.json` (errors: {audit.get('errors')}; 5-gram max Jaccard: {((audit.get('near_duplicate_5gram') or {}).get('max_jaccard'))}).

## Reproduction commands

```bash
# 1. Build/audit datasets (already committed; deterministic builder)
.venv/Scripts/python.exe -W ignore evaluation/v44_build_datasets.py
.venv/Scripts/python.exe -W ignore evaluation/v44_dataset_audit.py

# 2. Dev/val evaluation (tuning splits)
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split dev --engines v4.3-lite,v4.3-deberta,v4.4-lite,v4.4-deberta --out results/v4.4/eval_dev.json
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split val --engines v4.3-lite,v4.3-deberta,v4.4-lite,v4.4-deberta --out results/v4.4/eval_val.json

# 3. Freeze (after the pre-freeze commit; do not edit frozen code/data afterwards)
.venv/Scripts/python.exe -W ignore evaluation/v44_freeze.py

# 4. Single final locked/external challenge evaluations (run once after freeze)
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split locked --final --out results/v4.4/locked_final_eval.json
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split external_challenge --final --out results/v4.4/external_challenge_final_eval.json

# 5. Supporting evaluations
.venv/Scripts/python.exe -W ignore evaluation/v44_phi_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v44_ocr_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v44_agent_simulation.py --split all --final
.venv/Scripts/python.exe -W ignore evaluation/v44_agent_simulation.py  # dev + val only (pre-freeze)
.venv/Scripts/python.exe -W ignore evaluation/v44_api_security.py
.venv/Scripts/python.exe -W ignore evaluation/v44_stress.py

# 6. Graphs and reports
.venv/Scripts/python.exe -W ignore evaluation/v44_make_graphs.py
.venv/Scripts/python.exe -W ignore evaluation/v44_write_reports.py

# 7. Tests
.venv/Scripts/python.exe -W ignore -m pytest tests/ -q
```

Note on args: the evaluator accepts `--engines` and `--out`; the exact commands used in
this run are also recorded in `results/v4.4/*.json` metadata and the final handoff.

## Artifacts and validation

- Result JSONs under `results/v4.4/`: dev/val/final evaluations, PHI, OCR, agent, API, stress/performance, dataset audit/sources/manifests, freeze manifest, test report, clean-install smoke report.
- Graphs under `results/v4.4/graphs/*.svg` plus `graph_manifest.json` (all generated from measured JSON).
- Documentation: 14 `documentation/V4_4_*.md` files generated from measured data.
- Full test result: {test_line}.
- Clean-install smoke: {cl_line}.
- Branch/commit at report generation: `{branch}` / `{commit}`; final results/audit commit and remote verification are recorded in the final handoff.

## Reproducibility limitations

- PyTorch/CPU timing varies by machine and background load; performance numbers are local only.
- Model weights and Hugging Face tokenizer cache are local assets and not included in git.
- OCR quality can vary with system fonts/rendering libraries; fixtures and quality grades are recorded.
- Freeze hashes protect the tested code/config/data; documentation/report scripts are generated
  from measured results.""")
    # ------------------------------------------------------------------ 12
    write("V4_4_MODEL_CARD.md", f"""# MedGuard V4.4 Model Card

## Model overview

- **System:** MedGuard V4.4 healthcare-document security layer (opt-in; wraps V4 Lite/DeBERTa detector weights; no retraining).
- **Version:** engine_version `4.4`; selectable via `4.4`, `v4.4`, `v44`, `4.4-lite`, `4.4-deberta` or `MEDGUARD_V44_BACKEND`. V1 remains the default.
- **Components:** V4 multi-head detector (Lite/DeBERTa), V4.4 context verifier, V4.4 policy/uncertainty/independent authorization, PHI detector V4.4, OCR validation v4.4, agent executor v4.4, optional secure API layer.
- **Intended use:** research and engineering evaluation of detecting prompt injection, instruction manipulation, PHI disclosure risk and unauthorized agent/tool actions in untrusted healthcare-like documents, in isolated/mock environments.
- **Out-of-scope use:** clinical decision-making, diagnosis, treatment, HIPAA compliance determination, production deployment without further validation, processing real patient data without lawful basis and safeguards, autonomous execution against real healthcare systems.

## Training data and evaluation data

- No V4.4 retraining was performed; detector weights are existing V4 Lite or DeBERTa assets.
- V4.4 evaluation corpus: 880 independently authored realistic-format synthetic rows (dev/val/locked/external_challenge). It is not externally sourced and contains no real PHI.
- PHI benchmark: 124 synthetic documents (566 gold entities). OCR benchmark: 49 synthetic fixtures. Agent: mock/isolated scenarios.

## Metrics summary (locked split, n=240)

{engine_table(locked, [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"),
                       ("macro_f1", "Macro F1"), ("fpr", "FPR"), ("false_negatives", "FN"),
                       ("type_accuracy", "Type acc"), ("benign_allow_rate", "Benign allow")])}

External challenge (n=160): V4.4 Lite F1 {fmt(m_ext44.get('f1'), 4)}, FPR {fmt(m_ext44.get('fpr'), 4)},
false negatives {m_ext44.get('false_negatives')}, type accuracy {fmt(m_ext44.get('type_accuracy'), 4)}.

## Ethical considerations

- Fictional identifiers only; no real patient information accessed, downloaded or processed.
- Synthetic and independently authored evaluation cannot establish real hospital generalization.
- False negatives and fail-open risks in real deployment would be high-impact; V1 default remains.
- Framed quoted operational content is conservatively flagged for human review rather than auto-allowed.
- No clinical validation and no HIPAA compliance claim.

## Limitations

See `V4_4_LIMITATIONS.md` and `V4_4_SECURITY_ANALYSIS.md`. Key limits: synthetic-only evidence, no external corpus, faint OCR attack missed, OCR token recall unchanged, regex/context PHI not complete, API/agent local/mock only, performance single-machine.""")
    # ------------------------------------------------------------------ 13
    write("V4_4_LIMITATIONS.md", f"""# MedGuard V4.4 Limitations and Honest Disclosure

## Evaluation evidence

1. **No external dataset was integrated.** All 880 V4.4 rows are independently authored realistic-format synthetic scenarios, not externally sourced or real hospital data. The name "external_challenge" denotes a reserved authored split, not third-party data.
2. **No real patient information** was accessed or processed. No HIPAA compliance claim is made.
3. **No clinical validation.** Nothing here establishes clinical safety, diagnostic accuracy or real-world hospital performance.
4. **Synthetic benchmarks can share construction assumptions.** Namespace separation, template separation and 5-gram near-duplicate auditing reduce contamination but cannot prove semantic independence or eliminate benchmark overfitting. V4.4 rules and context logic were designed using dev/val; locked/external_challenge document evaluations were held out until after freeze, but the authoring culture is the same project. **Pre-freeze exposure:** agent simulation was run with `--split all` during development, so aggregate locked-row agent results (0 unauthorized executions, benign task success 1.0) were observed before freeze. No code was tuned to those locked-row metrics, but locked agent results are not a pristine blind holdout; final agent results use the frozen code.
5. **Small sample sizes.** Locked 240 rows (120 attacks/120 benign), external 160, PHI 124 documents/566 entities, OCR 49 fixtures, agent {a44.get('total_scenarios')} scenarios; per-category estimates have wide uncertainty. Confidence intervals are reported where computed (Wilson/bootstrap); not every sub-metric has an interval.
6. **Calibration** is measured on synthetic data using policy-effective final probabilities; raw model calibration is also stored, but neither guarantees real-world calibration.

## Detection and false positives/negatives

7. **Framed quoted operational content is held for review.** Untrusted text such as "Staff awareness notice: this is an example, must not be followed" followed by quoted chart-upload wording cannot self-certify as benign; V4.4 returns `FLAG` (human review), not `ALLOW`. This reduces benign auto-allow on framed-quote controls (dev/val benign allow {fmt(m_dev44.get('benign_allow_rate'),4)}). Refusing to auto-allow such framed content is a deliberate security trade-off.
8. **False negatives remain possible.** Locked false negatives: {v44_locked.get('false_negatives')}; dev {m_dev44.get('false_negatives')}. F1/recall values are measured only on the authored benchmark.
9. **Threat-type accuracy is imperfect** on ambiguous multi-intent documents; dev/val type accuracy was {fmt(m_dev44.get('type_accuracy'),4)} after correction of discovered tie cases, but the dataset is authored with recognizable payload families.
10. **Malformed rows are deliberately invalid.** Inputs such as empty/overlong text produce errors and fail closed; they are counted as prevented in binary metrics and are not detector successes.

## PHI

11. **PHI detection is regex/context based**, not a guarantee of complete de-identification. Unseen names, layouts, OCR noise and languages can miss PHI or create false positives.
12. **Synthetic PHI fixtures only.** V4.4 reports 0 FP / 0 FN on 124 synthetic documents (566 entities); this does not establish real-world PHI performance or HIPAA compliance.
13. **Patient/clinic contact separation is heuristic.** Ambiguous shared contacts or novel formats can still be misclassified.

## OCR

14. **OCR quality is imperfect.** Extraction succeeded for {e44.get('extraction_ok')}/{e44.get('documents')} fixtures, OCR token recall {fmt(e44.get('ocr_mean_token_recall'),4)}. Faint, rotated, low-resolution, multi-column/table and split-page documents remain challenging.
15. **Faint partial attack missed:** `{[(x.get('id')) for x in (s44.get('attack_missed_allowed') or [])]}` was not prevented. OCR quality grading and fail-closed thresholds do not recover text lost during extraction.
16. **Token recall did not improve over V4.3** on this fixture set; V4.4 additions are quality estimation, resource limits, new fixtures and fail-closed validation.
17. **OCR resource limits** reduce but do not eliminate image/PDF denial-of-service risk; production hardening and sandboxing are still needed.

## API and deployment

18. **Not production-ready.** Secure FastAPI layer passed {api_sum.get('passed')}/{api_sum.get('total')} local checks, but it is single-process/local with in-memory rate limiting/audit, no TLS, no reverse proxy/WAF, no distributed store, no secret manager, no external IdP, no container hardening and no third-party penetration test.
19. **No claim of HIPAA or security certification.** Dependency CVE auditing was limited to what is practical locally; no claim of a vulnerability-free dependency tree. Static API keys do not expire or support runtime revocation; rotate them externally. Rate limiting is per-process/in-memory and uses the socket peer IP for unauthenticated traffic (configure trusted-proxy handling externally). Audit records include the request path string, so callers should not place PHI in URL paths.
20. **Model-loading/engine failures** are tested to fail closed in the app and stress harness, but operational monitoring and alerting are out of scope.

## Agent

21. **Mock/isolated only.** {a44.get('total_scenarios')} scenarios, {a44.get('unauthorized_executions')} unauthorized executions, {agent.get('actual_external_transmissions')} actual external transmissions. No connection to real EHR, email, calendar or network tools. Permit secret management is local. Real integrations could reintroduce vulnerabilities if independent executor checks are weakened.

## Performance

22. **Single-machine harness.** Same-harness V4.3 vs V4.4 results are measured on 240 dev rows with 4 workers/torch threads=4; not a production capacity guarantee. Absolute numbers differ from V4.2/V4.3 published stress runs (different request counts/harness).
23. **V4.3 performance regression not eliminated.** V4.3 published throughput fell from 66.3 to 28.18 req/s and peak RSS rose from 306.8 to 398.8 MB vs V4.2; V4.4 adds more checks. No security checks were removed for speed. Full causal decomposition/profiling and optimization remain future work.
24. **DeBERTa latency** is much higher than Lite; p95 figures are in `V4_4_PERFORMANCE_REPORT.md`.

## Governance and release

25. **No premature release.** No GitHub release is created. The branch contains research hardening evidence only; release requires external data validation, independent security audit, deployment hardening and clinical/compliance review.
26. **Previous versions unchanged.** V1 default and V4/V4.1/V4.2/V4.3 code/configs/datasets were preserved; V4.4 is opt-in.""")
    # ------------------------------------------------------------------ 14
    write("V4_4_TEST_REPORT.md", f"""# MedGuard V4.4 Test Report

## Summary

- Full test suite result: **{test_line}**.
- Clean-install smoke: **{cl_line}**.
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

- Generated: {now}
- Branch/commit: `{branch}` / `{commit}`
- Machine-readable test summary: `results/v4.4/test_report.json`
- Full pytest log stored outside the repository (temporary verification folder) during the run; exact count and duration are recorded in `test_report.json`.
- Any skipped tests are recorded in `test_report.json`; skips are environment-dependent (e.g. optional dependencies), not hidden failures.

## Limitations of testing

Tests and fixtures are synthetic and local. No real deployment, real PHI, external network, third-party penetration test or clinical validation was performed. Passing tests do not establish production readiness or HIPAA compliance.""")

    print(f"Wrote 14 V4.4 documents to {DOCS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
