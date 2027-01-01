# MedGuard V4.4 Architecture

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
`session_id` only for `MedGuardEngineV44`.
