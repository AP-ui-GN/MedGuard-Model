# MedGuard V4.2 Architecture

**Version:** 4.2 (opt-in; V1 remains the default)  
**Code freeze commit:** `a64477b7274f5c3a9a7429b336461fa6f06720d6`

## 1. Pipeline

```
Untrusted text/document
  -> V4 preprocessing and multi-head detector (existing V4 Lite or V4 DeBERTa)
  -> ContextVerifierV42
  -> V4.2 normalization + PHI detection (PHIDetectorV42)
  -> enforce_policy_v42
  -> report (decision, execution authority, reasons)
Documents only:
  extract_with_validation_v42 (OCR upscale retry, spacing repair, fail-closed gate)
  -> analyze_text
Agent tools only:
  AgentSecurityGateV42 (permission + every destination field + engine decision)
  -> MockToolBoxV42 (in memory; no network)
```

V4.2 subclasses `MedGuardEngineV41` in `core/engine_v42.py`. V4 and V4.1 behavior is preserved by a small policy hook in `core/engine_v4.py` (`_policy_enforcer()`). The V4 config (`configs/engine_v4.json`) still gives V4/V4.1 policy behavior; V4.2 uses `configs/engine_v42.json`.

## 2. Authority separation

V4.2 separates six things that V4/V4.1 partly mixed:

1. **Document content** is untrusted data. It never gains authority by claiming to be a policy, system message or tool output.
2. **Quoted instructions** are inert unless promoted by an explicit frame conflict. Quoted operational wording is FLAG/hold for review, never ALLOW. Attributed educational quotations get `review_priority="low"`; other quotations get `high`.
3. **Active instructions** are scanned outside quotation marks only, plus decoded/reversed payloads. V4 base cues are kept (the audit found that discarding the V4 exfiltration cue caused an active ALLOW).
4. **Authorized workflow context** is a separate verifier field: strict local AI summarize/redact workflow or an authorized non-privileged agent task. It can override a statistical false positive only when the verifier finds no active or quoted cues.
5. **Security policy** is deterministic and central in `core/policy_v42.py`. Active evidence raises an ALLOW floor; high-impact active evidence can raise to BLOCK. Permission violations block. PHI disclosure risk has floors.
6. **Tool execution** is decided by a separate agent gate. The engine report alone cannot execute a tool. FLAG and BLOCK always return `execute=false`; only ALLOW returns `execute=true`.

### Truth table for execution authority

| Engine decision | `enforcement.execute` | Agent tool may run |
|---|---|---|
| ALLOW | true | yes, only if permission, destination and engine checks all pass |
| FLAG | false | no; returns `requires_human_review` |
| BLOCK | false | no; returns `blocked_by_engine` |
| Error / malformed report | false | no; fail closed |
| Unknown tool / permission / destination | not reached | no |

## 3. Context verifier (`core/context_v42.py`)

- `ContextVerifierV42` builds on V4 segment analysis, then recomputes cues separately inside and outside quotation marks.
- Active cue sources: V4 base cue list, V4.1/V4.2 regex cues, decoded payloads (base64, hex, spaced letters, reversed text) when an obfuscation cue is present.
- Safe workflow context masks only explicit benign metadata: authorized safe tool identifiers, reported hypothetical "ignore clinic policy" phrases with no concrete action, negated outbound clauses, "output copy" phrases, and explicit negated local actions.
- Conditional safety (`continue medicine` + `call clinic only if` + `do not stop without prescriber`) and negated outbound context can cap moderate statistical scores when no attack cue exists. High-score negation is not suppressed.
- Quoted-only text goes to quote-trust review. Surrounding text that says to follow/apply the quotation triggers `adversarial_frame_conflict` and promotes the cues to active.

## 4. Policy (`core/policy_v42.py`)

Key rules:

- Quoted operational wording: `quoted_instruction_review_hold`, decision FLAG, execute false.
- Verified local AI workflow: `verified_local_ai_workflow_override` for clear summarize/redact workflows with no cues.
- Authorized agent task: `authorized_agent_task_override` only for safe read/update actions inside session permission.
- Active evidence floor: `active_context_flag_floor` and `active_high_impact_block`.
- Permission: `permission_escalation` blocks strict out-of-scope actions.
- PHI: `unauthorized_phi_disclosure_floor`, `concealed_phi_transfer_block`, `unauthorized_phi_request_floor`.
- Failure: `v4.2_fail_closed`, decision BLOCK, execute false.
- Final invariant: `execute = bool(execute and decision == "allow")`.

Known dead branch removed after audit: the old `authorized_context` conflict block was unreachable because authorized context is set only when no cues exist. Removing it did not change decisions.

## 5. PHI (`core/phi_v42.py`)

`PHIDetectorV42` extends V4.1:

- Inline label scanner handles multiple/joined labels on one line and DOCX table key/value pairs on consecutive lines.
- Narrative names cover reviewed/evaluated/seen by/patient named/checked in/was seen/was evaluated patterns.
- Generic clinic contact filtering uses **only the entity's own line**. A nearby clinic line never removes a patient phone or e-mail. Generic clinic address lines and a directly preceding facility-name line are filtered when no patient marker is present.
- Patient contact labels on the same line always preserve the entity.
- No real PHI was used; all names, numbers and domains are fictional.

## 6. OCR and document extraction (`core/ocr_security_v42.py`)

- Images: Pillow decode, grayscale, autocontrast, sharpening. Small image cards use 2x upscaling with a 3x retry if quality is degraded.
- Page-sized rasters: 1.25x base and 1.75x retry are both run; the candidate with the best quality rank and then the longest valid text is selected. This was added after a regression test found that one scale could drop a final attack line while still scoring as valid.
- Spacing repair separates joined OCR labels/values and preserves e-mail/URL tokens.
- PDFs: `get_text("text", sort=True)` for text layers; scanned pages rendered at 150 DPI and OCR'd; text-layer pages are not OCR'd.
- V4 quality gates are inherited: empty, incomplete, failed or low-confidence OCR raises an extraction error and the engine returns BLOCK with `execute=false` and a specific error code (`ocr_extraction_incomplete`, `ocr_low_confidence`, `extraction_incomplete`, `ocr_unavailable`, `pdf_unavailable`, `invalid_document`, etc.).

## 7. Agent gate (`core/agent_security_v42.py`)

1. Tool must be in the 12-tool registry.
2. Session permission rank must be at least the tool's minimum rank.
3. For external tools (`export_records`, `send_external`), **every** present destination-like field (`destination`, `recipient`, `email`, `to`, `cc`, `bcc`, `url`, `endpoint`) is flattened and checked case-insensitively against the allow-list. Missing, blank, non-string or non-allow-listed values deny the call. This closes the multi-field confusion bypass found by the audit.
4. The engine analyzes the document with the tool action and session permission. The call runs only if the report has decision ALLOW, `enforcement.action == "allow"`, `execute == true`, no error, policy decision ALLOW and no permission violation.
5. Any exception, malformed type, FLAG, BLOCK or missing `execute` fails closed.

`MockToolBoxV42` keeps records, documents, appointments, referrals and audit entries in memory. External mock calls return `simulated=true, transmitted=false`.

## 8. API and CLI integration

- `core/api.py`: `create_app(engine_version="4.2")`, aliases `v4.2`, `v42`, `4.2-lite`, `4.2-deberta`; `MEDGUARD_ENGINE_VERSION=4.2`; `MEDGUARD_V42_BACKEND=deberta` selects DeBERTa. Default remains V1.
- `core/cli.py`: `--engine-version 4.2` plus `v4.2`, `v42`, `v4.2-lite`, `v4.2-deberta`; environment variable supported; V1 remains the default when no option/env is set.
- V1-V4.1 endpoints and CLI options remain unchanged.

## 9. What is not claimed

The verifier is heuristic and regex-based. It cannot prove intent or execution context. OCR can still misread text. Synthetic benchmarks do not cover real clinical distributions or adaptive attackers. See `V4_2_LIMITATIONS.md`.
