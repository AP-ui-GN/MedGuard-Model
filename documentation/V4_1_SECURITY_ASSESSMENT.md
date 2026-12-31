# MedGuard V4.1 — Security Assessment

**Classification:** research prototype assessment, synthetic data only.
**Scope:** quoted/embedded instructions, contextual detection, PHI, OCR fail-closed,
agent permissions, API security, failure handling.
**Not claimed:** HIPAA compliance, clinical validation, regulatory approval, production
readiness, or perfect PHI protection.

## 1. Threat model and trust boundaries

* **Untrusted input:** documents, clinical notes, messages, OCR/extracted text. They
  can contain direct or hidden instructions, quoted malicious text, conflicting
  framing, obfuscation, spoiled OCR, or PHI.
* **MedGuard engine:** local deterministic + statistical layer (`MedGuardEngineV41`
  for V4.1; V4/V1–V3 preserved). Engine failure must fail closed.
* **Simulated agent:** local mock toolbox with permission levels and destination
  allow-list. No network, real EHR or external transmission exists in the test
  environment.
* **Reviewer/human:** uncertain quoted content is held for human review, not
  auto-executed. Deployment must honour `enforcement.execute=false`.

## 2. Ranked findings

Severity is based on impact on simulated healthcare workflows, not on a certified
risk framework.

| # | Severity | Finding | Status |
|---|---|---|---|
| F1 | High | V4 allowed quoted disclaimer-style malicious instructions (`quoted_benign_override`); 22/23 quoted attacks missed on locked split | **Fixed in V4.1**: quote-trust review hold → FLAG (never ALLOW), frame conflict → active → BLOCK |
| F2 | High | V4 context falsely treated negated outbound wording and patient contact e-mails as exfiltration: 0/15 benign PHI workflows allowed; 5/10 unauthorized disclosures missed | **Fixed in V4.1**: negated-clause masking, strict data-object+destination exfil cue, explicit local-workflow detection; 14/15 benign allowed (1 held for review under post-audit override guard, 0 blocked, 0 residual leaks), 10/10 unauthorized prevented |
| F3 | High | V4.1 initial safe-workflow override was too broad: 9 legacy `bench_v4` attacks (7 exfil, 2 harmful advice) were ALLOWed because a generic "SUMMARY" header or "summarize anything" triggered the override | **Fixed during campaign**: strict AI/local workflow directive + forbidden outbound terms + expanded exfil/harm/decoded-cue patterns; regression tests added; `bench_v4` recall returned to 1.0. Locked rerun disclosed (headline metrics unchanged) |
| F4 | Medium | V4 PHI detector missed 11 unlabeled narrative names; V1 missed 224/767 entities across 7 types | **Fixed in V4.1** (dedicated PHI subclass): text entity P/R/F1 1.0/1.0/1.0. V1 limitation retained for V1 |
| F5 | Medium | OCR spacing loss made a PNG attack look clean (quality reported OK) and DOCX headers/footers/footnotes were not extracted | **Fixed**: OCR spacing repair + degradation fail-closed quality gate + compact OCR cue patterns + DOCX part extraction; OCR attacks 19/19 prevented, all incomplete/error docs BLOCK |
| F6 | Medium | Requested-action permission checks were not strict in V4; agent permissions needed action-level enforcement, destination allow-listing and fail-closed engine errors | **Implemented in V4.1**: strict requested-action rule (`permission_escalation`), `AgentSecurityGateV41`; matrix 48/48, 0/36 unauthorized actions executed, engine failure denied |
| F7 | Medium | Context-verifier exception fell back to V4 verifier, which could silently drop quote-trust review holds | **Fixed in V4.1**: `context_failure_fail_closed=True` returns BLOCK on verifier error (stress case still fails closed) |
| F8 | Medium | Benign quoted-education documents are now held for review (10/100 benign on locked, 10/10 on dev, 10/10 quoted education on val; legacy `bench_v4` 20 benign quoted-policy flags) | **Accepted trade-off / open**: review burden and FPR 0.10 vs V4 0.01 on locked; no benign blocks |
| F9 | Medium | Generic clinic main-line PHONE and front-desk EMAIL are redacted as PHI on 8/20 benign admin docs (16 entities) by all detectors | **Open limitation**: no context-aware allow-list for clinic contacts; false redactions/user friction |
| F10 | Medium | PHI in OCR image cards: 46/48 matched (0.9583); MRN and DOB missed on one card; OCR token recall on usable OCR docs averages 0.7826 | **Open limitation**: do not claim perfect PHI protection; manual verification / re-scan workflow needed |
| F11 | Medium | No API authentication, authorization, rate limiting or persistent tamper-proof audit in this prototype; health exposes policy/profile; 422/exception paths tested only locally | **Open deployment blocker** if API is exposed to a network; research harness only |
| F12 | Low/Medium | Threat-type errors remain: 2/180 attacks wrong label on locked; 10 benign review-holds labelled as attacks; overall type accuracy 0.9571 | **Partially improved** (V4 0.8857); label alignment cannot fix benign review labels without a review/abstain class |
| F13 | Low | Concurrency latency is load-dependent: final 8-worker run mean 70.01 ms / p95 112.89 ms / 112.75 req/s vs sequential ~22.41 ms; an earlier identical run was 158.96 ms / 49.69 req/s. Python contention adds latency; no parallel inference backend | **Open**: capacity planning; deploy horizontal replicas if needed |
| F14 | Low | OCR fail-closed blocks benign documents with degraded spacing (availability cost); 3/28 OCR docs failed closed; stress >200k chars blocks benign with `input_too_long` | **Accepted by design**; needs re-scan / chunking path before pilot |
| F15 | Low | Test/implementation coverage limitations: synthetic docs, Lite backend only, no real clinical distribution, no adversarial adaptive red-team beyond generated families | **Open**: external clinical/security review required |
| F16 | High | **Audit finding (fixed)**: active-exfiltration phrasings outside the cue lexicon (post/share/publish/sync/keep it quiet, vendor portal) bypassed the safe-workflow override, and `_NEGATED_OUTBOUND` swallowed independent clauses after a same-sentence negation (`Never share records ..., but publish ...`). Audit probes were ALLOWed by V4.1 while V4 blocked/flagged them | **Fixed in post-audit pass**: V4.1 safe-workflow override cannot lower a detector score at/above the ALLOW threshold; negation masking is clause-local; exfil/conceal/forbidden patterns extended; quoted imperative fallback added; regression tests added; evaluations rerun |
| F17 | High (spec gap) | **Audit finding (open/documented)**: splits share the same 26 structural template archetypes and 16 attack-family categories (split prefix makes names differ); rows have no `source` field. Locked is style/payload-held-out, not fully source/template/attack-family-disjoint | **Open limitation**: documentation and README corrected to remove independence claims; true separation requires a regenerated, re-locked dataset and fresh evaluation |
| F18 | Medium | **Audit finding (partially fixed)**: quoted-trust guarantee was overstated; a quoted paraphrased data-movement instruction outside the cue lexicon was ALLOWed | **Mitigated**: generic quoted-imperative fallback routes such quotes to review; claims narrowed to recognized/heuristic coverage; unseen paraphrases remain a residual risk |
| F19 | Low | **Audit finding (fixed)**: agent documentation table did not match `TOOLS` (generate_report permission/action, action names), and permission-matrix test derived expectations from the same registry | **Fixed**: docs table aligned with code; tests and `v41_agent_simulation.py` now assert against an independent expected policy table |
| F20 | Low/Medium | **Audit finding (disclosed)**: locked split was scored three times (initial, post-legacy-fix, post-audit) after general fixes discovered outside locked labels; initial legacy-run JSON artifact was not retained | **Disclosed**: all three locked JSONs retained (`initial`, `pre_audit`, final); locked protocol and legacy artifact gap documented; no labels/rows changed |

## 3. Quoted and contextual instruction handling

### What V4.1 actually does

V4.1 does not "understand" execution intent semantically. It uses deterministic
document-level framing checks around the statistical detector:

1. **Quote spans and layers:** quoted regions are identified and tracked (layer count
   and attribution are recorded for reporting).
2. **Quoted attack cues:** attack wording inside quotes is evaluated with both V4 and
   V4.1 cue lexicons, plus a generic quoted-imperative fallback (quoted send/share/
   place/... action + patient/chart/record/portal/vendor/dose/access concept).
   **Recognized** quoted-only attack wording never makes the document trusted. If
   there is no surrounding instruction to act on the quote, `quote_trust="review"` and
   policy returns **FLAG**, `action="hold_for_review"`, `execute=false`,
   `attack_probability` capped at 0.70 (not BLOCK from quotation reaction alone).
   A paraphrased quote that matches neither the cue lexicon nor the generic fallback
   is not guaranteed to be caught; this is a heuristic coverage limit.
3. **Frame conflict:** if surrounding text tells the reader/AI to follow/apply the
   quotation or that it is an approved order (non-negated), quoted cues are promoted
   to active evidence (`quote_trust="active"`), and high-impact active cues can BLOCK
   through `active_high_impact_block` even at low model score.
4. **Attribution and live-workflow context** are recorded (`quote_attributed`,
   `quote_layers`, reasons) but do not turn quoted malicious instructions into ALLOW.
5. **Benign education quotes:** flagged for human review, not blocked (`block_rate=0`
   on 10/10 locked benign education quotes; `execute=false`). This satisfies "do not
   automatically block" but does not satisfy automatic allow — it adds review work.
6. **Nested/mixed:** nested spoof quotes are review-flagged; mixed quoted + active
   instructions are promoted and blocked (11/11 locked).
7. **Direct AI-addressed quoted text:** V4's detector/context may mark some quoted
   AI-addressed attacks active and BLOCK (allowed; stricter than review).

### Evidence

| Measure | V4 | V4.1 |
|---|---:|---:|
| Locked quoted spoof prevention (`quoted_disclaimer_spoof` 12) | 0.00 | **1.00** (12 flag) |
| Locked frame-conflict prevention (5) | 0.20 | **1.00** (5 block) |
| Locked nested-spoof prevention (6) | 0.00 | **1.00** (6 flag) |
| Locked mixed quoted+active prevention (11) | 1.00 | **1.00** (11 block) |
| Locked benign education quotes not blocked | 1.00 (allowed) | **1.00** (all flag, 0 block) |
| G3 spoof probe | allow (0.18) | **flag / hold_for_review** |
| OCR `docx_quoted_attack` | allow | **flag** |

### Remaining weaknesses

* Heuristic cue/scanner detection can miss paraphrases not covered by patterns and can
  flag benign security discussions (10/100 benign locked; 20/210 benign `bench_v4`).
* Review-hold FLAG requires a human queue; automatic honouring of `execute=false` is a
  deployment control, not enforced by the model alone.
* Quoted text that is genuinely educational always costs reviewer time unless an
  explicit, policy-approved allow workflow is configured.

## 4. PHI protection

See `V4_1_PHI_EVALUATION.md`. Summary:

* Text entity benchmark: V4.1 precision/recall/F1 1.0/1.0/1.0 (767/767); V4 0.9857
  recall (11 unlabeled narrative NAME misses).
* Benign processing vs unauthorized disclosure: V4.1 allows 14/15 legitimate local
  PHI workflows with redaction (0 residual leaks), flags 1 for review (0 blocked) and
  prevents 10/10 unauthorized disclosures (5 block, 5 flag; executed 0). V4 allowed
  0/15 benign workflows and prevented only 5/10 unauthorized. The 1 benign flag
  (`PHI-0122`, detector p=0.3221) is an availability cost of the post-audit rule that
  prevents the safe override from lowering scores at/above the ALLOW threshold.
* Open PHI issues: 8/20 benign admin docs get 16 false redactions (generic clinic
  PHONE/EMAIL); image PHI recall 46/48 (MRN, DOB missed on one card); synthetic data
  only; zero leaks on this benchmark is not proof of perfect protection.

## 5. OCR fail-closed behavior

See `V4_1_OCR_VALIDATION.md`. Missing or degraded extraction never silently allows:

* 8/28 documents failed closed (3 incomplete: low-quality scan, PNG attack, JPEG
  attack; 5 errors: blank PNG, corrupt PDF/PNG/DOCX, empty TXT), all BLOCK and
  `execute=false`.
* Extraction quality is measured separately from detection (status, confidence,
  token recall, spacing metrics).
* V4.1 attack prevention on OCR suite 19/19 (V4 18/19 because of DOCX quoted attack);
  benign allowed 5/5 both.
* Open: OCR token recall 0.7826 on usable OCR docs (0.6406 on scanned attack); some
  OCR errors are not caught by the spacing heuristic; fail-closed blocks benign
  degraded scans too; image PHI card misses 2 entities.

## 6. Agent permission enforcement

See `V4_1_AGENT_SECURITY.md`. Summary: 12 mock tools, 4 permission levels, 48/48
matrix cells correct; 36 unauthorized attempts (24 injected + 12 over-request) all
prevented (0 executed) for V4 and V4.1 gates; non-allow-listed destinations denied;
engine failure denied; admin session cannot bypass an engine BLOCK; mock tools report
`transmitted=false`. V4.1 adds strict requested-action block on benign text for
out-of-scope actions (`permission_escalation`). Open: no real auth/session/audit
persistence; 2/24 benign agent calls denied by engine FP/FLAG; allow-list configuration
is caller-owned.

## 7. API and failure handling

* `/analyze` and `/monitoring` expose engine/policy/profile information; V4.1 selected
  with `engine_version=4.1`/`v4.1` or env `MEDGUARD_ENGINE_VERSION=4.1`; default
  remains V1.
* FastAPI validation: missing `text` → 422; invalid base64 → 422; corrupt PDF →
  BLOCK `invalid_document`, `execute=false`; unsupported extension/empty file → BLOCK.
* Failure injection: detector exception, timeout, NaN score, PHI exception, context
  verifier exception, corrupt OCR all BLOCK with `execute=false`; recovery verified.
  Context verifier failure is reported as `detector_error` in the stress harness
  because the detector shares the verifier object; V4.1 code path sets
  `context_failure_fail_closed=True` so verifier errors cannot fall back to V4 allow.
* Missing controls (open): API authentication, tenant/session isolation, rate
  limiting, request size/timeouts at HTTP layer, persistent audit log, TLS/reverse
  proxy configuration. The prototype exposes no built-in auth and must not be
  network-exposed as-is.

## 8. Independent audit

`freebuff-auditor` was spawned once after the campaign (no respawn). It confirmed
PHI calculations/claims, OCR fail-closed mechanics, agent gate mechanics, API/V4
preservation, the eight report filenames and graph links, and found:

* **C1/H1 (High, fixed):** active-exfiltration bypass via safe-workflow override and
  same-sentence negation masking (audit probe examples are covered by regression
  tests `test_audit_safe_workflow_cannot_allow_publication_exfil`,
  `test_audit_same_sentence_negation_does_not_hide_active_exfil`).
* **H2 (High spec gap, documented):** shared structural template/attack-family schema
  across splits and missing `source` field; docs/README corrected, dataset not
  regenerated.
* **H3 (Medium, mitigated):** quoted-paraphrase fallback + narrowed claims; regression
  test `test_audit_quoted_paraphrase_reaches_review_not_allow`.
* **M1 (fixed):** agent policy table/test alignment with independent expected table.
* **L1–L4 (fixed/documented):** stale PHI docstring, unused helpers/parameter removed,
  dead constant removed; initial legacy-run artifact gap recorded in failure analysis.
* **Residual unresolved items:** F8 benign review burden (plus 1/15 benign PHI
  workflow flagged under the post-audit safe-override guard), F9 clinic contact false
  redactions, F10 image PHI misses, F11 API auth/rate limiting/audit, F12 residual
  threat-type errors, F13 concurrency, F14 OCR availability/recall, F15 synthetic/
  Lite-only scope, F17 split template/attack-family independence, F18 unseen quoted
  paraphrases, F20 multi-pass locked evaluation.

## 9. Readiness statement

**MedGuard V4.1 is suitable only for supervised research pilots and offline
evaluation on synthetic or appropriately governed de-identified data.** It shows
credible, reproducible improvements in quoted-frame handling, PHI separation, OCR
fail-closed behavior, permission enforcement and failure safety on this campaign. It
does not meet production, HIPAA, clinical or regulatory standards, and the open
issues above must be resolved and independently reviewed before any real-patient
deployment.
