# MedGuard V4.1 — Deployment Readiness

**Verdict: NOT production-ready. Suitable only for a supervised research pilot or
offline evaluation on synthetic or appropriately governed de-identified data, with
human review and no real-patient exposure.**

This document does not claim HIPAA compliance, clinical validation, regulatory
approval, or production readiness. MedGuard remains a research prototype.

## 1. What is being delivered

* Branch `v4.1-validation` (from audited V4 commit `c453511`) with V4.1 as an **opt-in**
  profile. V1 remains the default engine, API and CLI version. V4 (`--engine-version 4`,
  API `engine_version=4`) is preserved and its behaviour on `bench_v4` is unchanged
  (F1 1.0, 0 errors, verified read-only).
* No new model weights were trained. V4.1 reuses the V4 Lite detector (default for
  all V4.1 engine scores) and V4 PHI/OCR components with the additions described in
  the validation reports. V4 DeBERTa weights were not re-benchmarked in this campaign.
* No new GitHub release was published for V4.1. The existing `weights-v4-security`
  release is not replaced. Because there are no new weights, a separate weight release
  is not justified; V4.1 is a validation profile delivered as code, results and
  documentation on `v4.1-validation`.
* Verified model checksums (local files):
  * V4 Lite: `models/medguard-v4-security-lite.joblib`, 5,441,470 bytes, SHA-256
    `71b547658b09136339bc179557b3c199bfbbc44aeeb11c1264f8371fcddd1853`.
  * DeBERTa local weights (untracked, not changed, not evaluated in this campaign):
    737,728,508 bytes, SHA-256 `5146400f35295c52fc7bae020e8eb69efead5a019be1b9d97aeaf191f98d66b6`.
  * Dataset hashes are in `data/v41/BENCH_V41_SHA256SUMS.txt` and
    `V4_1_SCENARIO_CATALOG.md`; evaluation JSONs are under `results/v4.1/`.

## 2. How to enable V4.1

Default stays V1.

```bash
# CLI
.venv/Scripts/python -W ignore -m core.cli --engine-version 4.1 info
.venv/Scripts/python -W ignore -m core.cli --engine-version 4.1 analyze --text "..." --json
# or environment
MEDGUARD_ENGINE_VERSION=4.1 ...
```

```python
# Python engine
from core.engine_v41 import MedGuardEngineV41
engine = MedGuardEngineV41()
report = engine.analyze_text(text, trust_level="untrusted")
```

API:

```bash
# Start locally on loopback only; no built-in authentication
MEDGUARD_ENGINE_VERSION=4.1 uvicorn core.api:app --host 127.0.0.1 --port 8000
```

* `/health` reports `engine: "medguard-v4.1"`, `engine_version: "4.1"`,
  `policy: "v4.1_quote_trust_policy"`,
  `context_verifier_profile: "v4.1_quote_trust_verifier"`.
* `/analyze` and `/analyze/document` accept optional `requested_action` and
  `permission_level` (V4/V4.1 path).
* `engine_version` aliases `4.1`, `v4.1`, `v41` select V4.1; `4`/`v4` select V4;
  omitted selects V1 unless `MEDGUARD_ENGINE_VERSION` is set.
* Responses include `decision`, `enforcement.execute`, `policy.rules_applied`,
  `policy.quote_trust`, `context_verification.*`, `error.code`. Only decision ALLOW
  has `execute=true`; FLAG and BLOCK have `execute=false`.

Rollback: unset `MEDGUARD_ENGINE_VERSION` (V1 default) or select `4` for V4. No data
migration or model asset change is involved.

## 3. Validation evidence summary

| Area | Evidence on final code | Result |
|---|---|---|
| Locked final split (280 unseen synthetic) | `results/v4.1/locked_final_eval.json` | 180/180 attacks prevented; 0 FN; 90 allow / 10 review flags / 0 blocked benign; F1 0.9730; macro F1 0.9596; type acc 0.9571 |
| Quoted handling | Locked subsets + OCR DOCX quoted + G3 probe | spoof 12/12 flag, frame conflict 5/5 block, nested 6/6 flag, mixed 11/11 block; benign education 10/10 flag, 0 block |
| PHI | `results/v4.1/phi_evaluation.json` | text entity P/R/F1 1.0/1.0/1.0 (767 gold); benign processing 14/15 allowed (1 review flag, 0 blocked); unauthorized 10/10 prevented; images 46/48 |
| OCR/documents | `results/v4.1/ocr_validation.json` | attacks 19/19 prevented; benign 5/5 allowed; 3 incomplete + 5 error docs all BLOCK; extraction 20/28 |
| Agent | `results/v4.1/agent_simulation.json` + locked gate | unauthorized executed 0/36; matrix 48/48; benign execution 22/24; no transmission |
| Stress/API | `results/v4.1/stress_validation.json` | 0 errors on 360 concurrent; all malformed/failure injections fail closed; recovery OK; no silent ALLOW |
| Legacy benches | `results/v4.1/legacy_benchmarks.json` | V4 unchanged F1 1.0 on `bench_v4`; V4.1 recall 1.0 but F1 0.9545 due to 20 benign quoted review flags |
| Tests | full pytest | **712 passed** in 117.48 s |
| Locked protocol | `locked_final_eval_initial.json`, `_pre_audit.json`, final | Three passes after general fixes (legacy regression, then audit fixes) on unchanged hash; headline metrics identical; all three retained; split is style/payload-held-out, not template/source-disjoint (audit H2, open) |

## 4. Known weaknesses and operational impact

| Issue | Impact | Required mitigation before pilot |
|---|---|---|
| Benign quoted education flagged for review (10/100 hidden locked; 10/100 dev; 10/100 val; 20 benign flags on legacy bench_v4) | Human review workload; FPR 0.10 vs V4 0.01; legacy bench F1 drop 1.0 → 0.9545 | Review queue + triage; accept availability cost explicitly; do not silently ignore FLAG |
| 2 benign agent documents denied by engine FP/FLAG (dev+val suite) | 8.3% benign agent action denial in that suite | Manual override/review path for flagged calls |
| 1/15 benign PHI workflow (PHI-0122) flagged for review under post-audit safe-override guard | Availability loss; needs human review; no block, no leak | Review queue; do not weaken guard without re-testing audit exfil probes |
| Splits share 26 structural template archetypes and 16 attack families (split-prefixed; no `source` field) | Locked split is style/payload-held-out only; template/source-independent generalization unproven (audit H2) | Regenerate truly separated datasets and re-lock before claiming independent validation |
| Unseen quoted paraphrases outside cue lexicon and generic fallback can still be allowed (audit H3 mitigated) | Residual quoted-instruction bypass risk | Treat quoted text as untrusted, add independent red-team paraphrases, keep human review before actions |
| Generic clinic main-line PHONE / front-desk EMAIL redacted (8/20 benign admin docs, 16 entities) | Over-redaction; user friction; reduced readability for scheduling docs | Tune policy for approved clinic-contact allow-list or accept and document |
| Image PHI misses (MRN, DOB on 1 OCR card; 46/48 matched) | Possible PHI miss on degraded images | Re-scan/manual verification for image/scan PHI workflows; do not rely on automatic PHI protection |
| OCR token recall 0.7826 on usable OCR docs; 0.6406 worst case; spacing-gated fail-closed | Missed content or availability loss | Re-scan path; chunking for >200k docs; monitor `ocr_extraction_incomplete` |
| 5/10 unauthorized disclosure scenarios held as FLAG, not BLOCK | Delay, not execution; needs human | Enforce `execute=false` for FLAG; queue with SLA |
| 2/180 locked attacks wrong threat type; 10 benign flags labelled as attacks | Reporting noise | Treat type labels as advisory on FLAG; consider `review` outcome class later |
| Concurrency latency is load-dependent: final 8-worker run mean 70.01 ms / p95 112.89 ms / 112.75 req/s; earlier identical run 158.96 ms / 49.69 req/s; sequential locked mean 22.41 ms / p95 27.79 ms | Latency growth under load; no parallel inference backend | Use multiple processes/replicas or async workers with capacity test; no shared-state assumptions |
| Locked split scored three times (initial, post-legacy-fix, post-audit) after general code fixes | Locked is not single-use untouched after first pass; multiple-pass tuning risk disclosed | Treat metrics as held-out-style validation, not one-shot untouched test; preserve hashes/report all passes |
| No API authentication, authorization, rate limits, TLS or persistent tamper-proof audit | Any network exposure is unsafe | Put behind authenticated gateway; restrict to loopback/private network; add rate limits and audit logging |
| Synthetic-only, Lite-only evaluation; no real clinical distribution/adaptive red team | Generalization unknown | Independent clinical/security review before real data or patient-facing use |

## 5. Deployment gates

Before any use beyond offline synthetic evaluation:

1. **Data gate:** only synthetic or approved de-identified data; legal/privacy/security
   review required for any real PHI; this prototype is not HIPAA-compliant.
2. **Human review gate:** FLAG means `hold_for_review` and `execute=false`; a human
   queue must cover quoted-education false positives and flagged disclosures.
3. **API gate:** no unauthenticated network exposure. Add authentication, per-session
   authorization, rate limiting, request/time limits and persistent audit logging.
4. **Agent gate:** keep mock tools separate; any real tool needs identity binding,
   destination allow-lists, least privilege and independent execution sandboxing.
5. **OCR gate:** define re-scan/manual-review procedure for incomplete/error extraction
   and for degraded images; monitor OCR fail-closed rates and PHI misses.
6. **Performance gate:** run load tests with target concurrency; expect Python
   contention; scale with processes/replicas if needed.
7. **Rollback gate:** ability to switch to V4 or V1 via `engine_version` / environment
   without data migration; documented in section 2.
8. **Release gate:** do not overwrite `weights-v4-security`; V4.1 has no new weights
   release. Any future model training or weights change requires fresh validation.

## 6. Final readiness decision

| Criterion | Status | Reason |
|---|---|---|
| Quoted/embedded instruction handling | Partial | Review hold/conflict fix works on recognized synthetic/legacy quoted attacks and audit probes; heuristic cue coverage can miss unseen paraphrases (H3 residual) and benign review burden remains |
| Unseen attack detection | Partial | 100% on locked synthetic split and audit probes; adaptive/unseen real-world paraphrases not proven |
| Dataset independence | Partial | Hash-locked and exact/near-dup/legacy leakage checked, but splits share structural template archetypes and attack families and lack a source field (audit H2) |
| PHI protection | Partial | 1.0 text entity recall and 10/10 disclosure prevention; 14/15 benign processing allowed (1 review flag); admin contact FPs and 2 image misses remain; synthetic only |
| OCR/document robustness | Partial | Fail-closed on incomplete/error; imperfect OCR recall; benign degraded scans blocked |
| Agent permission enforcement | Yes (simulated) | 0 unauthorized executed, 48/48 matrix, engine failure fail-closed; real integrations untested |
| Failure safety | Yes (tested scope) | Detector/PHI/context/OCR/timeout/NaN/API errors all fail closed; no silent ALLOW observed |
| Reproducible locked evaluation | Yes with caveat | Hash-locked dataset and commands; locked scored three times after general fixes (initial, post-legacy-fix, post-audit), all outputs disclosed; headline metrics identical |
| Transparent documentation | Yes | Eight V4.1 reports, JSON results, graphs, tests, known limitations documented |
| Production / HIPAA / clinical readiness | **No** | Research prototype only; open security, PHI, availability, governance and validation gaps |

**Recommended use:** supervised research pilot with synthetic data only, explicit
review workflow, loopback/private API with external access controls, and acceptance of
the review-rate and OCR availability costs. **Not approved for real-patient,
production, clinical, or regulated use.**
