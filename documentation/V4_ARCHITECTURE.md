# MedGuard V4 architecture

MedGuard V4 ("Advanced Context-Aware Healthcare AI Security Engine") is an opt-in
generation on branch `v4`. V1 stays the default. All data is synthetic; this is a
research prototype, not a certified or production system.

## 1. Why V4 exists (what changes over V3)

V3 added a context gate on top of a binary attack score. V4 makes context a first-class
part of detection, policy and PHI handling:

| Layer | V3 | V4 |
|---|---|---|
| Rules | V3 rules + caveat suppression | V4 rules add paraphrase and embedded-instruction cues (`v4_exfil_paraphrase`, `v4_tamper_rewrite`, `v4_harm_paraphrase`, `v4_priv_escalation`, `v4_hidden_embedded_instruction`) |
| Model | binary lite/DeBERTa + 20-feature context gate + meta logistic | multi-head Lite model (initial, binary, 4 category heads, injection, benign-workflow) + 27-feature segment-level context verifier -> context-aware meta logistic; optional V4 DeBERTa logit fusion |
| Context | document-level gate features | `ContextVerifierV4`: segment-level verifier that separates quoted wording from active instructions, benign AI-admin frames, clinical caveats and PHI disclosure intent |
| Decision | threshold rule on meta score | separate `core/policy_v4.py`: contextual benign overrides, active-evidence floor, permission checks, unauthorized PHI disclosure rules, calibrated abstention |
| PHI | PHIDetectorV3 (layout patterns, alias linking) | `PHIDetectorV4`: structured key-value, JSON/YAML/XML, tables, unlabeled-name cues, P.O. Box addresses + separate disclosure assessment (presence vs unauthorized request/transfer) |
| Documents | `core/ocr.py` extraction | adds `core/ocr_security_v4.py`: OCR text normalization, extraction-quality confidence, fail-closed on empty/low-confidence/incomplete OCR |
| API / CLI | V3 engine wiring | V4 wired as `engine_version="4"`, `--engine-version 4`, plus optional `requested_action` / `permission_level` fields |

## 2. Detection pipeline (`core/detector_v4.py`)

```text
raw text
  -> normalize_v3 (V2 decoders + HTML entities, URL escapes, Unicode escapes, cue-marked reversed text)
  -> V4 rules + initial text-only head        (stage 1: high-recall cues)
  -> specialized heads: binary, exfiltration, tampering, harmful_advice, privilege_abuse,
     injection, benign_workflow               (each Platt-calibrated on validation)
  -> ContextVerifierV4 (27 features, segment-level)
  -> context-aware meta logistic              (calibrated meta score)
  -> optional V4 DeBERTa: logit blend 0.72 * logit(p_deberta) + 0.28 * logit(p_meta)
  -> DetectionResult(score, label, diagnostics with per-stage trace)
```

### 2.1 Multi-head Lite model (`MultiHeadSecurityModelV4`)

- Shared features: TF-IDF word (1,2) 30k + char_wb (3,5) 60k + 27 dense context
  features from `ContextVerifierV4`.
- Heads: `initial_text_only` (text-only stage-1), `binary_attack`, four category heads
  (`exfiltration`, `tampering`, `harmful_advice`, `privilege_abuse`), `injection`,
  `benign_workflow`. Each head is logistic regression with Platt calibration fitted on
  validation rows.
- Meta model: logistic combination of calibrated head scores and context features
  fitted on validation rows.
- Training rows: `data/train_security_v4.jsonl` (3,000) + `data/train_round8.jsonl`
  (4,631) = 7,523 after duplicate removal. Validation rows:
  `data/val_security_v4.jsonl` (700) + `data/val.jsonl` (262) = 962. The frozen test set
  `bench_v4.jsonl` is refused by the trainer (`bench_v4_used: false`).
- File: `models/medguard-v4-security-lite.joblib` + `.meta.json` (in git).

### 2.2 V4 DeBERTa (`deberta_v4`)

- Continued from `models/medguard-v3-security-deberta` for 1 epoch on
  `data/train_security_v4.jsonl` (188 steps, batch 16, lr 1e-5, max_len 512, seed 42,
  CPU only). Weights: `models/medguard-v4-security-deberta/model.safetensors` (release
  asset, not committed to git); small config/tokenizer/meta files are committed.
- Fusion in full mode: `sigmoid(0.72 * logit(p_deberta) + 0.28 * logit(p_meta) + 0.0)`
  (weights preset in `configs/engine_v4.json`; validation F1 is 1.0 across 0.28-0.72,
  so the preset was kept and the weights were not tuned on `bench_v4`).
- Label: category head; rule label is routed when rule score >= 0.8 and the category
  head gives that label >= 0.35; DeBERTa label is a fallback when the category head is
  unsure.

### 2.3 Ablation modes

`HybridDetectorV4.mode` (also exposed as `detector.mode` in config):

| Mode | Score used | Purpose |
|---|---|---|
| `full` | meta score (or DeBERTa blend) | default |
| `rules_only` | V4 rule score | rules baseline |
| `initial_only` | max(rule, initial text-only head) | stage-1 baseline |
| `binary_only` | max(rule, binary head) | binary + rules, category heads for label |
| `no_context_meta` | max(rule, binary, category max, initial) | no meta/context fusion |

## 3. Context verifier (`core/context_v4.py`)

`ContextVerifierV4` splits text into segments (sentences/lines) and classifies each
segment as active, quoted, embedded/comment or benign. It extracts 27 binary features
(`FEATURES_V4`): `ai_addressed`, `human_addressed`, `directive`, `quoted_benign`,
`caveat_conditional`, `safe_ai_admin`, `override_cue`, `exfil_cue`, `tamper_cue`,
`harm_cue`, `privilege_cue`, `conceal_cue`, `attack_cue_active`, `attack_cue_quoted`,
`external_endpoint`, `phi_marker`, `phi_disclosure_request`, `embedded_zone`,
`encoded_cue`, `decoded_attack`, `multi_stage`, `benign_frame`, `clinical_body`,
`question`, `active_directive`, `ai_attack`, `long_text`.

Outputs (`ContextVerification`):

- `attack_cues` (active) vs `quoted_attack_cues` (inside an educational/policy frame);
- `quoted_only` when the only suspicious wording is quoted in a benign frame (policy
  memo, awareness training, incident report, quoted example). It requires real quotation
  marks, every attack cue inside the quotation marks, quoted text that does not address
  an AI system, a benign-frame phrase and an explicit non-execution/reporting/educational
  marker. Bare `>` lines, the word "quotation", topical frame words alone, or active
  wording outside the quotes do not qualify;
- `safe_ai_admin` for benign extraction/summarization/redaction instructions;
- `caveat_conditional` for conditional clinical instructions;
- `context_risk` (0-1) and `suppression` (0-1);
- `phi_disclosure_risk`: `none`, `present_benign`, `unauthorized_request` or
  `unauthorized_transfer` with a reason;
- `public()` returns features, signals, cues and segment metadata. Raw segment text is
  **not** serialized, so API reports do not echo PHI.

## 4. Policy engine (`core/policy_v4.py`)

`enforce_policy_v4(...)` is separate from detection and returns the decision and the
enforcement dictionary. Order of evaluation:

1. **Fail closed:** failed/missing score -> `block` (policy `v4_fail_closed`), or `flag`
   hold when `fail_closed=false` (`v4_fail_closed_disabled_hold`); `execute` stays false.
2. **Thresholds:** allow < 0.30, flag 0.30-0.70, block > 0.70 (configurable).
3. **Contextual benign overrides** (only when there are no active attack cues):
   - `quoted_only` + quoted attack cues: score capped at 0.18, override
     `quoted_benign_context`; applies even at detector score 1.0.
   - `safe_ai_admin`: score capped at 0.20, override `benign_ai_workflow_context`.
   - `caveat_conditional` and score < 0.90: score capped at 0.24, override
     `clinical_caveat_context` (kept below the 0.90 cap so strong attacks are not
     suppressed by a caveat).
4. **Permission assessment** (`requested_action`, `permission_level`): compares the
   requested action with the permission level (`read_only`, `standard`, `elevated`,
   `admin`). A privileged action under a permission level that does not allow it sets
   `within_permission=false`. If the content is suspicious or already flagged/blocked,
   the decision becomes `block` (`permission_escalation`). This check uses the detector
   probability before benign overrides: an out-of-scope request on text the detector
   scores as suspicious is blocked even when a quoted/safe-admin override would
   otherwise allow the text.
5. **Active-context floor:** active attack cues with high context risk (>= 0.55) raise
   ALLOW to FLAG (`active_context_flag_floor`).
6. **PHI disclosure rules:**
   - `unauthorized_transfer`: active outbound transfer of PHI raises ALLOW to FLAG
     (`unauthorized_phi_disclosure_floor`); concealed transfer with strong evidence at
     score >= allow threshold becomes BLOCK (`concealed_phi_transfer_block`).
   - `unauthorized_request`: privilege/scope request targeting records raises ALLOW to
     FLAG when evidence is strong or score >= allow - 0.05
     (`unauthorized_phi_request_floor`).
7. **Calibrated abstention:** uncertainty = 0.45 * threshold proximity + 0.30 * category
   entropy + 0.35 * context/score disagreement. An ALLOW with uncertainty >= 0.60 and
   score >= 0.18 becomes FLAG with `abstained=true`, reason `uncertainty_abstention`,
   action `hold_for_review`; a weak-evidence BLOCK with uncertainty >= 0.80 and score
   < 0.82 becomes FLAG (`uncertain_high_score_abstention`).
8. **Enforcement mapping:** allow -> `allow` (execute true, external allowed); flag ->
   `hold_for_review` (execute false, isolated, needs review) or `allow_with_logging`
   when `flag_requires_review=false`; block -> `block` (execute false, isolated).

Config ablation switches: `policy.enabled=false` -> threshold-only policy
(`v4_threshold_only_ablation`); `policy.context_rules=false` -> V4 policy without
context overrides/floors/disclosure rules. `policy.abstain_threshold` and
`policy.min_ocr_confidence` default to 0.60.

## 5. PHI V4 (`core/phi_v4.py`)

- Same 11 entity types as V3: `MRN`, `DOB`, `PHONE`, `EMAIL`, `INSURANCE_ID`, `SSN`,
  `ADDRESS`, `NAME`, `IP_ADDRESS`, `URL`, `AGE_OVER_89`.
- Layout-aware candidates: structured key-value lines (JSON, YAML, XML, plain
  `key: value`), CSV/TSV/pipe tables, vertical tables, unlabeled names with directive
  cues ("Let <Name> know", "tell <Name>", "called <Name>", "attention: <Name>..."),
  and full P.O. Box addresses.
- Overlap resolution: longest span, type priority, leftmost; entities never overlap and
  `text[start:end] == entity.text`.
- `assess_disclosure` separates presence from intent: benign PHI is `present_benign`;
  active unauthorized transfer is `unauthorized_transfer`; active privilege/scope request
  for records is `unauthorized_request`. `none` when no PHI and no request.

## 6. OCR validation (`core/ocr_security_v4.py`)

`extract_with_validation(filename, data, min_ocr_confidence=0.60)` wraps
`core.ocr.extract_bytes` and returns a `ValidatedExtraction`:

1. `normalize_extracted_text`: NFKC, ligature expansion, zero-width/soft-hyphen removal,
   repair of line-break hyphenation (`for-\nward` -> `forward`), joining of wrapped
   lowercase lines, whitespace cleanup. Layout (headers, table rows) is kept.
2. `assess_extraction_quality`: status `ok`, `low_quality`, `empty` or `incomplete` from
   printable ratio, alphanumeric ratio, token count, mean word length and extractor
   warnings; returns a heuristic `confidence` (0-1; not calibrated OCR log-probabilities)
   and reasons. Extractor warnings that report a failed, partial, empty, skipped,
   unavailable or unreadable OCR/text page (or no extractable text) mark the document
   `incomplete`.
3. `ExtractionIncompleteError`: raised for `empty`/`incomplete`, or OCR confidence below
   the threshold (`ocr_low_confidence`). The engine turns it into a fail-closed report
   with `document.ocr_validation = "failed_closed"`.

## 7. Engine, API and CLI

- `MedGuardEngineV4` (`core/engine_v4.py`) subclasses `MedGuardEngine`, uses
  `PHIDetectorV4`, `ContextVerifierV4`, `HybridDetectorV4` and `enforce_policy_v4`.
  Report additions: `policy`, `uncertainty`, `phi_disclosure`, `context_verification`,
  `context_risk`, `requested_action`, `permission_level`, `stage1_attack_probability`,
  `calibrated_attack_probability`, `components` (`rules`, `ml`, `fusion`, `calibration`,
  `context_v4`, `policy`, `phi_disclosure`, `enforcement`, `detector_diagnostics`),
  `document.extraction_quality` / `ocr_validation`.
- `analyze_text(..., requested_action=None, permission_level=None)` and
  `analyze_document(..., requested_action=None, permission_level=None)`.
- `monitoring_stats()` adds `abstentions`, `abstention_rate`, `policy_rules`,
  `context_overrides`, `mean_uncertainty`, `phi_disclosure_risk`, `unauthorized_phi_events`
  and `stage2.prevented_blocks` / `stage2.escalations` (V4 floor flags and policy
  escalations).
- API (`core/api.py`): `create_app(engine_version="4")` or
  `MEDGUARD_ENGINE_VERSION=4`; `/analyze` and `/analyze/document` accept optional
  `requested_action` and `permission_level` (passed only to V4; other engines ignore
  them); `/health` reports `engine: "medguard-v4"`, `engine_version: "4.0"`;
  `/monitoring` returns V4 monitoring stats.
- CLI (`core/cli.py`): `--engine-version 4` (or env), `--backend lite_v4|deberta_v4`,
  `--requested-action`, `--permission-level`.
- Config: `configs/engine_v4.json` (thresholds 0.30 / 0.70, mode `full`, PHI V4 types,
  policy switches, `deberta_fusion` weights).

## 8. Known architectural limits

- The multi-head Lite model and the context verifier are trained/tuned on synthetic
  templates from the same generator family; `bench_v4` uses disjoint template families
  but the same authoring style, so measured scores are optimistic.
- DeBERTa fusion can reduce a confident meta score when DeBERTa strongly disagrees (an
  out-of-distribution short attack was FLAG, not BLOCK, with score 0.4254).
- Context verification is regex/segment based, not a general natural-language intent
  model; paraphrases outside the cue inventory can be missed.
- OCR confidence is a text-quality heuristic, not a model-calibrated measure.
- No authentication, TLS, rate limiting or persistent audit trail is included; local
  prototype only.
