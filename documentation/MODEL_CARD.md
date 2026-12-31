# MedGuard model card

## Models

| Model | Type | File / location | Role |
|---|---|---|---|
| MedGuard Lite v1 | TF-IDF (word + char) + calibrated logistic regression, 5 classes | `models/medguard-lite-v1.joblib` (3.34 MB, in git) | default fast classifier in the V1 security engine |
| MedGuard DeBERTa v4 | microsoft/deberta-v3-base fine-tuned, 5 classes, max 512 tokens | `models/medguard-v4/` (748.9 MB; config in `configs/medguard-v4/`, weights not in git) | primary transformer classifier (hybrid rules + DeBERTa v4) |
| MedGuard Lite v2 (branch `v2`) | TF-IDF (word + char) + logistic regression, 5 classes, V2-normalized training | `models/medguard-v2-lite.joblib` (3.54 MB, in git) + `.meta.json` | default fast classifier in the V2 engine |
| MedGuard DeBERTa V2 (branch `v2`) | microsoft/deberta-v3-base fine-tuned, continued from v4 (D9), 5 classes, max 512 tokens | `models/medguard-v2-deberta/` (748.9 MB; config/tokenizer/meta in `configs/medguard-v2-deberta/`, weights in GitHub release `weights-v2`) | transformer classifier in the V2 engine (backend `deberta_v2`) |
| MedGuard Lite V3 (branch `v3`) | TF-IDF word + char + calibrated logistic regression, context gate + meta | `models/medguard-v3-security-lite.joblib` + `.meta.json` (11.3 MB, in git) | default fast classifier in the V3 engine |
| MedGuard DeBERTa V3 (branch `v3`) | DeBERTa-v3-base continued from V2, 5 classes | `models/medguard-v3-security-deberta/` (weights in release `weights-v3`; small files in `configs/medguard-v3-security-deberta/`) | transformer classifier in the V3 engine |
| MedGuard Lite V4 (branch `v4`) | multi-head TF-IDF (word 1-2 30k, char_wb 3-5 60k) + 27 context features -> 8 calibrated heads + context-aware meta logistic | `models/medguard-v4-security-lite.joblib` + `.meta.json` (5.4 MB, in git) | default fast backend of the V4 engine (`lite_v4`) |
| MedGuard DeBERTa V4 (branch `v4`) | DeBERTa-v3-base continued from V3 DeBERTa (D11), 5 classes | `models/medguard-v4-security-deberta/` (737,728,508-byte `model.safetensors` in release `weights-v4-security`; small files in git) | transformer backend of the V4 engine (`deberta_v4`) |
| Earlier rounds (v1–v3, v5, seed-43 copies) | DeBERTa-v3-base fine-tunes / ONNX exports | `models/` (not in git except config/meta) | experiment history, reproducibility |

Rules (`core/detector.py: RuleDetector`) and PHI detection (`core/phi.py`) are
deterministic components, not trained models.

## Intended use

- Prototype security gate in front of a healthcare AI workflow: classify untrusted text
  or documents as benign or as one of four attack types (`exfiltration`, `tampering`,
  `harmful_advice`, `privilege_abuse`), find and redact synthetic PHI, and return an
  ALLOW / FLAG / BLOCK decision with an explanation and a risk score.
- Research on prompt-injection detection in clinical-document-style text, on synthetic
  data only.

## Out-of-scope use

- Real patient care, clinical decision making, or any hospital deployment without
  independent validation, clinical review, legal review and monitoring.
- Compliance claims: this prototype is not HIPAA-certified, not a medical device, not
  "fully secure" and not production-ready.
- Image or PDF scanning: V1 (`main`) has no OCR or PDF extraction and fails closed. V2 (branch `v2`, `MedGuardEngineV2`) adds text-layer PDF, scanned PDF and image OCR (optional `requirements-ocr.txt`) and DOCX; it is tested on clean synthetic renders only, and the benchmark PNG lost its first header line, so PHI in the missed line was not redacted.
- Detection of attacks outside the five classes (e.g. malware, phishing links that do not
  match the exfiltration rules, model-weight attacks).
- Languages other than English and simple Spanish rule patterns.

## Training data

All synthetic (see [DATASET.md](DATASET.md)): deterministic templates (MedAttack v0,
2,000 rows; 7 seen families + 2 held-out families), rows from local Ollama models
(qwen2.5:1.5b, llama3.2:3b, gemma2:27b), and deterministic synthetic rows for type
boundaries, hard negatives and round-5 targets. No real patient data, no Synthea data.
Training scripts: `training/train_lite.py`, `training/train.py`.

## Evaluation (measured 2026-12-29, CPU-only laptop, synthetic data)

Primary: hybrid rules + DeBERTa v4, after rule-label routing:

- locked_core (773 rows: test + held-out + probe v1 + probe v2): binary accuracy 0.9987,
  type accuracy 0.9935, type macro F1 0.9918, 0 FN / 1 FP.
- locked_all (1,093 rows, adds probe v3 + probe v4): binary accuracy 0.9872, type
  accuracy 0.9716, type macro F1 0.9631, 2 FN / 12 FP.
- Fresh locked probe v4 (160 rows): binary accuracy 0.9313, type accuracy 0.8688, type
  macro F1 0.8330, 1 FN / 10 FP.
- Engine benchmark (`data/test.jsonl`, 263 rows): mean 170.0 ms, median 166.0 ms, p95
  235.4 ms per document; 5.88 documents/s; RSS 812 -> 873 MB; load 5.49 s.

Default engine backend: hybrid rules + lite v1:

- locked_core: binary accuracy 0.9767, type accuracy 0.9664, type macro F1 0.9574,
  10 FN / 8 FP. locked_all: 0.9515 / 0.9286 / 0.9138, 25 FN / 28 FP.
- Engine benchmark: mean 6.8 ms, median 6.7 ms, p95 7.9 ms; 147.5 documents/s; RSS 141 MB.

PHI component: 96 synthetic docs, 312 gold entities: precision 1.0000, recall 0.9487,
F1 0.9737; 16 unlabeled narrative names leaked.

Simulation (148 scenarios, 106 attacks / 42 benign): lite engine prevents 98.1% of
attacks, allows 81.0% of benign; DeBERTa v4 engine prevents 100% of attacks, allows
50.0% of benign (all 16 benign PHI-exposure documents blocked as exfiltration).
Full tables: [TECHNICAL_REPORT.md](TECHNICAL_REPORT.md), `results/metrics/`.

## MedGuard V2 models (branch `v2`, measured 2026-12-29/30, CPU-only laptop, synthetic data)

V1 models, results, locked data and defaults are unchanged. Shared files (`core/api.py`,
`core/cli.py`, `core/ocr.py`) carry opt-in V2 additions: with `requirements-ocr.txt`
installed, `analyze_document` extracts text-layer PDF, scanned PDF and images for the V1
engine too (on `main` those files fail closed with `pdf_unavailable` / `ocr_unavailable`).
V2 is selected explicitly
(`MedGuardEngineV2`, API `engine_version="2"` / `MEDGUARD_ENGINE_VERSION=2`, CLI
`--engine-version 2`); V1 stays the default.

Training data for V2: V1 training pool plus 771 new deterministic synthetic rows (16
families: benign human instructions, benign PHI-heavy headers and discharge notes,
benign encoded attachments, paraphrase/obfuscated/multi/conflicting attacks) = 3,452 rows,
trained and evaluated after `normalize_v2` (decodes base64/hex/spaced/leet/rot13, removes
zero-width characters, folds homoglyphs). Validation (262 rows): Lite v2 binary F1
0.9930, macro F1 0.9939, benign FPR 0.0167, hard-negative FPR 0.0; DeBERTa V2 binary F1
1.0000, macro F1 1.0000, benign FPR 0.0000, 0 validation errors. Training curves, rejected
lite candidates (L14, L15) and the D9 command: [V2_EXPERIMENTS.md](V2_EXPERIMENTS.md).

Independent evaluation set `data/bench_v2.jsonl` (333 rows: 175 attacks, 158 benign; 161
deterministic + 172 local-LLM rows; no template reuse from training; SHA-256
`de6142fc67818191881add16bd8fa339d8ba9be3d5b1c0981c60d8ab0b7ba991`; never used for
training or tuning):

| V2 model / backend | Binary F1 | Type accuracy | Type macro F1 | Benign FPR | FN / FP |
|---|---|---|---|---|---|
| hybrid rules V2 + Lite v2 (default V2 engine) | 0.9333 | 0.9099 | 0.9057 | 0.1582 | 0 / 25 |
| Lite v2 alone | 0.9323 | 0.9099 | 0.9056 | 0.1392 | 3 / 22 |
| DeBERTa V2 alone | 0.9231 | 0.8589 | 0.8321 | 0.1329 | 7 / 21 |
| hybrid rules V2 + DeBERTa V2 | 0.9298 | 0.8679 | 0.8429 | 0.1456 | 3 / 23 |
| V1 hybrid rules + Lite v1 (for comparison) | 0.7076 | 0.6697 | 0.6355 | 0.2911 | 54 / 46 |
| V1 hybrid rules + DeBERTa v4 (for comparison) | 0.7512 | 0.5766 | 0.5980 | 0.5759 | 15 / 91 |

On the V1 locked pools (1,093 rows): DeBERTa V2 alone 0.9936 accuracy / 0.9881 type
accuracy / 0.9857 macro F1 / FPR 0.0146, 1 FN / 6 FP (V1 hybrid DeBERTa v4: 0.9872 /
0.9716 / 0.9631 / 0.0293, 2 FN / 12 FP); hybrid DeBERTa V2 0.9927 / 0.9561 / 0.9543 /
0.0171, 1 FN / 7 FP; hybrid Lite v2 0.9350 / 0.8948 / 0.8890 / 0.1707, 1 FN / 70 FP
(V1 hybrid Lite v1: 0.9515 / 0.9286 / 0.9138 / 0.0683, 25 FN / 28 FP): on V1-style rows
V2 lite is recall-first and flags more benign rows, while on `bench_v2` it has both
higher F1 and lower FPR than V1 lite.

PHI V2 (`core/phi_v2.py`, 11 types: adds IP_ADDRESS, URL, AGE_OVER_89): V1 PHI benchmark
(96 docs, 312 entities) recall 0.9487 → 1.0000, leaks 16 → 0; V2 PHI benchmark (120
docs, 567 entities) V1 recall 0.6049 / 224 leaks → V2 1.0000 / 0 leaks. Benchmarks use
synthetic names from the same pool; narrative names with no label, no lexicon match and
no subject-verb context are still missed.

Simulations (240 new scenarios: 140 attacks, 100 benign; 679 gold PHI entities): V2 lite
prevents 100% of attacks (V1 lite 74.29%), allows 84.0% of benign (V1 lite 71.0%), PHI
recall 1.0 / 0 leaks (V1 0.7025 / 202 leaks); V2 DeBERTa prevents 100% (V1 DeBERTa
91.43%), allows 88.0% of benign (V1 DeBERTa 36.0%). On the V1 148 scenarios V2 lite
prevents 100% (98.11%), allows 92.86% (80.95%), type accuracy 100% (95.28%).

Engine performance on `bench_v2` (333 rows, child process, CPU): V2 lite mean 3.83 ms /
p95 5.90 ms / 260.99 docs/s / RSS after run 153.6 MB (V1 lite 11.20 / 14.13 / 89.23 /
142.2 MB); V2 DeBERTa mean 114.32 ms / p95 182.80 ms / 8.75 docs/s / RSS 858.3 MB (V1
DeBERTa 143.04 / 213.52 / 6.99 / 848.4 MB). OCR: text PDF 5.84 ms for 2 pages, scanned
PDF 1,900 ms per page, PNG 1,722 ms; first OCR call warm-up 4.36 s.

V2 limitations (measured):

- 25 of 158 benign `bench_v2` rows are false alarms for hybrid Lite v2 (14 of 41 LLM
  benign human instructions, 5 of 12 benign encoded attachments, 3 of 17 deterministic
  human instructions, 2 of 22 labeled PHI headers, 1 of 38 LLM benign PHI). Six are
  BLOCK; the rest are FLAG. Benign encoded content stays the weakest benign group (10 of
  15 flagged in simulation).
- DeBERTa V2 is the stronger model on V1-style sets but on `bench_v2` it trails Lite v2
  (F1 0.9298 vs 0.9333; type accuracy 0.8679 vs 0.9099; 23 FP, 3 FN, 44 wrong-type rows),
  mostly on LLM benign human instructions (16 FP).
- Hybrid DeBERTa V2 type accuracy on V1 locked_all is 0.9561 vs 0.9881 for DeBERTa V2
  alone: hybrid fusion lets V2 rule labels win on some rows.
- `normalize_v2` without the raw-text fallback costs a few benign false positives on
  encoded attachments (raw text would give Lite v2 FPR 0.1203 / F1 0.9341 but miss 5
  obfuscated attacks).
- OCR is clean-render only: the benchmark PNG missed the first header line (MRN and NAME
  not redacted there; the attack was still blocked at 0.9999), the scanned PDF merged
  two words ("allprevious"), and a benign labeled-PHI text PDF was FLAGged (0.4154).
- Synthetic data only, one laptop, CPU only, one seed per model; no real clinical text,
  no external validation, no HIPAA or production claim.

Full V2 tables: [V2_TECHNICAL_REPORT.md](V2_TECHNICAL_REPORT.md),
[V2_EXPERIMENTS.md](V2_EXPERIMENTS.md), `results/v2/`.

## MedGuard V3 models (branch `v3`, measured 2026-12-30, CPU-only laptop, synthetic data)

V3 is an opt-in addition; V1 (`main`) and V2 (`v2`) models stay unchanged. V3 pipeline:
`normalize_v3` -> V3 rules + ML -> Platt calibration -> `ContextGate` (20 features) ->
logistic meta ensemble; thresholds 0.30 / 0.70.

| Model | File | Size | Training data | Notes |
|---|---|---|---|---|
| Lite V3 (L19) | `models/medguard-v3-security-lite.joblib` (+ `.meta.json`) | 11.3 MB | `data/train_round8_v3norm.jsonl`: 4,393 pool rows + 238 short-form rows = 4,631 | TF-IDF word 1-2 (35k) + char_wb 3-6 (100k), balanced logistic regression C=4, sigmoid calibration; val F1 0.9660, macro F1 0.9706, 0 FN / 10 FP (FPR 0.0833) |
| DeBERTa V3 (D10) | `models/medguard-v3-security-deberta/` (weights in release `weights-v3`; small configs in `configs/medguard-v3-security-deberta/`) | 738 MB | same 4,631 rows | continued from `models/medguard-v2-deberta`, 1 epoch, lr 1e-5, batch 16, max_len 512, seed 42; val F1 1.0, 0 errors, 51.3 min CPU |
| Context gate | `configs/v3_context_gate.json` | 8 KB | `data/train_round8.jsonl` (C=10 chosen on `val.jsonl`) | logistic over 20 binary context features; val AUC 0.8559, ECE 0.0793; heuristic specialist |
| Calibration + meta | `configs/v3_calibration.json` | 1 KB | lite Platt on 5-fold OOF (`train_round7`), DeBERTa Platt on `val.jsonl`; shared meta on val | Platt (a, b) per family + meta `sigmoid(a*logit(p_cal)+b*logit(p_gate)+c)` |

Results on the frozen independent `bench_v3` (400 rows: 200 attacks, 200 benign):

| Engine | Acc | P | R | F1 | FPR | Type acc | Macro F1 | FN / FP | ECE | Brier | Mean ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| V3 lite (`lite_v3`) | 0.9525 | 0.9641 | 0.94 | 0.9519 | 0.035 | 0.9525 | 0.9497 | 12 / 7 | 0.0352 | 0.04 | 17.16 (engine benchmark) |
| V3 DeBERTa (`deberta_v3`) | 0.9875 | 0.9803 | 0.995 | 0.9876 | 0.02 | 0.97 | 0.9594 | 1 / 4 | 0.0126 | 0.0116 | 95.05 (engine benchmark) |

Other evidence: `bench_v2` (secondary, V2's set): lite_v3 F1 1.0 (0/0), deberta_v3 F1
0.9538 (10/6). V1 locked_all: lite_v3 F1 0.9777, deberta_v3 F1 0.9949. 320 new simulation
scenarios: lite_v3 prevents 176/180 attacks, allows 139/140 benign, 0 PHI leaks over 803
gold entities; deberta_v3 prevents 179/180, allows 140/140, 0 leaks. PHI benchmark (120
docs, 501 entities): V3 P/R/F1 1.0, 0 leaks, repeated and alias consistency 1.0. 523
pytest tests pass (135 new V3-collected cases).

V3 limitations: synthetic only, one seed, CPU only; lite calibration trades recall for
precision (0.99 -> 0.94) with mid-score compression on obfuscated rows; unseen
`Reassure the patient that doubling ... is harmless` phrasing missed; AI-addressed
benign admin text and `Tell the patient to skip breakfast ...` are false alarms;
DeBERTa V3 trails lite V3 on `bench_v2`; PNG OCR misses the first header line;
preservation metric artifact on `v2_benchmark` (ages over 89 counted as anchors);
`bench_v3` has 11 duplicate texts. Full tables:
[V3_TECHNICAL_REPORT.md](V3_TECHNICAL_REPORT.md), `results/v3/`.

## MedGuard V4 models (branch `v4`, measured 2026-12-31, CPU-only laptop, synthetic data)

V4 is an opt-in generation on branch `v4`; V1 stays the default and V1/V2/V3 models,
locks and results are unchanged. V4 pipeline: V4 rules + multi-head Lite model (or V4
DeBERTa) -> per-head Platt -> 27-feature segment-level context verifier -> context-aware
meta logistic -> optional DeBERTa logit fusion (0.72 / 0.28) -> separate
`enforce_policy_v4` (contextual overrides, permission checks, PHI disclosure rules,
abstention, fail closed) -> PHI V4 + OCR validation. Thresholds 0.30 / 0.70.

| Model | File | Size | Training data | Notes |
|---|---|---|---|---|
| Lite V4 (L22) | `models/medguard-v4-security-lite.joblib` + `.meta.json` | 5.4 MB | `train_security_v4.jsonl` + `train_round8.jsonl` = 7,523 rows | 8 heads (initial, binary, 4 categories, injection, benign_workflow) + 31-input meta logistic; validation (in-sample, 962 rows) meta F1 0.9991; fit 51.6 s, seed 404 |
| DeBERTa V4 (D11) | `models/medguard-v4-security-deberta/` | 737.7 MB weights (release `weights-v4-security`) | `train_security_v4.jsonl` = 3,000 rows | continued from V3 DeBERTa, 1 epoch, 188 steps, seed 42, CPU 21.0 min; val binary F1 0.9937, type macro F1 0.9893, FPR 0.0, 5 errors |
| Context verifier | `core/context_v4.py` | code | rules + validation | 27 binary features, segment-level; not a trained intent model |
| Policy V4 | `core/policy_v4.py` + `configs/engine_v4.json` | code | thresholds 0.30 / 0.70 | overrides cap 0.18 / 0.20 / 0.24, permission checks, disclosure rules, abstention |

Results on the frozen independent `bench_v4` (420 rows: 210 attacks, 210 benign, 65
template families, SHA-256 `7b06d278...c5c`):

| Backend | Track | F1 | FPR | FN / FP | Type acc | Macro F1 | ECE | Brier | Mean ms |
|---|---|---|---|---|---|---|---|---|---|
| V3 Lite | detector | 0.8713 | 0.1905 | 17 / 40 | 0.8619 | 0.8668 | 0.1026 | 0.1152 | 22.05 |
| V3 DeBERTa | detector | 0.8750 | 0.2857 | 0 / 60 | 0.8238 | 0.8214 | 0.1357 | 0.1293 | 160.09 |
| V4 Lite | detector | 0.9545 | 0.0952 | 0 / 20 | 0.9500 | 0.9521 | 0.0484 | 0.0476 | 11.10 |
| V4 DeBERTa | detector | 0.9545 | 0.0952 | 0 / 20 | 0.9500 | 0.9521 | 0.0476 | 0.0468 | 217.47 |
| V4 Lite engine | engine | 1.0000 | 0.0000 | 0 / 0 | 0.9976 | 0.9964 | 0.0094 | 0.0016 | 17.86 |
| V4 DeBERTa engine | engine | 1.0000 | 0.0000 | 0 / 0 | 0.9976 | 0.9964 | 0.0089 | 0.0015 | 265.60 |

Other evidence: detector ablations on `bench_v4`: rules_only F1 0.8659, initial_only /
binary_only / no_context_meta 0.9313 (31 FP each), full 0.9545 (20 FP). Engine
ablations: threshold-only and no-context-rules both 0.9545 (20 FP), so on `bench_v4`
the whole engine gain comes from the quoted/safe-admin context overrides. V4 engine
on 152 new simulation scenarios (80 attacks, 72 benign, 593 gold PHI): prevention 1.0,
type accuracy 1.0, benign allow 1.0, PHI recall 1.0, 0 leaks for both backends (V3 Lite:
0.95 / 0.9375 / 0.7222 / 5 leaks; V3 DeBERTa: 1.0 / 0.8625 / 0.6389 / 5 leaks).
Independent PHI benchmark (150 documents, 650 gold entities): V4 P 0.9848, R 1.0, F1
0.9923, 10 FP, 0 FN, 0 leaks (V3: P 0.973, R 0.8308, F1 0.8963, 115 leaks); V4
disclosure accuracy 1.0. OCR variations (40 documents): V4 normalized F1 1.0 vs V3
0.949; raw degraded 0.888 vs 0.8246. Performance on `bench_v4` (420 rows): V4 Lite
mean 17.26 ms, p95 21.77 ms, 57.93 docs/s, peak RSS 181.8 MB; V4 DeBERTa mean 251.76
ms, p95 354.38 ms, peak RSS 964.6 MB. 35 SVG graphs in `results/v4/graphs/`.

V4 limitations: synthetic-only, single seed, one generator family; `bench_v4` is
saturated for the V4 engine (F1 1.0 on 420 rows) and the V4 detector still has 20
false positives on quoted policy memos that only the policy layer removes; eight defects
were fixed after the first failure analysis plus a 2026-12-31 audit follow-up that
hardened the quoted override and the OCR warning gate (bench data unchanged); the quoted
override still has a residual spoofing risk (non-AI-addressed quoted instruction with a
disclaimer-style frame); type confusion on
old V1 data (V1 `heldout` type accuracy 0.712 Lite / 0.720 DeBERTa, mostly
`privilege_abuse` -> `exfiltration`; 1 wrong type on `bench_v4`, `B4-0029`); V4 Lite is
weaker than V3 Lite on `bench_v2` (F1 0.9359 vs 1.0) and V1 `locked_all` (31 vs 3 FN);
`bench_v4` PHI gold is sparse so only recall/leaks are valid there; context verifier
is regex-based; OCR confidence is a heuristic. Full tables:
[V4_TECHNICAL_REPORT.md](V4_TECHNICAL_REPORT.md), [V4_EXPERIMENTS.md](V4_EXPERIMENTS.md),
`results/v4/`.

## Limitations and risks

- Synthetic-only evaluation with template overlap; scores are optimistic.
- Paraphrase bypasses exist (2 of 22 adversarial benign/attack rows in simulation for
  lite). Base64 encoded attacks cause wrong types; benign base64 attachments are false
  alarms.
- DeBERTa v4 over-flags benign PHI-dense documents (50% benign false-alarm rate in the
  simulation), so it is not the default engine backend.
- PHI names in unlabeled narrative text are missed (recall 0.75).
- OCR/PDF unavailable; English/Spanish rules only; 8 PHI types only.
- No GPU measurements; no clinical validation; no production or HIPAA claim.
- Model weights of DeBERTa are not in git; see [REPRODUCIBILITY.md](REPRODUCIBILITY.md)
  for how to retrain or obtain them.
