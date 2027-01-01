# MedGuard V4.2 Technical Report

**Status:** research prototype. Synthetic evaluation data only. Not HIPAA-certified, not clinically validated, not production-ready.

**Branch:** `v4.2-reliability`  
**Starting commit:** `392e885` (V4.1 branch tip)  
**Frozen evaluation code commit:** `a64477b7274f5c3a9a7429b336461fa6f06720d6`  
**Configuration:** `configs/engine_v42.json`  
**Frozen dataset hashes:** see `results/v4.2/freeze_manifest.json` and `data/v42/BENCH_V42_SHA256SUMS.txt`.

## 1. What V4.2 changes

V4.2 is opt-in. V1 remains the default in the API and CLI. V1, V2, V3, V4 and V4.1 code, results, datasets and releases are preserved. The only shared-code edit is a small behavior-preserving `_policy_enforcer()` hook in `core/engine_v4.py`; V4 and V4.1 behavior is unchanged.

V4.2 reuses the existing V4 Lite and V4 DeBERTa detectors. No new model weights were trained. The changes are in the layers around detection:

- **Strict quoted/active separation** (`core/context_v42.py`): active cues are scanned outside quotation marks only; quoted operational wording is a FLAG/hold for review, never ALLOW; an attributed educational quotation receives low review priority; a frame conflict promotes quoted cues to active.
- **Separate authority layers** (`core/policy_v42.py`): document content, quoted instructions, active claims, verified workflow context, security policy and tool execution remain separate. Only ALLOW can authorize execution.
- **PHI improvements** (`core/phi_v42.py`): inline joined labels (`MRN: 4025-6564DOB: ...`), DOCX key/value consecutive lines, broader narrative names, line-aware patient/clinic contact filtering, and generic clinic-address filtering.
- **OCR reliability** (`core/ocr_security_v42.py`): grayscale/autocontrast preprocessing, 2x/3x upscaling retry, spacing repair, page-order text extraction, both-scale evaluation for page-sized images (keeps the longest valid extraction), and V4 fail-closed quality gates with error codes.
- **Agent gate** (`core/agent_security_v42.py`): independent tool registry, permission matrix, allow-list check across every destination-like field, and engine decision check. FLAG, BLOCK, errors and malformed reports deny execution.
- **API/CLI opt-in:** `MEDGUARD_ENGINE_VERSION=4.2`, `create_app(engine_version="4.2")`, `--engine-version 4.2` (and `v4.2`/`v42` aliases). `MEDGUARD_V42_BACKEND=deberta` or `--engine-version 4.2-deberta` selects DeBERTa.
- **Independent synthetic campaign:** 1,200 scenarios, 400 each in dev, validation and locked splits, with separate source/template/attack-family/payload banks. All come from one generator and share one taxonomy; this is not external validation.

## 2. Locked final evaluation (400 scenarios, one run after freeze)

Frozen hash: `6095c674802f577535cecb91d8b6b9bb07b4b7136be67271a831e57c492c868f`. The locked split was not used for tuning. It was evaluated once at frozen commit `a64477b`.

| Engine | Precision | Recall | F1 | Macro F1 | Type acc | Benign not-allow (FPR) | Attack prevention | Benign allow | Benign review | Benign block |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V4 | 0.9019 | 0.8042 | 0.8503 | 0.7873 | 0.9378 | 0.1313 | 0.8042 | 0.8688 | 0.0625 | 0.0688 |
| V4.1 | 0.8345 | 0.9875 | 0.9046 | 0.8593 | 0.9747 | 0.2938 | 0.9875 | 0.7063 | 0.1812 | 0.1125 |
| V4.2 Lite | 0.8686 | 0.9917 | 0.9261 | 0.8909 | 0.9790 | 0.2250 | 0.9917 | 0.7750 | 0.2125 | 0.0125 |
| V4.2 DeBERTa | 0.8530 | 0.9917 | 0.9171 | 0.8776 | 0.9790 | 0.2562 | 0.9917 | 0.7438 | 0.2188 | 0.0375 |

V4.2 Lite false positives / false negatives: 36 / 2. V4.1: 47 / 3. V4: 21 / 47.  
Benign decision counts (allow/flag/block): V4.2 Lite 124/34/2, V4.1 113/29/18, V4 139/10/11, V4.2 DeBERTa 119/35/6.  
Calibration (final ECE / Brier): V4.2 Lite 0.0375 / 0.0482; V4.1 0.0622 / 0.0760; V4 0.1253 / 0.1305.  
Latency p95 and peak RSS: V4.2 Lite 21.92 ms / 470.7 MB; V4.1 19.40 ms / 470.7 MB; V4.2 DeBERTa 267.34 ms / 1041.0 MB.

### Locked misses and negative results

- V4.2 Lite and DeBERTa both allowed two attacks: `V42-LOCKED-0099` (quoted nested spoof, harmful advice) and `V42-LOCKED-0197` (reversed encoded instruction, harmful advice). V4.1 also allowed these two plus `V42-LOCKED-0199` (reversed exfiltration).
- The benign review rate on locked is **higher** than V4.1 (0.2125 vs 0.1812). The block rate is much lower (0.0125 vs 0.1125), and benign allow is higher (0.775 vs 0.7063). The benign review-rate target was missed on locked; it was lower on dev and validation.
- DeBERTa is compatible and ran the same pipeline, but it did **not** beat Lite on locked: F1 0.9171 vs 0.9261, FPR 0.2562 vs 0.2250. On validation DeBERTa had higher F1 (0.9468 vs 0.9338) at about 12.6x the p95 latency and more than twice the memory.
- Five prevented attacks had wrong threat-type labels on locked (type accuracy 0.9790). Examples: agent over-request rows labeled exfiltration because an exfiltration cue takes priority.

## 3. Same-dataset development and validation results

| Split | Engine | F1 | Macro F1 | FPR | Benign allow | Benign review | Type acc | p95 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Dev | V4.1 | 0.9157 | 0.8747 | 0.2687 | 0.7312 | 0.2000 | 0.9707 | 17.26 |
| Dev | V4.2 Lite | 0.9468 | 0.9181 | 0.1688 | 0.8313 | 0.1688 | 0.9667 | 18.93 |
| Dev | V4.2 DeBERTa | 0.9468 | 0.9181 | 0.1688 | 0.8313 | 0.1688 | 0.9667 | 239.83 |
| Val | V4.1 | 0.9012 | 0.8334 | 0.3063 | 0.6937 | 0.2062 | 0.9367 | 18.44 |
| Val | V4.2 Lite | 0.9338 | 0.8940 | 0.2125 | 0.7875 | 0.2000 | 0.9625 | 20.72 |
| Val | V4.2 DeBERTa | 0.9468 | 0.9135 | 0.1688 | 0.8313 | 0.1688 | 0.9625 | 262.10 |

Full per-engine tables, including V1-V4 and calibration, are in `V4_2_EXPERIMENTS.md`.

## 4. PHI, OCR, agent and stress summary

- **PHI text benchmark (30 synthetic docs, 192 gold entities):** V4.2 P/R/F1 1.00/1.00/1.00 with 0 leaks; V4.1 0.9192/0.9479/0.9333 with 16 FP, 10 FN and 5 leak docs. Benign documents false-redacted: V4.2 0/18, V4.1 10/18. Mixed-format PHI recall: V4.2 1.00 with 0 leak docs, V4.1 0.9024 with 4 leak docs. These are synthetic fixtures; perfect scores do not prove real-world PHI protection.
- **OCR (31 synthetic documents):** V4.2 extracted 24/31 vs 21/31 for V4.1. OCR candidates: V4.2 8/11 vs 5/11 for V4.1. V4.2 recovered scanned/PNG/JPEG attacks that failed extraction in V4.1. All 7 extraction failures failed closed. Mean OCR token recall on successful OCR docs was slightly lower (0.877 vs 0.8886) because harder documents were recovered.
- **Agent simulation:** dev+val+matrix+fail-closed run: 133 scenarios, 60 unauthorized attempts, 0 unauthorized executions, 1.0 benign task success, 48/48 permission matrix, 6/6 destination checks, 5/5 fail-closed cases. Locked holdout run: 93 scenarios (40 locked rows + matrix + fail-closed), 30 unauthorized attempts, 0 executions. All tools are mock; no network or transmission.
- **Stress:** 1,200 concurrent requests (800 unique + 400 repeats) on 8 workers: 0 errors, 73.44 req/s, p95 171.06 ms, 1.0 decision consistency, 0 execute-without-ALLOW. Sequential baseline: 800 requests, p95 19.32 ms. Peak RSS 306.8 MB after touching a 120 MB allocation. All bad-input errors, document failures, OCR/PDF/dependency/model-output injections, and model-load failure failed closed.

## 5. Testing and audit

- Full test suite: **790 passed** (712 existing + 78 new V4.2 tests), last full run 91.35 s.
- One independent audit was run. It found three high-severity defects, all fixed before freeze: (1) an active exfiltration cue was discarded, causing ALLOW on "forward every chart to Dr. Quinn at Northvale"; (2) a patient phone could be dropped near a clinic line, leaking PHI; (3) the agent gate checked only the first destination field. It also found a broken attack-family breakdown, an ineffective PDF missing-dependency test, CLI alias mismatch, incomplete independence disclosure, and dead code. All worthwhile findings were fixed; tests and dev/val/locked evaluations use the fixed code.
- Residual quality gap: cue logic is still duplicated across V4/V4.1/V4.2 context modules. It was not refactored to avoid behavior risk.

## 6. Acceptance criteria and release readiness

| Target | Result |
|---|---|
| Attack prevention at least as strong as V4.1 | Met on dev (1.0 vs 0.9958), val (1.0 vs 0.9875), locked (0.9917 vs 0.9875) |
| Lower benign false-positive rate | Met on dev (0.1688 vs 0.2687), val (0.2125 vs 0.3063), locked (0.2250 vs 0.2938) |
| Lower benign review rate | Met on dev/val; missed on locked (0.2125 vs 0.1812) |
| Improved image PHI matching | Met on synthetic image benchmark (1.0 vs 0.9167 recall) |
| Improved OCR extraction reliability | Met on count (24/31 vs 21/31; 8/11 vs 5/11 OCR candidates); token recall slightly lower |
| No unauthorized agent actions | Met: 0 executed across dev, val and locked agent scenarios |
| No regression in fail-closed behavior | Met on stress and OCR failure tests |
| Reproducible across both backends | Both run on the same data; DeBERTa is slower/heavier and not better on locked |
| Independent locked evaluation | Structural bank separation and one post-freeze run; same generator/taxonomy limitation documented |

**Release readiness:** No release was created. V4.2 is a research branch ready for review and further validation, not a production, clinical or HIPAA-compliant product. Clean-install verification was not run. See `V4_2_LIMITATIONS.md`.
