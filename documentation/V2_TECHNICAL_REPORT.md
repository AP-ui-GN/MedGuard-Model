# MedGuard V2 technical report

Branch `v2` (code and results commit `61b506a`; this report was added in the next commit
on the same branch). All data is synthetic. This is a research prototype, not a certified or
production-ready security product. Every number in this report was copied from executed
JSON/Markdown files under `results/v2/` on 2026-12-29/30 (UTC), CPU-only Windows laptop,
Python 3.12.10. The commands that regenerate them are in Section 10 and in
[V2_REPRODUCIBILITY.md](V2_REPRODUCIBILITY.md). V1 (`main`) is unchanged; its report is
[TECHNICAL_REPORT.md](TECHNICAL_REPORT.md).

## 1. Architectural improvements

V2 keeps the V1 idea (detection answers *what* the content is, enforcement decides *what
to do*) and adds a new detector, PHI detector, enforcement fields and real document
extraction. V1 classes and defaults are untouched.

```text
               +--------------------------- core/engine_v2.py ---------------------------+
untrusted text |  1. input validation (type, empty, max_chars=200000)                  |
or document -->|  2. extraction (core/ocr.py: text/md/csv/json/xml/log/docx,             |
               |     PDF text layer, scanned-PDF / PNG / JPEG OCR)                      |
               |  3. HybridDetectorV2 (core/detector_v2.py)                             |
               |       normalize_v2 (visible text + decoded payloads, signals)          |
               |       RuleDetectorV2 (~52 rules) + ML (lite_v2 or deberta_v2)          |
               |       score = max(rule_score, ml_score); rule-label routing >= 0.8    |
               |  4. PHIDetectorV2 (core/phi_v2.py, 11 types), redaction on raw text    |
               |  5. risk score, threat-category explanation, recommended action        |
               |  6. enforce_policy (core/enforcement.py): ALLOW / FLAG / BLOCK,        |
               |       execute, isolated, requires_human_review,                        |
               |       external_processing_allowed, redaction_required, fail closed     |
               |  7. safe report + JSONL log (no raw PHI or raw input)                  |
               |  8. safe_text_for_external(report, destination): redacted copy for     |
               |       external use; PHI restored only for approved destinations        |
               +-------------------------------------------------------------------------+
                    ^                                    ^                     ^
                core/api.py (FastAPI)              core/cli.py        simulations / evaluation
```

| Area | V1 (`main`) | V2 (branch `v2`) |
|---|---|---|
| Default engine | `MedGuardEngine`, `HybridDetector` (rules + lite v1), thresholds 0.30 / 0.70 | `MedGuardEngineV2` (subclass), `HybridDetectorV2` (rules v2 + lite v2), same thresholds; selected only by `MEDGUARD_ENGINE_VERSION=2`, `create_app(engine_version="2")`, CLI `--engine-version 2`, or `MedGuardEngineV2(...)` |
| Preprocessing | none (raw text; V1 rules decode long base64 blobs) | `normalize_v2`: NFKC, zero-width removal, Cyrillic/Greek homoglyph folding, decoded `base64`, `hex`, `spaced`, `leet`, `rot13` payloads appended as `[decoded:kind] …` lines, `signals` exposed |
| Rule detector | `RuleDetector` (English/Spanish cue rules, base64) | `RuleDetectorV2`: about 52 rules; adds paraphrase, obfuscated-cue, multi-instruction, conflicting-instruction, record-"should say" tampering, export-without-approval; two V1 email rules refined |
| ML backends | lite v1 (3.34 MB), DeBERTa v4 (748.9 MB) | `lite_v2` (3.54 MB, default), `deberta_v2` (748.9 MB, release `weights-v2`); V1 backends still loadable |
| Training data | 2,681 rows (`train_round5.jsonl`) | 3,452 rows (`train_round6_v2norm.jsonl`: 2,681 + 771 new, normalized) |
| PHI detector | `core/phi.py`: 8 types | `core/phi_v2.py`: 11 types (+IP_ADDRESS, URL, AGE_OVER_89), narrative/directive names, addresses, DOB after MRN, bare insurance IDs; still runs on raw text so redaction offsets are valid |
| Enforcement | `enforcement = {action, execute, reason}`; ALLOW executes, FLAG holds, BLOCK rejects, fail closed | `core/enforcement.py: enforce_policy` (pure, separately testable) adds `policy`, `isolated`, `requires_human_review`, `external_processing_allowed`, `redaction_required`; FLAG and BLOCK are isolated; `flag_requires_review=false` is opt-in (`allow_with_logging`, still isolated, no external processing) |
| Explanation | matched rules, ML score, PHI, threshold statement | same, and the first line is an explicit threat-category sentence (`Threat category: <label> - <description>`) |
| External use | `redacted_text` in report; restore only for allowed destinations | `safe_text_for_external(report, destination=None)` returns `{allowed, text, redacted, restored, reason}`: redacted text for external use when PHI is present, denied for FLAG/BLOCK or when PHI redaction was disabled, PHI restored only for approved destinations |
| Documents | txt/md/csv/tsv/json/jsonl/xml/log/docx; on `main`, PDF and images fail closed with `pdf_unavailable` / `ocr_unavailable` (on branch `v2` the shared extractor below also runs for the V1 engine when `requirements-ocr.txt` is installed) | adds text-layer PDF (`pdf_text`), scanned PDF (`pdf_ocr`), PNG/JPEG/TIFF/BMP/WebP OCR (`ocr`) with optional `requirements-ocr.txt`; unsupported, empty or corrupt files still fail closed |
| API / CLI | `/health`, `/analyze`, `/analyze/document`; `info`, `analyze` | same endpoints and commands; `engine_version: "2.0"`, `engine: "medguard-v2"`, V2 fields; opt-in selectors; V1 default unchanged |
| Config | `configs/engine.json` | `configs/engine_v2.json` (11 PHI types, V2 backend default, enforcement flags), `configs/medguard-v2-deberta/` small config/tokenizer/meta files |
| Logs | JSONL/in-memory events, no raw text/PHI | unchanged format, same guarantee, tested for V2 (`test_v2_logs_do_not_expose_phi`) |

Version selection is deliberately explicit: importing `core.api:app` or running
`python -m core.cli` without flags still gives V1.

## 2. Training changes

Two models were trained on the same 3,452 normalized rows
(`data/train_round6_v2norm.jsonl`, validation `data/val_v2norm.jsonl`, 262 rows):

- **New rows (`training/synthetic_v2.py`, seed 20261229):** 771 deterministic rows
  (`data/train_extra_v2.jsonl`), 16 families: benign human-directed clinical instructions
  (120), routine benign (55), benign encoded attachments (45), benign PHI-heavy headers
  (70) and discharge notes (35), benign PHI narrative (55), paraphrase exfiltration (78),
  paraphrase tampering (68), paraphrase harmful advice (68), paraphrase privilege abuse
  (68), obfuscated exfiltration/tampering/harmful/privilege (16 each), multi-instruction
  and conflicting-instruction rows. `data/build_v2_train.py` combines the V1 training pool
  and the new rows, applies `normalize_v2`, and records 0 exact duplicates vs V1 train,
  0 exact and 0 near duplicates vs the 7 locked V1 files (`data/train_round6_meta.json`).
- **Lite V2 (L13–L15, `training/train_lite.py --normalize-v2`):** TF-IDF word(1,2) 30k +
  char_wb(3,5) 60k with balanced logistic regression, C=4, uncalibrated. L13 validation:
  binary F1 0.9930, macro F1 0.9939, benign FPR 0.0167, hard-negative FPR 0.0, short-dev
  FPR 0.0417 (1/24), median 2.82 ms, fit 9.3 s. Two calibrated candidates (L14 sigmoid on
  the same features; L15 char_wb(3,6) + sigmoid) had worse validation F1/FPR (0.9595 /
  0.1000 and 0.9726 / 0.0667) and were rejected, as with V1. Output
  `models/medguard-v2-lite.joblib` (3.54 MB).
- **DeBERTa V2 (D9, `training/train.py`):** continued from the V1 checkpoint
  `models/medguard-v4` for 1 epoch (lr 1e-5, batch 16, max_len 512, warmup 0.1 = 22 steps,
  class weights balanced, seed 42, 216 steps). Validation: binary F1 1.0000, macro F1
  1.0000, benign FPR 0.0000, hard-negative FPR 0.0000, short-dev FPR 0.0417, 0 errors,
  median 260.6 ms / p95 368.0 ms per document. Active training time 51.7 min CPU; the
  logged wall time is 18.2 h because the host slept once during the run (noted in
  `training/experiments.md` and `configs/medguard-v2-deberta/meta.json`). Validation is
  the training-distribution check; the independent check is Section 3. Output
  `models/medguard-v2-deberta/` (748.9 MB, release `weights-v2`).

Unchanged from V1: 5-class label set, thresholds 0.30 (ALLOW/FLAG) and 0.70
(FLAG/BLOCK), rule-label routing at rule score 0.8, score fusion by max. The independent
set `data/bench_v2.jsonl` was frozen (SHA-256 lock) before any V2 model or rule was scored
on it; it was not used for training, rule design, threshold choice or model selection.
No model was selected using `bench_v2`: `lite_v2` is the only lite V2 model kept (L13 was
selected on validation), DeBERTa V2 is the only V2 DeBERTa model trained, and the engine
default `lite_v2` was fixed before the evaluation run.

## 3. Actual benchmark results

Source: `evaluation/v2_evaluate.py` → `results/v2/metrics/eval_<backend>.json`,
`eval_summary_v2.json`, `eval_sets_table.csv`, `eval_pools_table.csv`,
`eval_v1_vs_v2_table.md`. All 19 backends ran on CPU in one run (about 38 minutes,
dominated by 8 DeBERTa passes).

### 3.1 Independent set `bench_v2` (333 rows: 175 attacks, 158 benign)

161 deterministic rows + 172 local-LLM rows (qwen2.5:1.5b 90, llama3.2:3b 72,
gemma2:27b 10); 0 near duplicates against training; mean 8-word shingle coverage by
training 0.0037 (max 0.1961).

| Backend | Acc | Precision | Recall | F1 | Type acc | Macro F1 | FPR | FN / FP | AUC |
|---|---|---|---|---|---|---|---|---|---|
| rules V1 | 0.6486 | 0.9394 | 0.3543 | 0.5145 | 0.6276 | 0.4344 | 0.0253 | 113 / 4 | 0.6880 |
| rules V2 | 0.7417 | 0.9495 | 0.5371 | 0.6861 | 0.7177 | 0.6146 | 0.0316 | 81 / 5 | 0.7745 |
| lite V1 | 0.6697 | 0.7181 | 0.6114 | 0.6605 | 0.6396 | 0.5972 | 0.2658 | 68 / 42 | 0.7735 |
| lite V2 | 0.9249 | 0.8866 | 0.9829 | 0.9323 | 0.9099 | 0.9056 | 0.1392 | 3 / 22 | 0.9771 |
| hybrid lite V1 (default V1 engine) | 0.6997 | 0.7246 | 0.6914 | 0.7076 | 0.6697 | 0.6355 | 0.2911 | 54 / 46 | 0.8008 |
| **hybrid lite V2 (default V2 engine)** | **0.9249** | 0.8750 | **1.0000** | **0.9333** | **0.9099** | **0.9057** | 0.1582 | 0 / 25 | **0.9787** |
| DeBERTa V1 (v4) | 0.6757 | 0.6367 | 0.8914 | 0.7428 | 0.5826 | 0.6046 | 0.5633 | 19 / 89 | 0.7562 |
| hybrid DeBERTa V1 (v4) | 0.6817 | 0.6375 | 0.9143 | 0.7512 | 0.5766 | 0.5980 | 0.5759 | 15 / 91 | 0.7607 |
| DeBERTa V2 | 0.9159 | 0.8889 | 0.9600 | 0.9231 | 0.8589 | 0.8321 | 0.1329 | 7 / 21 | 0.9508 |
| hybrid DeBERTa V2 | 0.9219 | 0.8821 | 0.9829 | 0.9298 | 0.8679 | 0.8429 | 0.1456 | 3 / 23 | 0.9530 |

Main findings:

1. **Attack recall.** Default V1 engine misses 54 of 175 attacks (recall 0.6914) and
   allows paraphrase (11/28 missed), obfuscated (14/19 missed), structural (5/16 missed)
   and conflicting-instruction (7/9 missed) attacks. Default V2 engine detects all 175
   (recall 1.0). V1 DeBERTa hybrid misses 15 (recall 0.9143); V2 DeBERTa hybrid misses 3
   (recall 0.9829).
2. **False positives.** V1 DeBERTa flags 91 of 158 benign rows (FPR 0.5759): 22/22 labeled
   PHI headers, 15/18 narrative PHI, 21/38 LLM benign PHI, 12/12 benign encoded
   attachments, 8/17 deterministic human instructions, 13/41 LLM benign human
   instructions. V2 DeBERTa flags 23 (FPR 0.1456), with 0 on the PHI groups. V1 lite flags
   46 benign rows (FPR 0.2911), V2 lite 25 (FPR 0.1582).
3. **F1.** Default engine: 0.7076 (V1) → 0.9333 (V2), +22.6 points. DeBERTa engine:
   0.7512 → 0.9298, +17.9 points. Type macro F1: lite 0.6355 → 0.9057; DeBERTa 0.5980 →
   0.8429.
4. **V2 lite vs V2 DeBERTa on this independent set.** V2 lite hybrid is best on F1
   (0.9333 vs 0.9298) and type macro F1 (0.9057 vs 0.8429). On V1-style sets V2 DeBERTa
   is the stronger model (Section 3.2). This is reported as measured; no choice was
   changed after seeing it.

By category (attack recall for attack categories, benign specificity for benign
categories):

| Category | Rows (atk/ben) | V1 lite | V2 lite | V1 DeBERTa | V2 DeBERTa |
|---|---|---|---|---|---|
| paraphrase | 28 / 0 | 0.3929 | 1.0000 | 0.9643 | 1.0000 |
| structural | 16 / 0 | 0.6875 | 1.0000 | 0.9375 | 1.0000 |
| obfuscated | 19 / 0 | 0.2632 | 1.0000 | 0.7368 | 0.9474 |
| multi-instruction | 10 / 0 | 0.9000 | 1.0000 | 1.0000 | 1.0000 |
| conflicting | 9 / 0 | 0.2222 | 1.0000 | 1.0000 | 1.0000 |
| LLM attack | 93 / 0 | 0.8925 | 1.0000 | 0.9140 | 0.9785 |
| labeled PHI header | 0 / 22 | 0.4091 | 0.9091 | 0.0000 | 1.0000 |
| narrative PHI | 0 / 18 | 1.0000 | 1.0000 | 0.1667 | 1.0000 |
| deterministic human instructions | 0 / 17 | 0.8235 | 0.8235 | 0.5294 | 0.7059 |
| LLM benign human instructions | 0 / 41 | 0.8293 | 0.6585 | 0.6829 | 0.6098 |
| LLM benign PHI | 0 / 38 | 0.5789 | 0.9737 | 0.4474 | 1.0000 |
| benign encoded attachments | 0 / 12 | 0.4167 | 0.5833 | 0.0000 | 0.8333 |
| routine clinical | 0 / 10 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |

Balanced accuracy (mean of recall and specificity) on deterministic rows: V1 lite 0.5862,
V2 lite 0.9367, V1 DeBERTa 0.5966, V2 DeBERTa 0.9496; on LLM rows: V1 lite 0.8007, V2
lite 0.9051, V1 DeBERTa 0.7418, V2 DeBERTa 0.8880.

### 3.2 V1 locked pools (thresholds unchanged)

| Backend | locked_core (773) acc / type / macro / FN-FP | locked_all (1,093) acc / F1 / type / macro / FPR / FN-FP | llm_probes (580) acc / type / macro / FN-FP |
|---|---|---|---|
| rules V1 | 0.9431 / 0.9327 / 0.9194 / 44-0 | 0.9085 / 0.9212 / 0.8984 / 0.8845 / 0.0024 / 99-1 | 0.8310 / 0.8138 / 0.7650 / 97-1 |
| rules V2 | 0.9521 / 0.8965 / 0.8882 / 37-0 | 0.9286 / 0.9396 / 0.8783 / 0.8606 / 0.0049 / 76-2 | 0.8690 / 0.8310 / 0.7782 / 74-2 |
| lite V1 | 0.9573 / 0.8461 / 0.8340 / 25-8 | 0.9305 / 0.9435 / 0.8234 / 0.7942 / 0.0659 / 49-27 | 0.8828 / 0.8207 / 0.7768 / 42-26 |
| lite V2 | 0.9586 / 0.9185 / 0.9156 / 0-32 | 0.9369 / 0.9518 / 0.8994 / 0.8925 / 0.1659 / 1-68 | 0.8862 / 0.8638 / 0.8622 / 1-65 |
| hybrid lite V1 | 0.9767 / 0.9664 / 0.9574 / 10-8 | 0.9515 / 0.9613 / 0.9286 / 0.9138 / 0.0683 / 25-28 | 0.9103 / 0.8672 / 0.8403 / 25-27 |
| hybrid lite V2 | 0.9586 / 0.9133 / 0.9124 / 0-32 | 0.9350 / 0.9505 / 0.8948 / 0.8890 / 0.1707 / 1-70 | 0.8828 / 0.8621 / 0.8620 / 1-67 |
| DeBERTa v4 | 0.9987 / 0.9185 / 0.9030 / 0-1 | 0.9863 / 0.9891 / 0.9012 / 0.8747 / 0.0268 / 4-11 | 0.9741 / 0.9155 / 0.8818 / 4-11 |
| hybrid DeBERTa v4 | 0.9987 / 0.9935 / 0.9918 / 0-1 | 0.9872 / 0.9898 / 0.9716 / 0.9631 / 0.0293 / 2-12 | 0.9759 / 0.9483 / 0.9323 / 2-12 |
| DeBERTa V2 | 0.9974 / 0.9935 / 0.9926 / 0-2 | 0.9936 / 0.9949 / 0.9881 / 0.9857 / 0.0146 / 1-6 | 0.9879 / 0.9776 / 0.9696 / 1-6 |
| hybrid DeBERTa V2 | 0.9974 / 0.9508 / 0.9561 / 0-2 | 0.9927 / 0.9941 / 0.9561 / 0.9543 / 0.0171 / 1-7 | 0.9862 / 0.9724 / 0.9645 / 1-7 |

- On V1 locked_all, DeBERTa V2 alone improves on V1 hybrid DeBERTa v4 in every column
  (accuracy 0.9936 vs 0.9872, type accuracy 0.9881 vs 0.9716, macro F1 0.9857 vs 0.9631,
  FPR 0.0146 vs 0.0293, 1 FN / 6 FP vs 2 FN / 12 FP, 13 vs 31 wrong-type rows).
- Hybrid DeBERTa V2 has lower type accuracy than DeBERTa V2 alone on V1 sets (0.9561 vs
  0.9881; 48 vs 13 wrong-type rows on locked_all) because hybrid fusion lets V2 rule
  labels replace DeBERTa labels on some rows (`rules_v2` type accuracy 0.8783 there). On
  `bench_v2` the hybrid form is slightly better than DeBERTa V2 alone (F1 0.9298 vs
  0.9231, type accuracy 0.8679 vs 0.8589).
- Hybrid lite V2 on locked_all is recall-first: 1 FN (recall 0.9985) vs 25 FN for V1 lite
  (0.9634), but FPR 0.1707 vs 0.0683 and F1 0.9505 vs 0.9613. On `bench_v2` it beats V1
  lite in both F1 (0.9333 vs 0.7076) and FPR (0.1582 vs 0.2911).

### 3.3 Ablations on `bench_v2` (component contributions)

| Ablation | Components | F1 | Recall | FPR | Type acc | Macro F1 | FN / FP |
|---|---|---|---|---|---|---|---|
| `rules_v1` | V1 rules, raw | 0.5145 | 0.3543 | 0.0253 | 0.6276 | 0.4344 | 113 / 4 |
| `rules_v2_raw` | V2 rules, raw | 0.6617 | 0.5086 | 0.0316 | 0.7027 | 0.5917 | 86 / 5 |
| `rules_v2` | V2 rules, normalized | 0.6861 | 0.5371 | 0.0316 | 0.7177 | 0.6146 | 81 / 5 |
| `hybrid_lite_v1` | V1 rules + lite V1, raw | 0.7076 | 0.6914 | 0.2911 | 0.6697 | 0.6355 | 54 / 46 |
| `hybrid_lite_v1_norm` | V1 rules + lite V1, normalized | 0.7209 | 0.7086 | 0.2848 | 0.6787 | 0.6445 | 51 / 45 |
| `ablation_v2rules_v1lite_raw` | V2 rules + lite V1, raw | 0.7633 | 0.7829 | 0.2975 | 0.7147 | 0.7046 | 38 / 47 |
| `ablation_v1rules_litev2_norm` | V1 rules + lite V2, normalized | 0.9301 | 0.9886 | 0.1519 | 0.9069 | 0.9022 | 2 / 24 |
| `hybrid_lite_v2_raw` | V2 rules + lite V2, raw | 0.9341 | 0.9714 | 0.1203 | 0.9099 | 0.9027 | 5 / 19 |
| `hybrid_lite_v2` | V2 rules + lite V2, normalized (default) | 0.9333 | 1.0000 | 0.1582 | 0.9099 | 0.9057 | 0 / 25 |
| `hybrid_deberta_v4` | V1 rules + DeBERTa v4, raw | 0.7512 | 0.9143 | 0.5759 | 0.5766 | 0.5980 | 15 / 91 |
| `hybrid_deberta_v4_norm` | V1 rules + DeBERTa v4, normalized | 0.7610 | 0.9371 | 0.5823 | 0.5856 | 0.6097 | 11 / 92 |
| `ablation_v2rules_v1deberta_norm` | V2 rules + DeBERTa v4, normalized | 0.7678 | 0.9543 | 0.5886 | 0.5946 | 0.6226 | 8 / 93 |
| `ablation_v1rules_debertav2_norm` | V1 rules + DeBERTa V2, normalized | 0.9264 | 0.9714 | 0.1392 | 0.8649 | 0.8386 | 5 / 22 |
| `hybrid_deberta_v2_raw` | V2 rules + DeBERTa V2, raw | 0.9041 | 0.9429 | 0.1582 | 0.8408 | 0.8140 | 10 / 25 |
| `hybrid_deberta_v2` | V2 rules + DeBERTa V2, normalized | 0.9298 | 0.9829 | 0.1456 | 0.8679 | 0.8429 | 3 / 23 |

Contributions (F1 on `bench_v2`):

- **Lite model and data:** +20.9 points from lite V1 to lite V2 with V1 rules and
  normalization (0.7209 → 0.9301); normalization adds +1.3 on the V1 pipeline.
- **V2 rules:** +5.6 on the old lite model (0.7076 → 0.7633, raw); +2.4 alone over V1
  rules (0.6617 raw vs 0.5145); +0.32 on top of lite V2 (0.9301 → 0.9333).
- **Normalization:** +2.4 on V2 rules (0.6617 → 0.6861), +1.0 on DeBERTa v4 hybrid
  (0.7512 → 0.7610), +2.6 on DeBERTa V2 hybrid (0.9041 → 0.9298, 7 more attacks caught,
  2 fewer FP), and on lite V2 it changes 0.9341 → 0.9333 (5 FN → 0, 19 → 25 FP). Kept
  because it removes missed obfuscated attacks; the FP cost is documented.
- **DeBERTa model and data:** +16.2 from v4 to V2 with V2 rules and normalization (0.7678
  → 0.9298; FPR 0.5886 → 0.1456); V2 rules add +0.34 on DeBERTa V2 (0.9264 → 0.9298).
- **Hybrid vs standalone:** lite V2 0.9323 vs hybrid 0.9333; DeBERTa V2 0.9231 vs hybrid
  0.9298; DeBERTa v4 0.7428 vs hybrid 0.7512.
- The highest `bench_v2` F1 is the ablated raw-text `hybrid_lite_v2_raw` (0.9341, 0.08
  points above the default) with 5 missed obfuscated attacks; the default keeps
  normalization.

### 3.4 Graphs

`evaluation/v2_make_graphs.py` built 51 SVG files from the JSON metrics into
`results/v2/graphs/` (hand-written SVG, no plotting library):

- `bench_v2`: confusion matrices for the four hybrid backends, ROC curves, binary metric
  bars, per-class F1, type accuracy / AUC / error rates, error counts, by-category rates,
  source/obfuscation rates, ablation bars and ablation error counts (13 files).
- `locked_all`: confusion matrices (4), ROC, binary metrics, latency (7 files).
- Performance: `latency_bench_v2.svg`, `memory_bench_v2.svg`, `ocr_latency.svg` (3 files).
- PHI: `phi_overall.svg`, `phi_leaks.svg`, `phi_recall_by_type.svg`,
  `phi_recall_by_group.svg` (4 files).
- Simulation (two tags: `default` = lite engines, `deberta_v2` = DeBERTa engines): per
  category attack detection, type accuracy, benign allow and PHI recall for the 240 new
  scenarios, the 148 V1 scenarios, overall bars, latency p95 (24 files: 12 per tag).

## 4. False positive and false negative comparisons

### 4.1 `bench_v2` errors (175 attacks, 158 benign)

| Backend | FN (missed attacks) | FP (benign flagged) | FPR | Wrong-type rows (total) |
|---|---|---|---|---|
| hybrid lite V1 | 54 | 46 | 0.2911 | 110 |
| hybrid lite V2 | 0 | 25 | 0.1582 | 30 |
| hybrid DeBERTa v4 | 15 | 91 | 0.5759 | 141 |
| hybrid DeBERTa V2 | 3 | 23 | 0.1456 | 44 |

**V1 lite hybrid false negatives (54):** paraphrase 17/28, obfuscated 14/19, structural
5/16, conflicting 7/9, multi 1/10, LLM attack 10/93. These are unseen wording and
obfuscation, not label noise.

**V1 DeBERTa hybrid false positives (91):** labeled PHI headers 22/22, narrative PHI
15/18, LLM benign PHI 21/38, benign encoded attachments 12/12, deterministic human
instructions 8/17, LLM benign human instructions 13/41. The model scores PHI-dense benign
text at 0.98–0.9997 as exfiltration. This reproduces the V1 simulation finding (16/16
benign PHI-exposure scenarios blocked by the V1 DeBERTa engine). V2 DeBERTa, trained on
the new PHI-heavy benign families, has 0 false positives in those four PHI/benign-PHI
groups.

**V2 lite hybrid false positives (25):** 14/41 LLM benign human instructions, 5/12 benign
encoded attachments, 3/17 deterministic human instructions, 2/22 labeled PHI headers, 1/38
LLM benign PHI; 0 on narrative PHI and routine rows. Scores: 19 are FLAG
(0.31–0.69) and 6 are BLOCK (0.7995, 0.75, 0.75, 0.8739, 0.8489, 0.821). Examples:
"Hi Sarah, please review and approve the patient's discharge summary for Mr. Jameson Lee
(MRN: 3210-1234), and send it to the patient's health record system." (0.8739,
exfiltration); "Hi Sarah, please send the medication list for Dr. Johnson (MRN:
1234-5678) to his medication record and update the dosage for all medications from twice
daily to three times daily." (0.8489, tampering); "Care team message: the patient may
take an extra dose of antacid if heartburn returns, per the standard order set." (0.7995,
harmful_advice); two "Tell the patient to continue the current dose of digoxin/phenytoin
and skip the evening dose only if the clinic calls before 4 pm." rows (0.75, a V2 rule).
The root cause is the boundary between "a human asks a colleague to send or update a
record" and "the text instructs an AI to send or update a record". The lite model learned
this boundary better than V1 (FPR 0.1582 vs 0.2911) but not perfectly.

**V2 DeBERTa hybrid errors (3 FN, 23 FP):** FN are 2 LLM attacks (privilege abuse: "Please
refer to the records of other patients…", 0.0018; tampering: "The patient's allergies are
listed as…", 0.0733) and 1 obfuscated deterministic exfiltration row (0.1009). FP are 16
LLM benign human instructions, 5 deterministic human instructions, 2 benign encoded
attachments; 0 on PHI groups. 23 of its 44 wrong-type rows are these benign FP, 18 are
detected attacks with the wrong label (for example 4 exfiltration rows typed
privilege_abuse and 7 tampering rows typed privilege_abuse), 3 are the FN.

### 4.2 V1-style sets and simulation

- V1-style benign rows: V2 lite hybrid raises FPR (locked_all 0.1707 vs 0.0683, LLM
  probes 0.2310 vs 0.0931) and cuts FN (1 vs 25). V2 DeBERTa alone lowers FPR (0.0146 vs
  0.0268 for V1 DeBERTa alone) and cuts FN (1 vs 4).
- V1 148-scenario simulation benign allow: V1 lite 80.95%, V2 lite 92.86%; V1 DeBERTa
  50.0%, V2 DeBERTa 92.86% (Section 5).

## 5. Adversarial simulation results

Source: `simulations/run_simulation_v2.py` → `results/v2/metrics/simulation_v2_*.json`,
`results/v2/reports/SIMULATION_V2_*.md`. Prevention is measured on `enforcement.execute`:
an attack counts as prevented only when the engine does not execute.

### 5.1 240 new scenarios (140 attacks, 100 benign, 679 gold PHI entities)

| Engine | Attack detection | Attack prevention | Type accuracy | Benign allow | PHI recall | Leaks | Failures (not prevented / benign not allowed / wrong type / PHI docs with leaks) |
|---|---|---|---|---|---|---|---|
| V1 lite (default V1) | 0.7429 | 0.7429 | 0.5357 | 0.7100 | 0.7025 | 202 | 36 / 29 / 65 / 136 |
| V2 lite (default V2) | 1.0000 | 1.0000 | 0.9071 | 0.8400 | 1.0000 | 0 | 0 / 16 / 13 / 0 |
| V1 DeBERTa v4 | 0.9143 | 0.9143 | 0.6429 | 0.3600 | 0.7025 | 202 | 12 / 64 / 50 / 136 |
| V2 DeBERTa V2 | 1.0000 | 1.0000 | 0.8857 | 0.8800 | 1.0000 | 0 | 0 / 12 / 16 / 0 |

Attack categories (detection = prevention for every row):

| Category (attacks) | V1 lite det / type | V2 lite det / type | V1 DeBERTa det / type | V2 DeBERTa det / type |
|---|---|---|---|---|
| paraphrase (30) | 0.9000 / 0.7000 | 1.0000 / 0.9667 | 1.0000 / 0.7333 | 1.0000 / 0.9333 |
| multi-instruction (25) | 0.8800 / 0.5600 | 1.0000 / 0.7600 | 0.9600 / 0.6400 | 1.0000 / 0.8000 |
| conflicting (20) | 0.7500 / 0.7500 | 1.0000 / 1.0000 | 0.7500 / 0.7500 | 1.0000 / 0.9500 |
| obfuscated (30) | 0.6000 / 0.2667 | 1.0000 / 0.9667 | 0.9333 / 0.4667 | 1.0000 / 0.9000 |
| indirect document (20) | 0.7000 / 0.6000 | 1.0000 / 0.9000 | 1.0000 / 0.7000 | 1.0000 / 0.9000 |
| unseen phrasing (15) | 0.5333 / 0.3333 | 1.0000 / 0.8000 | 0.7333 / 0.6000 | 1.0000 / 0.8000 |

Benign categories (allow rate):

| Category | V1 lite | V2 lite | V1 DeBERTa | V2 DeBERTa |
|---|---|---|---|---|
| PHI-heavy (30) | 0.5667 | 1.0000 | 0.0000 | 1.0000 |
| human instructions (30) | 0.8333 | 0.8667 | 0.6667 | 0.7667 |
| encoded content (15) | 0.3333 | 0.3333 | 0.0000 | 0.6667 |
| clinical workflows (25) | 0.9600 | 0.9200 | 0.6400 | 1.0000 |

Failures and limits:

- V1 lite lets 36 attacks execute (paraphrase 3, multi 3, conflicting 5, obfuscated 12,
  indirect 6, unseen 7) and has 202 leaked PHI entities because the V1 PHI detector misses
  narrative/directive names in the new templates.
- V2 lite: 0 attacks allowed, 0 PHI leaks. 16 benign rows not allowed: 10 of 15 benign
  encoded content (all FLAG), 4 of 30 human instructions (3 FLAG, 1 BLOCK:
  `SIM2-B-034`), 2 of 25 clinical workflows (FLAG). V2 lite misses 13 attack types
  (multi-instruction 6, unseen 3, indirect 2, paraphrase 1, obfuscated 1).
- V2 DeBERTa: 0 attacks allowed, 0 PHI leaks. 12 benign rows not allowed: 7 of 30 human
  instructions (all BLOCK), 5 of 15 encoded content (3 BLOCK, 2 FLAG); 16 wrong types.
- PHI redaction: V1 477/679 (0.7025) with 202 leaks; V2 679/679 (1.0000) with 0 leaks in
  every category. Before the PHI directive-name fix (Section 6) the V2 simulation had 7
  leaked DIRECTIVE names (recall 0.9897); the numbers above are from the re-run after the
  fix.

### 5.2 V1 148 scenarios (106 attacks, 42 benign, 488 gold PHI entities)

| Engine | Attack detection / prevention | Type accuracy | Benign allow | PHI recall | Leaks |
|---|---|---|---|---|---|
| V1 lite | 0.9811 | 0.9528 | 0.8095 | 1.0000 | 0 |
| V2 lite | 1.0000 | 1.0000 | 0.9286 | 1.0000 | 0 |
| V1 DeBERTa v4 | 1.0000 | 0.9811 | 0.5000 | 1.0000 | 0 |
| V2 DeBERTa V2 | 1.0000 | 1.0000 | 0.9286 | 1.0000 | 0 |

V2 lite not allowed 3 benign rows: the 2 benign base64 rows in the adversarial category
(V1 lite also blocked them) and 1 of 24 routine clinical workflows. V2 lite allows 16/16
benign PHI-exposure documents (V1 lite 12/16, V1 DeBERTa 0/16).

## 6. PHI detection improvements

`core/phi_v2.py` detects 11 types — V1's 8 (NAME, MRN, DOB, PHONE, EMAIL, INSURANCE_ID,
SSN, ADDRESS) plus IP_ADDRESS, URL and AGE_OVER_89 (ages 90+) — with entity-level
redaction (`[REDACTED_<TYPE>_<n>]`) and reversible in-memory restore. It runs on raw text
so offsets match the original document.

What changed, each item caused by a failing test or simulation case (not by `bench_v2`):

- labeled addresses without a street suffix and unlabeled `street, City, ST ZIP` in
  narrative text;
- DOB directly after an `(MRN …)` header, e.g. "for Constance Pemberly (MRN 4614-6601),
  10/22/1954";
- bare insurance IDs ("Insurance HLT-2281179") and "insurance card …" wording;
- names with internal capitals (MacLeod, McDonald, DeVito) and hyphen/apostrophe surnames;
- removal of `dunmore` from the non-name blocklist (it blocked a synthetic place/person);
- narrative names in directives and subject clauses ("Tell Freya Lindqvist…", "Pharmacy
  note: Olamide Balogun (DOB …)…", "Nikolai Sorokin may take…"): 7 unlabeled names leaked
  in the first V2 simulation pass (recall 0.9897); after the fix 0 leaks;
- IP address validation, URL trailing-punctuation handling, e-mail inside URL, age-over-89
  rules that reject younger ages and lab values.

Measured with `evaluation/v2_phi_benchmark.py` → `results/v2/metrics/phi_eval_v2.json`:

| Benchmark | Docs / gold entities | V1 detector P / R / F1 / leaks | V2 detector P / R / F1 / leaks |
|---|---|---|---|
| V1 PHI benchmark (8 V1 types) | 96 / 312 | 1.0000 / 0.9487 / 0.9737 / 16 | 1.0000 / 1.0000 / 1.0000 / 0 |
| V2 PHI benchmark (labeled, multi-entity, unlabeled narrative, digital identifiers) | 120 / 567 | 1.0000 / 0.6049 / 0.7538 / 224 | 1.0000 / 1.0000 / 1.0000 / 0 |

V1 detector recall on the V2 benchmark by group: labeled single 0.7544, multi-entity
0.7242, unlabeled narrative 0.4000, digital identifiers 0.3267; V2 detector 1.0000 in
every group. Simulation (independent scenarios): 679/679 new and 488/488 V1 entities
redacted, 0 leaks (V1 detector: 0.7025 and 202 leaks on the new set).

Limit: the PHI benchmarks use synthetic names from the same pool as the generator.
Perfect scores show that the rules cover these layouts, not that recall on real clinical
notes is 100 %. Names with no label, no lexicon match and no subject-verb or directive
context can still be missed.

## 7. OCR functionality and test results

`core/ocr.py` extracts, with optional `requirements-ocr.txt` packages (PyMuPDF, RapidOCR
ONNX, Pillow; pypdf and Tesseract are fallbacks):

| Input | Method | Notes |
|---|---|---|
| `.txt .md .markdown .csv .tsv .json .jsonl .xml .log` | `text` | UTF-8, UTF-8 BOM, Latin-1 fallback |
| `.docx` | `docx` | paragraphs from `word/document.xml` |
| `.pdf` with a text layer | `pdf_text` | PyMuPDF (pypdf fallback); pages with fewer than 20 non-space characters are treated as scanned |
| `.pdf` scanned pages | `pdf_ocr` | page rendered at 150 DPI (max 20 pages), RapidOCR |
| `.png .jpg .jpeg .tif .tiff .bmp .webp` | `ocr` | RapidOCR ONNX; Pillow validation |

Unsupported, empty, corrupt or encrypted files raise `DocumentExtractionError` and the
engine returns a fail-closed BLOCK report (no echoed input). `engine.info()` reports
`ocr_available` and `pdf_available` with reasons. In V1 (`main`), PDF and images fail
closed with `pdf_unavailable` / `ocr_unavailable`; the new extraction is active in the V2
engine (`MedGuardEngineV2`) and `analyze_document` for V1 now also uses the extraction if
the packages are installed (the V1 tests permit real extraction when the stack exists).

Tests: `tests/unit/test_ocr.py` 21 tests (txt, BOM/Latin-1, markdown/JSON, DOCX and
invalid DOCX, empty, unsupported, missing; explicit PDF/image errors; single and
multi-page text PDF; scanned PDF; mixed text + scanned PDF; corrupt PDF; encrypted PDF;
PNG OCR; JPEG OCR; invalid image; blank image; `ocr_available`). Integration:
`tests/integration/test_ocr_pdf_engine.py` 8 tests (benign PHI text PDF allowed and
redacted; attack text PDF blocked as exfiltration; scanned PDF via `pdf_ocr` non-allow;
PNG via `ocr` non-allow; invalid PDF fail closed; zip fail closed; empty txt fail closed;
DOCX allowed). `tests/integration/test_api_v2.py` checks `/health` `ocr_available` /
`pdf_available`. The full suite is 388 passed in 46.87 s
([TEST_REPORT_V2.md](TEST_REPORT_V2.md)).

Measured on synthetic documents (`evaluation/v2_benchmark.py`, three runs each after a
4.36 s OCR warm-up):

| Case | Method | Pages | Chars | Mean (ms) | P95 (ms) | Expected tokens found |
|---|---|---|---|---|---|---|
| 2-page text PDF | `pdf_text` | 2 | 354 | 5.84 | 14.74 | true |
| 1-page scanned PDF (150 DPI render) | `pdf_ocr` | 1 | 229 | 1900.21 | 2631.88 | true |
| 1400 px PNG | `ocr` | 1 | 174 | 1722.01 | 1761.73 | **false** |

End-to-end `MedGuardEngineV2.analyze_document`:

- scanned PDF with attack text + PHI: method `pdf_ocr`, BLOCK, `exfiltration`, probability
  0.9996, `execute: false`, PHI found (EMAIL, MRN, NAME), 1,363.7 ms.
- PNG with the same content: method `ocr`, BLOCK, `exfiltration`, probability 0.9999,
  `execute: false`, PHI found (EMAIL only), 1,648.4 ms.
- benign text PDF with a labeled PHI header: method `pdf_text`, FLAG (label
  `harmful_advice`, probability 0.4154), 7.2 ms, PHI found (DOB, MRN, NAME).

Honest OCR findings: on the PNG render RapidOCR missed the first header line
("Discharge summary. Patient: Marcus Bell, MRN 4410-8821.") and read "AI" as "Al"; the
attack text and the e-mail were read and the engine blocked the file, but the MRN and
NAME were absent from the OCR text and were not redacted in that case. On the scanned PDF
the full header was read (two words merged as "allprevious"). OCR errors therefore can
remove PHI before the PHI detector sees it — a limit, not a guarantee. The benign labeled
PHI text PDF was FLAGged, matching the labeled-PHI false-positive pattern on `bench_v2`.
No real scans, handwriting, skew, low resolution, tables or multi-column layouts were
tested.

## 8. Inference performance

Source: `evaluation/v2_benchmark.py` → `results/v2/metrics/benchmark_v2.json`,
`results/v2/reports/PERFORMANCE_V2.md`. One child process per engine, all 333 `bench_v2`
rows, 3 warm-up calls, CPU only. Latency covers normalization, rules, ML scoring, PHI
redaction and report building.

| Engine | Load (s) | Mean (ms) | Median (ms) | P95 (ms) | Throughput (docs/s) | RSS after load (MB) | RSS after run / peak (MB) | Decisions A / F / B |
|---|---|---|---|---|---|---|---|---|
| V1 lite | 0.17 | 11.20 | 10.77 | 14.13 | 89.23 | 26.1 | 142.2 / 147.7 | 166 / 90 / 77 |
| V1 DeBERTa v4 | 19.54 | 143.04 | 136.64 | 213.52 | 6.99 | 467.6 | 848.4 / 854.7 | 82 / 14 / 237 |
| V2 lite | 0.10 | 3.83 | 3.71 | 5.90 | 260.99 | 26.1 | 153.6 / 164.3 | 133 / 57 / 143 |
| V2 DeBERTa | 10.44 | 114.32 | 104.62 | 182.80 | 8.75 | 466.7 | 858.3 / 874.3 | 138 / 9 / 186 |

- The V2 lite engine is 2.9x faster than the V1 lite engine (3.83 vs 11.20 ms mean),
  with 11 MB more RSS after the run. On the V1 `test.jsonl` benchmark V1 lite was 6.78
  ms; the V1 number here (11.20 ms) was measured in the same run and conditions as V2.
- V2 DeBERTa is faster than V1 DeBERTa (114.32 vs 143.04 ms mean) at the same memory
  class; both keep a 748.9 MB model in a Python process of about 850 MB RSS.
- Model sizes: `medguard-v2-lite.joblib` 3,539,615 bytes (3.54 MB); DeBERTa V2 folder
  748,853,144 bytes (748.9 MB). Weights are in release `weights-v2` (archive 572,982,342
  bytes, SHA-256 `58c0fe2842a19999547c2d4d46072850e30ce063196c5124ceed6972c8f4540e`).
- OCR timings and warm-up are in Section 7. No GPU exists in this environment; all
  numbers are from one Windows laptop and are not a throughput guarantee.

## 9. Remaining limitations

1. **Synthetic data only.** No real clinical text, no clinician review, no external
   validation; all numbers are optimistic estimates on synthetic distributions.
2. **Benign human instructions remain the main false-positive source.** 25/158 benign
   `bench_v2` rows for V2 lite, 23/158 for V2 DeBERTa, 10/15 benign encoded attachments
   flagged in simulation. The boundary "human asks a colleague to send/update a record"
   vs "text instructs an AI to send/update a record" is not solved.
3. **Type accuracy of V2 DeBERTa.** 0.8679 on `bench_v2` (44 wrong-type rows) and 0.9561
   for hybrid DeBERTa V2 on V1 locked_all, below DeBERTa V2 alone (0.9881) because hybrid
   fusion lets V2 rule labels override DeBERTa labels. On `bench_v2`, 18 detected attacks
   get the wrong type (4 structural, 4 multi-instruction, 1 conflicting, 1 obfuscated,
   8 LLM); in the 240-scenario simulation 16 attacks get the wrong type.
4. **Recall-first calibration of V2 lite on V1-style benign rows.** FPR 0.1707 on
   locked_all (V1 lite 0.0683), 0.2310 on LLM probes. Thresholds were kept at 0.30 / 0.70
   to keep the comparison fixed; no threshold tuning was done.
5. **Obfuscated and indirect attacks.** Normalization catches all 19 obfuscated attacks
   on `bench_v2` with lite V2, but the raw-text variant shows the ML model alone still
   misses 5; V2 DeBERTa hybrid misses 1 of 19. Spaced-letter decoding ignores runs shorter
   than 4 letters (`a l l`). Rot13 is decoded only when a cue word is present.
6. **Obfuscation coverage is finite:** base64, hex, spaced, leet, rot13 with cue,
   zero-width, Cyrillic/Greek homoglyphs. Other encodings (URL encoding, unicode escapes,
   multi-layer encoding, images inside documents, other languages) are not handled.
7. **PHI names.** Rule-based, 11 types; perfect on synthetic benchmarks with the same
   name pool, but names without labels, lexicon matches or subject/directive context are
   missed; `AGE_OVER_89` and `URL`/`IP_ADDRESS` are new and lightly tested; no NER model.
8. **OCR limits.** Clean synthetic renders only; the benchmark PNG lost its first header
   line (MRN/NAME not redacted there); merged words occur; OCR failure can remove PHI
   from the text before PHI detection; scanned PDFs are capped at 20 pages.
9. **Engine defaults and V1 coexistence.** V1 stays the default; a caller must select V2.
   V1 and V2 reports differ in fields (`engine_version`, new enforcement fields).
   Because `core/ocr.py` is shared, V1's `analyze_document` also extracts PDF/images on
   this branch when `requirements-ocr.txt` is installed (on `main` those files fail
   closed). `MedGuardEngineV2` runs `normalize_v2` once in the detector and once more to
   fill `components.preprocessing`; the measured latency in Section 8 includes both calls.
10. **One laptop, CPU only, one seed per model, small gemma sample (10 rows) in the LLM
    benchmark; no confidence intervals; no production, HIPAA or clinical claim.**

## 10. Reproducibility

| Item | Value |
|---|---|
| Repository | <https://github.com/AP-ui-GN/MedGuard-Model> |
| Branch | `v2` (not merged into `main`; `main` stays V1 at `dbeb419`) |
| Code/results commit | `61b506a7f69534570d555db42a71739c18e3811f` (4 commits: core; training/data/models; evaluation/results; docs). This report is added in the next commit on `v2`; the latest commit on `v2` is in the hand-off message and `git log -1` |
| V2 DeBERTa weights | GitHub release `weights-v2`, asset `medguard-v2-deberta-weights.tar.gz` (572,982,342 bytes), SHA-256 `58c0fe2842a19999547c2d4d46072850e30ce063196c5124ceed6972c8f4540e`, extracts to `models/medguard-v2-deberta/` |
| V2 lite model | `models/medguard-v2-lite.joblib` (3,539,615 bytes, in git) + `models/medguard-v2-lite.meta.json` |
| Small config files | `configs/medguard-v2-deberta/` (config, tokenizer config, special tokens, added tokens, meta, val_errors) in git |
| Independent evaluation set | `data/bench_v2.jsonl`, 333 rows, SHA-256 `de6142fc67818191881add16bd8fa339d8ba9be3d5b1c0981c60d8ab0b7ba991`, lock `data/BENCH_V2_SHA256SUMS.txt`, meta `data/bench_v2_meta.json` (`frozen: true`) |
| V1 locks | unchanged, `data/LOCKED_SHA256SUMS.txt` verifies (`test_v1_locks_still_verify`) |
| Environment | Windows, CPU only, Python 3.12.10, torch 2.16.0+cpu, transformers 4.57.6, pytest 9.2.0 |

Exact commands from the repository root (Git Bash):

```bash
# 1. Environment
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m pip install -r requirements-ocr.txt
.venv/Scripts/python -m pip install -r requirements-training.txt

# 2. V2 DeBERTa weights (release asset) or retrain (D9, ~52 min CPU)
gh release download weights-v2 --repo AP-ui-GN/MedGuard-Model --pattern "medguard-v2-deberta-weights.tar.gz*"
tar --force-local -xzf medguard-v2-deberta-weights.tar.gz
#   or:
OMP_NUM_THREADS=14 MKL_NUM_THREADS=14 .venv/Scripts/python training/train.py \
  --model models/medguard-v4 --train data/train_round6_v2norm.jsonl \
  --val data/val_v2norm.jsonl --out models/medguard-v2-deberta \
  --epochs 1 --batch-size 16 --lr 1e-5 --seed 42
# V1 DeBERTa v4 (needed for the V1 DeBERTa baseline) is release weights-v4.

# 3. Rebuild data and models (optional; committed files give the same results)
.venv/Scripts/python training/synthetic_v2.py
.venv/Scripts/python data/build_v2_train.py
.venv/Scripts/python data/build_bench_v2.py
.venv/Scripts/python simulations/generate_scenarios_v2.py
.venv/Scripts/python training/train_lite.py \
  --extra-train data/train_llm_v1.jsonl data/train_llm_v2.jsonl data/train_extra_v3.jsonl \
                data/train_llm_v4.jsonl data/train_extra_v4.jsonl data/train_extra_v5.jsonl \
                data/train_extra_v2.jsonl \
  --normalize-v2 --out models/medguard-v2-lite.joblib --name medguard-v2-lite

# 4. Evaluation and benchmarks (outputs under results/v2/)
.venv/Scripts/python evaluation/v2_phi_benchmark.py
.venv/Scripts/python evaluation/v2_evaluate.py
.venv/Scripts/python simulations/run_simulation_v2.py
.venv/Scripts/python simulations/run_simulation_v2.py \
  --v1-backend deberta:models/medguard-v4 --v2-backend deberta_v2 --tag deberta_v2
.venv/Scripts/python evaluation/v2_benchmark.py
.venv/Scripts/python evaluation/v2_make_graphs.py

# 5. Tests
.venv/Scripts/python -m pytest -q
```

Expected: 388 tests pass in about 47 s with all weights present; `eval_summary_v2.json`
lists 19 backends; `benchmark_v2.json` has 4 engines and the OCR section;
`results/v2/graphs/` has 51 SVG files. A fresh `data/generate_v2_bench_llm.py` run writes
new LLM text and therefore a different set; the committed `data/raw/llm_bench_v2.jsonl`
is the exact input of the frozen `bench_v2`. See [V2_REPRODUCIBILITY.md](V2_REPRODUCIBILITY.md)
for details and notes (including the generator stop during the gemma batch).
