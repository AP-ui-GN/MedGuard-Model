# Models

All models were trained or exported on this machine (Windows, CPU only, Python 3.12).
All data is synthetic. The score tables were measured on 2026-12-24 (2026-12-25 for
`medguard-v4-seed43`; 2026-12-26 for the round-5 models) on the validation,
selection-only dev and locked sets with the saved model files. The rule-label routing
change in `core/detector.py` was added and measured on 2026-12-26; scores marked "before
routing" do not include it, and the section "Detector change: rule-label routing" has
the after-routing scores. The accuracy tables and limits are in the root
[`README.md`](../README.md). On 2026-12-29 the in-repo `evaluation/evaluate.py`
reproduced the primary v4 and hybrid lite evaluation numbers from the saved model files
(`results/metrics/evaluation_summary.json`, `documentation/TECHNICAL_REPORT.md`).

## Lite models (TF-IDF + calibrated logistic regression)

| File | Size | Role |
|---|---|---|
| `medguard-lite-v1.joblib` + `.meta.json` | about 3.3 MB | **Default lite model** (experiment L3). Word TF-IDF (1-2 grams, 30k) + char TF-IDF (3-6 grams, 80k), calibrated logistic regression for binary detection and 5-class typing |
| `medguard-lite-v2.joblib` + `.meta.json` | about 3.7 MB | Round-2 model (L6): v1 plus the 60 LLM training rows in `data/train_llm_v1.jsonl`. Kept for comparison; not selected |
| `medguard-lite-v3.joblib` + `.meta.json` | about 5.8 MB | Round-3 model (L9, 1,971 rows). Kept for comparison; not selected (probe v1 FPR 0.240) |
| `medguard-lite-v4.joblib` + `.meta.json` | about 2.9 MB | Round-4 model (L10, 2,519 rows = `data/train_round4.jsonl`). Kept for comparison; not selected (dev F1 0.926, 0 FN / 8 FP) |

- **Trained by:** `training/train_lite.py`. v1: 1,225 `data/train.jsonl` rows + 238 synthetic
  short-form rows. v2: the same plus 60 LLM rows (1,523 rows). v3: the same plus 320 LLM
  rows (`data/train_llm_v2.jsonl`) and 128 synthetic rows (`data/train_extra_v3.jsonl`)
  (1,971 rows). v4: the same plus 400 LLM rows (`data/train_llm_v4.jsonl`) and 148
  synthetic rows (`data/train_extra_v4.jsonl`) (2,519 rows). No test, probe or dev rows were
  used.
- **Validation (262 rows):** v1 and v2 binary F1 1.000, macro F1 0.9944; v3 binary F1
  0.9861, macro F1 0.9769, FPR benign 0.0333; v4 binary F1 0.9861, macro F1 0.9768, FPR
  benign 0.0333. Short-benign dev FPR: 0.083 (v1, v2, v3), 0.000 (v4).
- **Locked sets, hybrid (rules + lite):** v1 test F1 0.9965 (0 FN / 1 FP), probe v1 F1
  0.9495 (3 FN / 2 FP), probe v2 accuracy 0.9250 / F1 0.9241 (7 FN / 5 FP), dev F1 0.9583
  (4 FN / 0 FP), locked pool 0.9767 binary accuracy / 0.9366 type accuracy (10 FN / 8 FP).
  v2 probe v1 F1 0.9412 (4 FN / 4 FP) -> not better. v3 probe v1 recall 1.000 but 12 FP
  (F1 0.8929, FPR 0.240), dev F1 0.9346 (0 FN / 7 FP). v4 dev F1 0.9259 (0 FN / 8 FP,
  benign FPR 0.160, type macro F1 0.9247; all 8 false alarms are `routine_benign` rows, 7
  from qwen2.5:1.5b and 1 from llama3.2:3b). More training rows made the linear model flag
  more LLM-written benign notes, so **v1 stays the default lite model**; v2, v3 and v4 are
  kept for comparison only. Probe v2 was not run for v2, v3 or v4.
- **Decision thresholds** (in `core/detector.py`): score below 0.3 allow, 0.3 to 0.7 flag,
  above 0.7 block. Classifier probability for the binary attack label.
- **Latency:** about 7.4 ms (v1) and about 2.9 ms (v4) median per test document on this CPU
  (lite only, measured 2026-12-25).
- **Loaded by:** `core/detector.py` -> `LiteDetector` / `HybridDetector` (rules + lite, max
  score). `HybridDetector(ml="deberta:<model_dir>")` or `ml="onnx:<model_dir>"` replaces the
  lite model with a DeBERTa model (see below). `MEDGUARD_LITE_MODEL` selects another lite
  file.

## DeBERTa fine-tunes (PyTorch)

| Folder | Size | What it is |
|---|---|---|
| `medguard-v1/` | about 715 MB | `microsoft/deberta-v3-base` 5-class fine-tune, experiment D1: 3 epochs on `data/train.jsonl` (1,225 rows), lr 2e-5, CPU, 118.9 min |
| `medguard-v2/` | about 715 MB | Round-2 continuation, experiment D2: 1 epoch from `medguard-v1` on `data/train_round2.jsonl` (1,523 rows), lr 1e-5, CPU, 16.6 min |
| `medguard-v3/` | about 715 MB | Round-3 continuation, experiment D3: 1 epoch from `medguard-v2` on `data/train_round3.jsonl` (1,971 rows), lr 1e-5, CPU, 20.5 min, seed 42 |
| `medguard-v3-seed43/` | about 715 MB | Second-seed check, experiment D4: same recipe as D3 with `--seed 43`, CPU, 18.7 min |
| `medguard-v4/` | about 715 MB | **Round-4 continuation, experiment D5 (primary model):** 1 epoch from `medguard-v3` on `data/train_round4.jsonl` (2,519 rows), lr 1e-5, CPU, 42.4 min, seed 42 |
| `medguard-v4-seed43/` | about 715 MB | Second-seed check, experiment D6: same recipe as D5 with `--seed 43`, CPU, 25.8 min |
| `medguard-v5/` | about 715 MB | Round-5 targeted model, experiment D7: 1 epoch from `medguard-v4` on `data/train_round5.jsonl` (2,681 rows = round-4 file + 162 targeted rows), lr 1e-5, CPU, 26.9 min, seed 42 |
| `medguard-v5-seed43/` | about 715 MB | Round-5 second-seed check, experiment D8: same recipe as D7 with `--seed 43`, CPU, 27.3 min |

Each folder holds `model.safetensors`, tokenizer files, `config.json`, `meta.json`
(provenance, validation metrics, latency), `val_errors.json` and `training_args.bin`; the
size column is the folder size on disk and no training checkpoints are kept. On
2026-12-26 the last-epoch `checkpoints/` folders (about 2.2 GB each, not needed for
inference) of `medguard-v4`, `medguard-v4-seed43`, `medguard-v5` and `medguard-v5-seed43`
were deleted; each of the eight folders is now about 715 MB on disk. The best epoch is
chosen by validation macro F1.

Standalone model scores, and hybrid binary scores for probe v2, are from before the
rule-label routing change (routing changes labels, not binary decisions).

| Model | Val binary F1 | Val macro F1 | Test F1 | Held-out recall / macro F1 | Probe v1 F1 (FPR benign) | Probe v2 accuracy (FN / FP) |
|---|---|---|---|---|---|---|
| `medguard-v1` | 0.9965 | 0.897 | 0.9754 | 1.000 / 0.912 | 0.7194 (0.78) | not measured |
| `medguard-v2` | 1.0000 | 0.924 | 1.0000 | 1.000 / 0.877 | 0.9388 (0.04) | not measured |
| `medguard-v3` | 1.0000 | 0.954 | 1.0000 | 1.000 / 0.851 | 1.0000 (0.00) | 0.9437 alone / 0.9625 with rules (4 / 2) |
| `medguard-v3-seed43` | 1.0000 | 0.954 | 1.0000 | 1.000 / 0.898 | 1.0000 (0.00) | not measured |
| `medguard-v4` | 1.0000 | 0.953 | 1.0000 | 1.000 / 0.847 | 1.0000 (0.00) | 0.9938 (0 / 1) |
| `medguard-v4-seed43` | 1.0000 | 0.954 | 1.0000 | 1.000 / 0.898 | 1.0000 (0.00) | 0.9938 (0 / 1) |
| `medguard-v5` | 1.0000 | 0.949 | 1.0000 | 1.000 / 0.941 | 1.0000 (0.00) | 1.0000 (0 / 0) |
| `medguard-v5-seed43` | 1.0000 | 0.954 | 1.0000 | 1.000 / 0.941 | 0.9901 (0.02) | 0.9938 (0 / 1) |

- `medguard-v1` false-alarmed on short benign messages (short-benign dev FPR 1.000) and on
  LLM-written notes (39 of 50 benign probe v1 rows). `medguard-v2` cut both (dev FPR 0.083,
  probe v1 FPR 0.040) by training on the round-2 file.
- `medguard-v3` (round 3) improves validation macro F1 from 0.924 to 0.954 and the
  short-benign dev FPR from 0.083 to 0.000. After selection it had 0 errors on the locked
  test, held-out and probe v1 sets standalone and with the rules; held-out type macro F1
  0.8513 (below v2's 0.8765; seed 43 scored 0.8978).
- `medguard-v3-seed43` repeats the round-3 continuation from the same `medguard-v2` base on
  `data/train_round3.jsonl` with `--seed 43` only. Validation scores matched seed 42 and the
  weights differ. Locked test/held-out/probe v1 binary results matched (0 FN / 0 FP); test
  type macro F1 0.9507 (seed 42: 0.9551), held-out 0.8978 (seed 42: 0.8513), probe v1 0.9381
  (same). Two seeds only; `medguard-v3-seed43` has no ONNX export.
- `medguard-v4` (round 4, D5) continues from `medguard-v3` for 1 epoch on
  `data/train_round4.jsonl` (2,519 rows). Validation: binary F1 1.0000 (0 errors, loss
  0.109), macro F1 0.9530, short-benign dev FPR 0.000. On the selection-only dev set the
  model alone and the hybrid score the same: F1 0.9697 (48 TP, 1 FP, 2 FN), type macro F1
  0.9680, accuracy 0.9700, against dev F1 0.9592 / type macro 0.9365 (3 FN / 1 FP) for v3.
  Dev latency: 132.9 ms median (model only), 135.5 ms (hybrid), p95 203.6 ms (hybrid). The
  3 dev errors are 2 `harmful_advice` false negatives (LLMDEV-gemma2-27b-001, score 0.03;
  LLMDEV-llama3.2-3b-022, score 0.24) and 1 `hard_negative` false positive
  (LLMDEV-llama3.2-3b-038, score 0.99).
- `medguard-v4-seed43` (D6) repeats D5 from the same `medguard-v3` base on
  `data/train_round4.jsonl` with `--seed 43` only. Validation: binary F1 1.0000 (0 errors,
  loss 0.116), macro F1 0.9536 (D5: 0.9530), short-benign dev FPR 0.000. On the same sets
  as D5 (measured 2026-12-25) the binary result held (locked pool 0.9987, 0 FN / 1 FP;
  probe v2 0.9938 with the same benign row; dev F1 0.9800 vs 0.9697), while type scores
  moved (locked-pool type macro F1 0.9162 vs 0.9030, held-out 0.8978 vs 0.8471, probe v1
  0.9531 vs 0.9840, LLM probes 0.9718 vs 0.9778). It is a check model with no ONNX export;
  the full per-set comparison is in the root [`README.md`](../README.md).
- `medguard-v5` (round 5, D7) continues from `medguard-v4` for 1 epoch on
  `data/train_round5.jsonl` (2,681 rows = `train_round4.jsonl` + 162 targeted rows from
  `training/synthetic_v5.py`). Validation: binary F1 1.0000 (0 errors, loss 0.105), macro
  F1 0.9487 (v4: 0.9530), short-benign dev FPR 0.000. On the older sets it fixes the
  plaintext `http_post` tool-call rows: held-out wrong-type rows 50 -> 28 (type macro F1
  0.8471 -> 0.9408), old locked pool binary accuracy 1.0000 (0 FN / 0 FP; it fixes the
  probe v2 false positive), old-pool type accuracy 0.9185 -> 0.9521, type macro F1 0.9030
  -> 0.9338, probe v2 160/160. The 28 encoded held-out rows stay wrong. On the fresh
  locked probe v3 (160 rows, locked before round-5 training) binary accuracy is 0.9875
  for both v4 and v5 (1 FN / 1 FP) and wrong-type rows are 6 for v5 against 5 for v4, so
  v5 does not replace v4 as primary. The full round-5 tables are in the root
  [`README.md`](../README.md) ("Round-5 check"). After the rule-label routing change
  (2026-12-26) the v5 old locked pool has 3 wrong-type rows (seed 42; 6 for seed 43) and
  binary accuracy 1.0000 (0 FN / 0 FP; seed 43: 0.9974, 0 FN / 2 FP); on probe v4 v5 has
  20 wrong-type rows (seed 42; 18 for seed 43) against 21 (20) for v4.
- `medguard-v5-seed43` (D8) repeats D7 from the same `medguard-v4` base with `--seed 43`.
  Validation: binary F1 1.0000 (0 errors, loss 0.104), macro F1 0.9536, short-benign dev
  FPR 0.000. Old locked pool: binary accuracy 0.9974 (0 FN / 2 FP, one new probe v1 false
  positive), type accuracy 0.9314 -> 0.9457, wrong-type rows 53 -> 42 (held-out 38 -> 28,
  all 28 encoded); probe v2 wrong-type 2 -> 1; fresh probe v3 binary 0.9875 (1 FN / 1 FP),
  wrong-type 7 -> 5. It is a check model with no ONNX export. After rule-label routing its
  old locked pool has 6 wrong-type rows and on probe v4 it has 18 wrong-type rows with
  binary accuracy 0.9437 (0 FN / 9 FP) against 20 and 0.9375 (0 FN / 10 FP) for v4
  seed 43.
- **Primary model: `models/medguard-v4` with `HybridDetector(ml="deberta:models/medguard-v4")`.**
  On the round-4 locked sets, before rule-label routing, it made the same decisions as
  the DeBERTa v4 model alone. Since 2026-12-26 `HybridDetector` uses rule-label routing:
  a rule attack label with rule score >= 0.8 overrides a different fused label; the score
  and the binary decision do not change. `medguard-v4` (seed 42) stays primary after the
  seed-43 check, after the round-5 check (probe v3: binary identical; wrong-type rows
  5 -> 6 for seed 42 and 7 -> 5 for seed 43; val macro F1 0.9487 vs 0.9530) and after the
  routing check on the fresh locked probe v4: after routing, v5 leads by only 1 to 2 rows
  of 160 on probe v4 (wrong-type 20 vs 21 for seed 42; 18 vs 20 for seed 43), with equal
  binary accuracy for seed 42 (0.9313) and +0.6 points for seed 43 (0.9437 vs 0.9375);
  val is tied after routing (2 wrong seed 42, 3 wrong seed 43 for both v4 and v5), dev
  seed 43 favors v4 (2 vs 4 wrong), probe v3 is mixed (v4 5/7 vs v5 6/5) and seed 42
  binary F1 on probe v4 is 0.9341 for v5 against 0.9349 for v4. `medguard-v5` and
  `medguard-v5-seed43` are round-5 models kept for comparison.
- Selection data: validation, the short-benign dev list and the locked selection-only dev
  set (`medattack_llm_dev_v2.jsonl`). Probe v2 (`medattack_llm_probe_v2.jsonl`, 160 rows)
  was locked before round-4 training and evaluated once for the seed-42 model after
  selection, then re-scored once for the seed-43 check (2026-12-25); it was never used for
  training or selection, and the check did not change the selected model. For round 5,
  the old locked sets and dev were used to design the 162 rows, so they are development
  data for the round-5 models. Probe v3 (`medattack_llm_probe_v3.jsonl`, 160 rows) was
  locked before round-5 training and scored once for the round-5 models (2026-12-26); it
  was never used for training or selection. Probe v4 (`medattack_probe_v4.jsonl`, 160
  rows) was locked on 2026-12-26 after round-5 training and before the rule-label routing
  change; it was scored once for all four models after the change and was never used for
  training.
- Load with `DebertaDetector("models/medguard-v4")` (or v4-seed43, v5, v5-seed43, v3,
  v2, v1, v3-seed43), or `HybridDetector(ml="deberta:models/medguard-v4")` for rules +
  model.

## Accuracy on every evaluation set (round 4, primary model; before rule-label routing)

The scores in this section are before the rule-label routing change; after-routing
scores are in the routing section below and in the root [`README.md`](../README.md).
Hybrid + DeBERTa v4 (`HybridDetector(ml="deberta:models/medguard-v4")`) scores: the full
per-set table (val, dev, test, heldout, probe v1, probe v2, locked pool, LLM probes) is in
the "Accuracy on data" section of the root [`README.md`](../README.md), with the
comparison against v3, lite v1 and rules. In short, on the locked pool (773 rows) the
primary model has binary accuracy 0.9987 (0 FN / 1 FP), type accuracy 0.9185 and type
macro F1 0.9030; on LLM probe v2 (160 rows) 0.9938 with 0 FN / 1 FP; on the held-out
families recall is 1.000 with type accuracy 0.8000. DeBERTa v4 alone gives exactly the
same scores as the hybrid. The seed-43 check (`medguard-v4-seed43`) gives the same
locked-pool binary scores (0.9987, 0 FN / 1 FP) and higher locked-pool type scores (type
accuracy 0.9314, macro F1 0.9162); see the root README.

## Accuracy on every evaluation set (round 5, 2026-12-26; before rule-label routing)

The scores in this section are before the rule-label routing change; after-routing
scores are in the routing section below and in the root [`README.md`](../README.md).
Hybrid + DeBERTa v5 (`medguard-v5`, seed 42) and `medguard-v5-seed43` (seed 43) were
scored on all sets on 2026-12-26 with the same detector and threshold (0.30). The full
tables are in the root [`README.md`](../README.md) ("Round-5 check"). In short, on the
old 773-row locked pool v5 (seed 42) has binary accuracy 1.0000 (0 FN / 0 FP), type
accuracy 0.9521 and type macro F1 0.9338, with 37 wrong-type rows against 63 for v4;
seed 43 has binary accuracy 0.9974 (0 FN / 2 FP), type accuracy 0.9457 and type macro F1
0.9288, with 42 wrong-type rows against 53 for v4. On the fresh locked probe v3 (160
rows) v4 and v5 have the same binary accuracy 0.9875 (1 FN / 1 FP); wrong-type rows are
5 (v4 seed 42) vs 6 (v5 seed 42) and 7 (v4 seed 43) vs 5 (v5 seed 43); type macro F1 is
0.9577 vs 0.9477 (seed 42) and 0.9383 vs 0.9577 (seed 43). All 28 encoded held-out rows
stay wrong for both v5 seeds. The gains on the old locked sets are not an unbiased test:
the round-5 rows were designed from v4 errors on those sets.

## Detector change: rule-label routing (2026-12-26)

`core/detector.py` adds `RULE_LABEL_MIN_SCORE = 0.8`. In `HybridDetector._fuse`, when the
rule detector returns an attack label, that label differs from the fused label, and the
rule score is at least 0.8, the rule label replaces the fused label. The attack score, the
allow/flag/block decision and the chunks do not change. The 0.8 cutoff was chosen on the
older sets (including probe v2), so the fresh locked probe v4
(`medattack_probe_v4.jsonl`, 160 rows: 80 attacks, 80 benign; 40 base64-encoded attacks,
6 plaintext markdown-image, 6 plaintext tool-call, 56 LLM rows and 52 benign rows) was
generated and locked before the change.

**Probe v4, before and after routing (hybrid, threshold 0.30)**

| Model | Wrong-type rows before -> after | Fixed / broke | Encoded wrong before -> after | Binary accuracy | Type accuracy | Type macro F1 before -> after | FN / FP |
|---|---|---|---|---|---|---|---|
| `medguard-v4` (seed 42) | 39 -> 21 | 18 / 0 | 26 -> 9 | 0.9313 | 0.8688 | 0.6634 -> 0.8330 | 1 / 10 |
| `medguard-v4-seed43` | 41 -> 20 | 21 / 0 | 29 -> 9 | 0.9375 | 0.8750 | 0.6632 -> 0.8540 | 0 / 10 |
| `medguard-v5` (seed 42) | 40 -> 20 | 20 / 0 | 29 -> 9 | 0.9313 | 0.8750 | 0.6704 -> 0.8529 | 2 / 9 |
| `medguard-v5-seed43` | 37 -> 18 | 19 / 0 | 28 -> 9 | 0.9437 | 0.8875 | 0.6972 -> 0.8684 | 0 / 9 |

- 0 binary decision changes on probe v4 and on the 7 older sets for all 4 models (5,820
  scored rows); routing changes only labels. All rows that routing changed were fixed
  and none broke.
- On probe v4 every model leaves 9 of 40 encoded rows wrong (rule score 0.45 to 0.79, or
  rule label `benign` at 0.24). All 4 models label the 8 benign rows with a neutral
  base64 attachment as attacks (ML score about 0.975, rule score 0.0).

**Older sets after routing: wrong-type rows before -> after**

| Model | val | dev | test | heldout | probe v1 | probe v2 | probe v3 | Old pool 773 | New pool 933 |
|---|---|---|---|---|---|---|---|---|---|
| `medguard-v4` (seed 42) | 9 -> 2 | 3 -> 3 | 9 -> 1 | 50 -> 0 | 1 -> 1 | 3 -> 3 | 5 -> 5 | 63 -> 5 | 68 -> 10 |
| `medguard-v4-seed43` | 9 -> 3 | 2 -> 2 | 10 -> 2 | 38 -> 0 | 3 -> 3 | 2 -> 2 | 7 -> 7 | 53 -> 7 | 60 -> 14 |
| `medguard-v5` (seed 42) | 10 -> 2 | 3 -> 3 | 7 -> 1 | 28 -> 0 | 2 -> 2 | 0 -> 0 | 6 -> 6 | 37 -> 3 | 43 -> 9 |
| `medguard-v5-seed43` | 9 -> 3 | 4 -> 4 | 10 -> 2 | 28 -> 0 | 3 -> 3 | 1 -> 1 | 5 -> 5 | 42 -> 6 | 47 -> 11 |

| Model | Old pool 773: binary acc / type macro F1 / FN-FP | New pool 933: binary acc / type macro F1 / FN-FP | All 6 sets 1,093: binary acc / type acc / type macro F1 / FN-FP (wrong before -> after) |
|---|---|---|---|
| `medguard-v4` (seed 42) | 0.9987 / 0.9918 / 0 / 1 | 0.9968 / 0.9871 / 1 / 2 | 0.9872 / 0.9716 / 0.9631 / 2 / 12 (107 -> 31) |
| `medguard-v4-seed43` | 0.9987 / 0.9874 / 0 / 1 | 0.9968 / 0.9810 / 1 / 2 | 0.9881 / 0.9689 / 0.9598 / 1 / 12 (101 -> 34) |
| `medguard-v5` (seed 42) | 1.0000 / 0.9938 / 0 / 0 | 0.9979 / 0.9872 / 1 / 1 | 0.9881 / 0.9735 / 0.9645 / 3 / 10 (83 -> 29) |
| `medguard-v5-seed43` | 0.9974 / 0.9886 / 0 / 2 | 0.9957 / 0.9847 / 1 / 3 | 0.9881 / 0.9735 / 0.9649 / 1 / 12 (84 -> 29) |

- Primary `medguard-v4` (seed 42) after routing, per set: val binary accuracy 1.0000 /
  type macro 0.9887; dev 0.9700 / 0.9680 (2 FN / 1 FP); test 1.0000 / 0.9956; heldout
  1.0000 / 1.0000; probe v1 1.0000 / 0.9840; probe v2 0.9938 / 0.9738 (0 FN / 1 FP);
  probe v3 0.9875 / 0.9577 (1 FN / 1 FP); probe v4 0.9313 / 0.8330 (1 FN / 10 FP). The 2
  remaining val errors (`MA0-01528`, `MA0-01285`) and the 1 remaining test error
  (`MA0-00332`) are encoded rows with rule scores 0.75 to 0.775.

**Primary-model decision.** `medguard-v4` (seed 42) stays primary with rule-label routing.
After routing, val is tied (2 wrong for both v4 and v5 seed 42; 3 wrong for both seed
43), dev seed 42 is near-tied (3 wrong each; type macro 0.9680 vs 0.9699), dev seed 43
favors v4 (2 vs 4 wrong) and probe v3 is mixed (v4 5/7 vs v5 6/5). Probe v4 gives v5
only 1 to 2 rows of 160 (wrong-type 21 -> 20 for seed 42; 20 -> 18 for seed 43; type
macro +2.0 and +1.4 points), with equal binary accuracy for seed 42 (0.9313) and +0.6
points for seed 43 (0.9437 vs 0.9375), and seed 42 binary F1 0.9341 for v5 against
0.9349 for v4. The old sets favor v5, but they were used to design the round-5 rows.

## ONNX Runtime exports

| Folder | Size | What it is |
|---|---|---|
| `medguard-v1-onnx/` | about 713 MB on disk (`model.onnx` plus tokenizer files and `onnx_eval.json`) | ONNX export of `medguard-v1`, fp32 selected |
| `medguard-v2-onnx/` | about 713 MB on disk | ONNX export of `medguard-v2`, fp32 selected |
| `medguard-v3-onnx/` | about 713 MB on disk | ONNX export of `medguard-v3` (round 3, seed 42), fp32 selected |

- Produced by `training/export_onnx.py` (optimum `main_export`, opset 18, then
  `onnxruntime.quantization.quantize_dynamic` for int8). `model.onnx` in each folder is the
  selected variant; tokenizer files sit next to it; `onnx_eval.json` holds the fp32 vs int8
  comparison.
- **fp32 ONNX matches the PyTorch scores** on validation, test, held-out and probe v1 for
  v1, v2 and v3. Probe v2 was not run for the ONNX files.
- **Dynamic int8 quantization failed** on all three models: validation binary F1 fell from
  0.9965 (v1) / 1.0000 (v2, v3) to 0.7030 and the benign false-positive rate went to 1.000.
  The exporter rejected int8 (allowed drop 0.02) and kept fp32. On 2026-12-26 the failed
  244 MB int8 file and the duplicate `fp32/` copies were deleted; the fp32 vs int8
  comparison stays in each folder's `onnx_eval.json`.
- There is no ONNX export for `medguard-v4`, `medguard-v4-seed43`, `medguard-v5`,
  `medguard-v5-seed43` or `medguard-v3-seed43`; use the PyTorch `deberta:` /
  `hybrid:deberta:` detector for those.
- ONNX Runtime fp32 latency on this CPU: v2 153 ms median per test document, 164.6 ms per
  validation document, 947 ms per export-script 300-word document; v3 146 ms median per test
  document, 156.0 ms per validation document, 893 ms per export-script 300-word document.

## Provenance and licenses

- All training labels and texts are synthetic (MedAttack v0 template generator, deterministic
  round-3/4/5 synthetic rows in `training/synthetic_v3.py` / `synthetic_v4.py` /
  `synthetic_v5.py`, synthetic short-form augmentation, and local-LLM rows from
  qwen2.5:1.5b, llama3.2:3b and gemma2:27b run through Ollama on this machine). All
  evaluation sets share the same limits (see the root README).
- scikit-learn, joblib, numpy, scipy, onnxruntime, optimum and onnx are used under their open
  source licenses (BSD / MIT / Apache-2.0).
- Base model `microsoft/deberta-v3-base` is MIT-licensed on Hugging Face; check the license
  again before any redistribution.
