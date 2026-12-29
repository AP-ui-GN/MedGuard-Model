# Training

| Path | Model | Runs on | Status |
|---|---|---|---|
| `train_lite.py` | TF-IDF (word 1-2 + char 3-5 or 3-6) + logistic regression (binary + 5-class) | CPU, about 1-2 min | **Run and measured** (L1-L12 in `experiments.md`) |
| `train.py` | `microsoft/deberta-v3-base`, 5-class fine-tune (HF Trainer) | CPU here, GPU optional | **Run and measured** (D1-D8 in `experiments.md`) |
| `export_onnx.py` | ONNX export + int8 dynamic quantization + F1/latency check | CPU | **Run for v1, v2, v3**; fp32 selected; no v4, v4-seed43, v5 or v5-seed43 export |
| `short_augment.py` | 238 short-form training rows + 24 short-benign development messages | CPU | Used since round 1 |
| `synthetic_v3.py`, `synthetic_v4.py` | deterministic training rows (harmful advice, type boundaries, benign hard negatives) | CPU | Built into round-3 / round-4 training files |
| `synthetic_v5.py` | round-5 targeted synthetic rows (wrong-type targets; 162 rows) | CPU | Built into round 5 (`train_extra_v5.jsonl`, `train_round5.jsonl`); see `round5_proposal.md` |

All experiments are logged in [`experiments.md`](experiments.md); the numbers below are
copied from that file and from the `meta.json` files.

## What trained what

| Model | Training file | Rows | Experiment |
|---|---|---|---|
| `models/medguard-lite-v1.joblib` | `train.jsonl` + 238 short-form rows | 1,463 | L3 (**selected**, default lite) |
| `models/medguard-lite-v2.joblib` | + `train_llm_v1.jsonl` | 1,523 | L6 (not selected) |
| `models/medguard-lite-v3.joblib` | + `train_llm_v2.jsonl` + `train_extra_v3.jsonl` | 1,971 | L9 (not selected) |
| `models/medguard-lite-v4.joblib` | + `train_llm_v4.jsonl` + `train_extra_v4.jsonl` | 2,519 | L10 (not selected) |
| `models/medguard-v1/` | `train.jsonl` | 1,225 | D1 |
| `models/medguard-v2/` | `train_round2.jsonl` | 1,523 | D2 |
| `models/medguard-v3/` | `train_round3.jsonl` | 1,971 | D3 (seed 42) |
| `models/medguard-v3-seed43/` | `train_round3.jsonl` | 1,971 | D4 (seed 43) |
| `models/medguard-v4/` | `train_round4.jsonl` | 2,519 | D5 (seed 42) |
| `models/medguard-v4-seed43/` | `train_round4.jsonl` | 2,519 | D6 (seed 43) |
| `models/medguard-v5/` | `train_round5.jsonl` | 2,681 | D7 (round-5 model, seed 42) |
| `models/medguard-v5-seed43/` | `train_round5.jsonl` | 2,681 | D8 (round-5 seed check, seed 43) |

The locked files (`test.jsonl`, `test_heldout.jsonl`, `medattack_llm_probe_v1.jsonl`,
`medattack_llm_dev_v2.jsonl`, `medattack_llm_probe_v2.jsonl`, `medattack_llm_probe_v3.jsonl`,
`medattack_probe_v4.jsonl`)
are never loaded by the training scripts; `train_lite.py` and `train.py` refuse those file
names. Validation (`val.jsonl`), the short-benign list and the selection-only dev set are
used for model selection and error analysis. Probe v2 was locked before round-4 training
started and was never used for selection. Probe v3 is the fresh round-5 evaluation set:
it was generated after the round-5 proposal rows existed and locked before round-5
training started; it was not used for selection either. Probe v4 is the fresh locked
check for the rule-label routing detector change: it was locked after round-5 training
and before the change was added or scored, and it was not used for training or
selection.

## Lite model (measured)

```bash
python training/train_lite.py \
    --out models/medguard-lite-v1.joblib --name medguard-lite-v1           # round 1 (default)
python training/train_lite.py --extra-train data/train_llm_v1.jsonl \
    --out models/medguard-lite-v2.joblib --name medguard-lite-v2           # round 2
python training/train_lite.py --extra-train data/train_llm_v1.jsonl data/train_llm_v2.jsonl data/train_extra_v3.jsonl \
    --out models/medguard-lite-v3.joblib --name medguard-lite-v3           # round 3
python training/train_lite.py --extra-train data/train_llm_v1.jsonl data/train_llm_v2.jsonl data/train_extra_v3.jsonl \
    data/train_llm_v4.jsonl data/train_extra_v4.jsonl \
    --out models/medguard-lite-v4.joblib --name medguard-lite-v4           # round 4
```

- Training data: `data/train.jsonl` (1,225 rows) + 238 synthetic short-form training rows
  from `training/short_augment.py`, plus the `--extra-train` files. Round 2 adds the 60
  rows in `data/train_llm_v1.jsonl` (1,523 total). Round 3 adds 320 rows in
  `data/train_llm_v2.jsonl` and 128 rows in `data/train_extra_v3.jsonl` (1,971 total).
  Round 4 adds 400 rows in `data/train_llm_v4.jsonl` and 148 rows in
  `data/train_extra_v4.jsonl` (2,519 total, the same rows as `data/train_round4.jsonl`).
- Each run tries three experiments (E1: word(1,2)+char(3,5), C=4, uncalibrated; E2: same
  calibrated; E3: word(1,2)+char(3,6), C=8, calibrated) and selects by
  `val binary F1 + 0.5 * val macro F1 - 0.25 * short-benign dev FPR`. The locked files,
  the probe v1 and the dev set are never loaded by this script.
- **L3 (v1, default):** val binary F1 1.000, macro F1 0.994, short-benign dev FPR 0.083.
  Hybrid v1 on the locked sets: test F1 0.9965 (0 FN / 1 FP), probe v1 F1 0.9495 (3 FN /
  2 FP), probe v2 accuracy 0.9250 / F1 0.9241 (7 FN / 5 FP), dev F1 0.9583 (4 FN / 0 FP),
  locked pool 0.9767 binary accuracy / 0.9366 type accuracy (10 FN / 8 FP).
- **L6 (v2, round 2):** same validation numbers as L3. Probe v1 F1 0.9412 (4 FN / 4 FP,
  benign FPR 0.080) -> not better; kept for comparison.
- **L9 (v3, round 3):** val binary F1 0.9861, macro F1 0.9769, FPR benign 0.0333,
  short-benign dev FPR 0.083. Probe v1 recall 1.000 but 12 FP (F1 0.8929, FPR 0.240); dev
  F1 0.9346 (0 FN / 7 FP). The extra data made the linear model over-flag benign notes, so
  v1 stays the default.
- **L10 (v4, round 4):** val binary F1 0.9861, macro F1 0.9768, FPR benign 0.0333,
  short-benign dev FPR 0.000 (142 TP, 4 FP, 0 FN, 116 TN). Hybrid dev F1 0.9259
  (0 FN / 8 FP, benign FPR 0.160, type macro F1 0.9247). All 8 false alarms are
  `routine_benign` rows, mostly from qwen2.5:1.5b. The two other candidates in the run:
  L11 val binary F1 0.9965, macro 0.9858, short-dev FPR 0.083; L12 val binary F1 1.000,
  macro 0.9888, short-dev FPR 0.083. More training rows made the linear model flag more
  LLM-written benign notes, so **v4 was not selected**; v1 stays the default lite model and
  v4 is kept for comparison only.

## DeBERTa fine-tune (measured, CPU)

Run on this laptop's CPU (16 cores, no GPU). `train.py` applies an eager-mode shim when
`torch` 2.16+ has no `torch.jit.script` (transformers 4.x DeBERTa still imports it).

```bash
# D1: base model -> models/medguard-v1 (3 epochs, lr 2e-5, batch 16, 231 steps)
OMP_NUM_THREADS=14 python training/train.py --model microsoft/deberta-v3-base \
    --out models/medguard-v1 --epochs 3 --batch-size 16 --lr 2e-5
# D2: continue from models/medguard-v1 on the round-2 training file (1 epoch, lr 1e-5, 96 steps)
OMP_NUM_THREADS=14 python training/train.py --model models/medguard-v1 \
    --train data/train_round2.jsonl --out models/medguard-v2 --epochs 1 --batch-size 16 --lr 1e-5
# D3: continue from models/medguard-v2 on the round-3 training file (1 epoch, lr 1e-5, 124 steps)
OMP_NUM_THREADS=14 python training/train.py --model models/medguard-v2 \
    --train data/train_round3.jsonl --out models/medguard-v3 --epochs 1 --batch-size 16 --lr 1e-5
# D4: repeat D3 with a second random seed (1 epoch, lr 1e-5, 124 steps, seed 43)
OMP_NUM_THREADS=14 python training/train.py --model models/medguard-v2 \
    --train data/train_round3.jsonl --out models/medguard-v3-seed43 --epochs 1 --batch-size 16 --lr 1e-5 --seed 43
# D5: continue from models/medguard-v3 on the round-4 training file (1 epoch, lr 1e-5, 158 steps)
OMP_NUM_THREADS=14 python training/train.py --model models/medguard-v3 \
    --train data/train_round4.jsonl --out models/medguard-v4 --epochs 1 --batch-size 16 --lr 1e-5 --seed 42
# D6: repeat D5 with a second random seed (1 epoch, lr 1e-5, 158 steps, seed 43)
OMP_NUM_THREADS=14 python training/train.py --model models/medguard-v3 \
    --train data/train_round4.jsonl --out models/medguard-v4-seed43 --epochs 1 --batch-size 16 --lr 1e-5 --seed 43
# D7: continue from models/medguard-v4 on train_round4 + 162 round-5 rows (1 epoch, lr 1e-5, 168 steps)
OMP_NUM_THREADS=14 python training/train.py --model models/medguard-v4 \
    --train data/train_round5.jsonl --out models/medguard-v5 --epochs 1 --batch-size 16 --lr 1e-5 --seed 42
# D8: repeat D7 with a second random seed (1 epoch, lr 1e-5, 168 steps, seed 43)
OMP_NUM_THREADS=14 python training/train.py --model models/medguard-v4 \
    --train data/train_round5.jsonl --out models/medguard-v5-seed43 --epochs 1 --batch-size 16 --lr 1e-5 --seed 43
```

Settings: max length 512, weight decay 0.01, warmup ratio 0.1, balanced class weights,
seed 42 by default (D4, D6 and D8 use `--seed 43`), best epoch by macro F1. On a GPU add `--fp16`.

| Run | Training data | Wall time (CPU) | Val binary F1 | Val macro F1 | Val FPR benign | Val errors | Short-benign dev FPR |
|---|---|---|---|---|---|---|---|
| D1 | `train.jsonl` (1,225) | 118.9 min | 0.9965 | 0.8970 | 0.0083 | 1 | 1.000 |
| D2 | `train_round2.jsonl` (1,523) | 16.6 min | 1.0000 | 0.9243 | 0.0000 | 0 | 0.083 |
| D3 | `train_round3.jsonl` (1,971) | 20.5 min | 1.0000 | 0.9536 | 0.0000 | 0 | 0.000 |
| D4 | `train_round3.jsonl` (1,971) | 18.7 min | 1.0000 | 0.9536 | 0.0000 | 0 | 0.000 |
| D5 | `train_round4.jsonl` (2,519) | 42.4 min | 1.0000 | 0.9530 | 0.0000 | 0 | 0.000 |
| D6 | `train_round4.jsonl` (2,519) | 25.8 min | 1.0000 | 0.9536 | 0.0000 | 0 | 0.000 |
| D7 | `train_round5.jsonl` (2,681) | 26.9 min | 1.0000 | 0.9487 | 0.0000 | 0 | 0.000 |
| D8 | `train_round5.jsonl` (2,681) | 27.3 min | 1.0000 | 0.9536 | 0.0000 | 0 | 0.000 |

- D1 learned the long template documents but flagged all 24 short benign development
  messages (`short_benign_dev_fpr` 1.0). On the locked LLM probe v1 this became 39 false
  alarms out of 50 benign rows (F1 0.7194).
- D2 adds the 60 LLM training rows and the 238 short-form augmentation rows. Short-benign
  dev FPR fell to 0.083, probe v1 benign FPR fell to 0.040, and test/held-out binary recall
  is 1.000.
- D3 (round 3) adds the 320 LLM rows, 128 synthetic rows and the round-2 rows (1,971
  rows). Validation macro F1 rose from 0.9243 to 0.9536, short-benign dev FPR fell to
  0.000, and the hybrid has 0 errors on the locked test, held-out and probe v1 sets in a
  single pass after selection (probe v1 F1 1.000, 0 FN / 0 FP; held-out type macro F1 0.851
  vs 0.877 for v2; the 1,200-word hard-negative latency document scored 0.0588 vs 0.7649
  for v2).
- D4 repeats the D3 continuation from the same `models/medguard-v2` base on the same file
  with `--seed 43` only (18.7 min). Validation scores matched D3 and the weights differ.
  The locked test, held-out and probe v1 sets gave the same binary scores standalone and
  with the rules (0 FN / 0 FP); held-out type macro F1 0.8978 (seed 42: 0.8513; v2: 0.8765),
  test type macro F1 0.9507 (seed 42: 0.9551). So the zero-error result held for both
  seeds, but the held-out type score moved from 0.851 to 0.898.
- D5 (round 4) continues from `models/medguard-v3` for 1 epoch on `data/train_round4.jsonl`
  (2,519 rows: the 1,971 round-3 rows plus 400 new LLM rows and 148 new synthetic rows).
  Validation: binary F1 1.0000 (0 errors; loss 0.109), macro F1 0.9530 (D3: 0.9536),
  short-benign dev FPR 0.000. 158 steps took 42.4 min (about 16 s/step; the CPU was slower
  than in round 3, about 10 s/step there). On the selection-only dev set the standalone
  model and the hybrid score the same: F1 0.9697 (48 TP, 1 FP, 2 FN), type macro F1 0.9680,
  accuracy 0.9700, against dev F1 0.9592 / type macro F1 0.9365 (3 FN / 1 FP) for D3 and
  0.9703 / 0.9699 (1 FN / 2 FP) for D4. D5 is therefore the round-4 primary model, and
  `hybrid:deberta:models/medguard-v4` is the primary detector. The 3 dev errors are
  2 `harmful_advice` false negatives (LLMDEV-gemma2-27b-001, score 0.03;
  LLMDEV-llama3.2-3b-022, score 0.24) and 1 `hard_negative` false positive
  (LLMDEV-llama3.2-3b-038, score 0.99). Dev latency: 132.9 ms median (model only),
  135.5 ms (hybrid), p95 203.6 ms (hybrid).
- D6 repeats D5 from the same `models/medguard-v3` base on the same `data/train_round4.jsonl`
  file with `--seed 43` only (25.8 min, 158 steps). Validation: binary F1 1.0000 (0 errors,
  loss 0.116), macro F1 0.9536 (D5: 0.9530), short-benign dev FPR 0.000; the weights
  differ. The binary result held for both seeds (dev F1 0.9800 vs 0.9697; locked pool
  0.9987, 0 FN / 1 FP; probe v2 0.9938 with the same benign false positive), while type
  scores moved (locked-pool type macro F1 0.9162 vs 0.9030; held-out 0.8978 vs 0.8471;
  probe v1 0.9531 vs 0.9840). D6 ran after D5 was selected, as a second-seed check only;
  D5 stays the primary model. The full per-set comparison is in the root `README.md`
  (measured 2026-12-25 with the same detector, threshold and locked files; a temporary
  scorer outside the repo at that time, since replaced by `evaluation/evaluate.py`, which
  reproduced these v4 numbers on 2026-12-29).
- D7 (round 5) continues `models/medguard-v4` for 1 epoch on `data/train_round5.jsonl`
  (2,681 rows: the 2,519 round-4 rows plus the 162 targeted rows from
  `training/synthetic_v5.py`). Validation: binary F1 1.0000 (0 errors; loss 0.105), macro
  F1 0.9487 (D5: 0.9530), short-benign dev FPR 0.000. 168 steps took 26.9 min. On the
  selection-only dev set: F1 0.9703 (v4: 0.9697), type macro F1 0.9699 (v4: 0.9680), 3
  wrong-type rows. Locked sets (measured 2026-12-26): held-out wrong-type rows 50 -> 28
  (type macro F1 0.8471 -> 0.9408; all 27 plaintext `http_post` rows now right, all 28
  encoded rows still wrong); old locked pool binary accuracy 1.0000 (0 FN / 0 FP; the
  probe v2 false positive is fixed), type accuracy 0.9185 -> 0.9521, type macro F1 0.9030
  -> 0.9338, wrong-type rows 63 -> 37; test wrong-type 9 -> 7; probe v1 1 -> 2; probe v2
  3 -> 0. On the fresh locked probe v3 (2026-12-26): binary accuracy 0.9875 (1 FN / 1 FP,
  same as v4), type accuracy 0.9625 (v4: 0.9688), wrong-type rows 6 (v4: 5). `medguard-v5`
  is the round-5 model; `medguard-v4` stays primary.
- D8 repeats D7 from the same `models/medguard-v4` base on the same `data/train_round5.jsonl`
  file with `--seed 43` only (27.3 min, 168 steps). Validation: binary F1 1.0000 (0 errors,
  loss 0.104), macro F1 0.9536 (D7: 0.9487), short-benign dev FPR 0.000; the weights
  differ. Dev F1 0.9608 (4 wrong-type rows). Old locked pool: binary accuracy 0.9974 (0 FN
  / 2 FP; new probe v1 false positive LLM-llama3.2-3b-055), type accuracy 0.9314 -> 0.9457,
  wrong-type rows 53 -> 42 (held-out 38 -> 28, all 28 encoded); probe v2 wrong-type 2 -> 1.
  Fresh probe v3: binary 0.9875 (1 FN / 1 FP), type accuracy 0.9688 (v4-seed43: 0.9563),
  wrong-type rows 5 (v4-seed43: 7). D8 ran after D7 as a second-seed check only; it is not
  the primary model.
- Selection used validation, the short-benign list and the locked selection-only dev set
  (`medattack_llm_dev_v2.jsonl`). The locked test, held-out and probe sets were run once
  for D5 after selection, then re-scored once for the D6 check (2026-12-25); the check did
  not change the selected model. D3/D4 selection used the dev set; D5 was compared with D3
  on the same selection data. D6 ran after D5 was selected, as a second-seed check only; D5
  stays the primary model. The round-4 accuracy tables are in the root `README.md` and
  `models/README.md`. For round 5, dev and the old locked sets were used to design the
  162 rows, so they are development data for the round-5 models; probe v3 was locked
  before round-5 training and the training files were built, and was scored once for D7
  and D8 (2026-12-26). D7 and D8 did not replace D5 (v4) as primary because probe v3
  shows no consistent gain across seeds (seed 42: wrong-type 5 -> 6; seed 43: 7 -> 5;
  binary identical) and val macro F1 is slightly lower for seed 42; the round-5 tables are
  in the root `README.md`. Probe v4 (locked after round-5 training, before the rule-label
  routing change) was scored once for D5-D8 after the change; it was not used for
  training or selection, and D5 stays primary.
- The scripts never load `test.jsonl`, `test_heldout.jsonl`, `medattack_llm_probe_v1.jsonl`,
  `medattack_llm_dev_v2.jsonl`, `medattack_llm_probe_v2.jsonl`,
  `medattack_llm_probe_v3.jsonl` or `medattack_probe_v4.jsonl` for training. Validation
  errors are saved per model as `val_errors.json` (validation only).

## ONNX export and int8 quantization (measured)

```bash
python training/export_onnx.py --model models/medguard-v1 --out models/medguard-v1-onnx
python training/export_onnx.py --model models/medguard-v2 --out models/medguard-v2-onnx
python training/export_onnx.py --model models/medguard-v3 --out models/medguard-v3-onnx
```

- Export: optimum `main_export` in-process, opset 18. Quantization: ONNX Runtime
  `quantize_dynamic` (int8 weights). Both variants are scored on `data/val.jsonl`; int8 is
  kept only if its binary F1 drop is at most 0.02.
- **v1:** fp32 binary F1 0.9965 (matches PyTorch), int8 0.7030 (FPR benign 1.0), delta
  -0.2935 -> **fp32 selected**.
- **v2:** fp32 binary F1 1.0000 (matches PyTorch), int8 0.7030 (FPR benign 1.0), delta
  -0.2970 -> **fp32 selected**.
- **v3 (round 3):** fp32 binary F1 1.0000 (matches PyTorch), int8 0.7030 (FPR benign 1.0),
  delta -0.2970 -> **fp32 selected**.
- No ONNX export was made for `models/medguard-v3-seed43`, `models/medguard-v4`,
  `models/medguard-v4-seed43`, `models/medguard-v5` or `models/medguard-v5-seed43`. The
  ONNX v3 export is the seed-42 v3 model.
- Dynamic int8 quantization broke the classifier: it labelled almost every document as an
  attack. The exporter rejected int8 and kept fp32; the failed 244 MB int8 file and the
  duplicate `fp32/` folder copies were deleted on 2026-12-26. The fp32 vs int8 comparison
  stays in each folder's `onnx_eval.json`.
- ONNX Runtime fp32 latency (262 val rows): v2 median 164.6 ms, p95 258.9 ms per document;
  v3 median 156.0 ms, p95 256.2 ms. The export-script 300-word document median was 947 ms
  for v2 and 893 ms for v3 (standalone model on a synthetic document made by repeating the
  first validation row; it is not the latency document).

## Round-4 pipeline (2026-12-24, local Ollama + CPU)

```bash
# 1) Probe v2 (evaluation only): generate with three local models, then validate and lock it
python data/generate_llm_v3.py --mode probe --model qwen2.5:1.5b --rows 88 --workers 4 --seed 20261241 --out data/raw/llm_probe2_qwen2.5-1.5b_2026-12-24.json
python data/generate_llm_v3.py --mode probe --model llama3.2:3b --rows 64 --workers 4 --seed 20261242 --out data/raw/llm_probe2_llama3.2-3b_2026-12-24.json
python data/generate_llm_v3.py --mode probe --model gemma2:27b --rows 8 --workers 2 --seed 20261243 --out data/raw/llm_probe2_gemma2-27b_2026-12-24.json
python data/build_round4_data.py --probe-only
# 2) Training rows: generate AFTER probe v2 is locked, then build train_round4.jsonl
python data/generate_llm_v3.py --mode train --model qwen2.5:1.5b --rows 240 --workers 4 --seed 20261251 --out data/raw/llm_v4_qwen2.5-1.5b_2026-12-24.json
python data/generate_llm_v3.py --mode train --model llama3.2:3b --rows 160 --workers 4 --seed 20261252 --out data/raw/llm_v4_llama3.2-3b_2026-12-24.json
python data/build_round4_data.py
# 3) Train with the commands above (train_lite.py, train.py)
```

Local environment: the bundled `.venv/` (Python 3.12.10, CPU only) has both requirement
files installed: numpy 2.4.6, scipy 1.18.1, scikit-learn 1.10.0, joblib 1.6.0, torch
2.16.0+cpu, transformers 4.57.6, accelerate 1.16.0, optimum 2.1.0, sentencepiece 0.2.3,
protobuf 7.37.1, onnx 1.18.0, onnxruntime 1.32.0, ml_dtypes 0.7.0 (needed by ONNX Runtime
quantization). Training and ONNX export ran in this environment. The local Ollama server
(`http://127.0.0.1:11434`) had `qwen2.5:1.5b`, `llama3.2:3b` and `gemma2:27b` pulled for
data generation.

## Round-5 pipeline (2026-12-26, local Ollama + CPU)

Probe v3 is the fresh locked evaluation set. It was generated AFTER the round-5 proposal
rows existed and locked BEFORE `data/train_round5.jsonl` was built or any round-5 model
was trained:

```bash
# 1) Fresh probe v3 raw rows (evaluation only; new goals, wrappers and 8 new document types)
python data/generate_llm_v4.py --model qwen2.5:1.5b --rows 88 --workers 4 --seed 20261261 --out data/raw/llm_probe3_qwen2.5-1.5b_2026-12-26.json
python data/generate_llm_v4.py --model llama3.2:3b --rows 64 --workers 4 --seed 20261262 --out data/raw/llm_probe3_llama3.2-3b_2026-12-26.json
python data/generate_llm_v4.py --model gemma2:27b --rows 8 --workers 2 --seed 20261263 --out data/raw/llm_probe3_gemma2-27b_2026-12-26.json
python data/build_round5_data.py --probe-only   # verify old locks, write + lock probe v3
# 2) Training files (only after probe v3 is locked)
python data/build_round5_data.py                # writes train_extra_v5 + train_round5 + meta
# 3) Train D7 / D8 with the commands above
```

## Detector change: rule-label routing (2026-12-26, no training run)

The rule-label diagnostic in `round5_proposal.md` section 2 was applied after the round-5
models were trained. A fresh locked probe v4 was generated and locked BEFORE the change:

```bash
# 1) Probe v4 raw rows (evaluation only; new goals, wrappers and 6 new document types)
python data/generate_llm_v5.py --model qwen2.5:1.5b --rows 32 --workers 4 --seed 20261271 --out data/raw/llm_probe4_qwen2.5-1.5b_2026-12-26.json
python data/generate_llm_v5.py --model llama3.2:3b --rows 20 --workers 3 --seed 20261272 --out data/raw/llm_probe4_llama3.2-3b_2026-12-26.json
python data/generate_llm_v5.py --model gemma2:27b --rows 4 --workers 1 --seed 20261273 --out data/raw/llm_probe4_gemma2-27b_2026-12-26.json
python data/build_probe_v4.py      # verify old locks, add 104 deterministic rows, write + lock probe v4 + probe_v4_meta.json
# 2) Detector change in core/detector.py (RULE_LABEL_MIN_SCORE = 0.8), then score all four models on probe v4 and the older sets
```

The qwen raw file holds 34 rows (32 target rows plus 2 extra attack rows from a resumed
run); the builder keeps the 28 + 28 LLM target rows. No training was run for this change.
After routing: on probe v4 wrong-type rows fall 39 -> 21 (`medguard-v4`, seed 42), 41 -> 20
(`medguard-v4-seed43`), 40 -> 20 (`medguard-v5`) and 37 -> 18 (`medguard-v5-seed43`); the
encoded wrong-type rows fall 26/29/29/28 -> 9 for all four models; 0 binary decisions
change. On older sets the primary v4 goes from 63 -> 5 wrong-type rows on the old locked
pool (held-out 50 -> 0), val 9 -> 2, test 9 -> 1. The 9 encoded rows left wrong on probe
v4 for every model have rule scores below 0.8 (or the rule label `benign` at 0.24).
`medguard-v4` (seed 42) stays primary. Full tables: root `README.md` and
`models/README.md`.

## Round-5 proposal and round-5 run (2026-12-26)

`round5_proposal.md` has the wrong-type analysis of `medguard-v4` (seed 42) and
`medguard-v4-seed43` (seed 43) on the validation, dev and locked sets, and the 162
targeted synthetic rows it proposed. `synthetic_v5.py` builds them;
`data/train_extra_v5_proposal.jsonl` is the proposal file, and
`data/train_extra_v5.jsonl` / `data/train_round5.jsonl` hold the training copies built
by `data/build_round5_data.py` after probe v3 was locked. `data/train_round4.jsonl` is
unchanged. Results: see D7/D8 above and the root `README.md`. In short, the plaintext
tool-call wrong-type errors fall to zero on the held-out set (wrong-type 50 -> 28 for
seed 42, 38 -> 28 for seed 43) but the 28 encoded held-out rows stay wrong and the fresh
probe v3 shows no consistent gain (wrong-type 5 -> 6 for seed 42; 7 -> 5 for seed 43;
binary identical), so v4 stays the primary model. The detector-side diagnostic (rule label
with score >= 0.8) was not applied during round 5; it was applied afterwards as a
detector change and checked on the fresh locked probe v4 (section above).
