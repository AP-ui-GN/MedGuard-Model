# MedGuard V3 reproducibility guide

All V3 data is synthetic. No real patient data, credentials or external services are used.
Every number in the V3 reports comes from executing the commands below on the committed
code, data, configs and model files. Commands are for Windows Git Bash from the repository
root (`C:/Users/abhik/OneDrive/Documents/MEDGAURD/medguard`); on Linux/macOS replace
`.venv/Scripts/python` with `.venv/bin/python`.

## 1. Environment

- Python 3.12.10, CPU only (no GPU used for any V3 number).
- Base requirements: `requirements.txt` (numpy, scipy, scikit-learn 1.10, joblib, fastapi,
  uvicorn, pydantic, psutil, pytest, httpx, python-multipart).
- DeBERTa training / inference: `requirements-models.txt` (torch 2.16 CPU, transformers 4.57.6).
- OCR / PDF: `requirements-ocr.txt` (PyMuPDF, RapidOCR ONNX Runtime, Pillow, python-docx).
- `-W ignore` is used only to hide third-party tokenizer/library deprecation warnings.

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt -r requirements-models.txt -r requirements-ocr.txt
```

## 2. V3 assets and how they are rebuilt

| Artifact | Build command (deterministic) | Notes |
|---|---|---|
| `data/train_round7*.jsonl`, `training/synthetic_v6.py` | `.venv/Scripts/python training/synthetic_v6.py` then `.venv/Scripts/python data/build_v3_train.py` | round-7 training pool (4,529 rows); training only |
| `data/train_extra_v7.jsonl` (102 rows) | `.venv/Scripts/python training/synthetic_v7.py` | benign hard negatives (encoded attachments, contact updates, escalation reminders) |
| `data/train_round8.jsonl` (4,631 rows), `train_round8_v3norm.jsonl`, `train_round8_meta.json` | `.venv/Scripts/python data/build_v8_train.py` | final V3 training pool; includes overlap checks vs all locked files incl. `bench_v3` |
| `data/bench_v3.jsonl` (400 rows, 200 attack / 200 benign), `bench_v3_meta.json`, `BENCH_V3_SHA256SUMS.txt` | `.venv/Scripts/python data/build_bench_v3.py` | frozen independent test set, seed 31415926, SHA-256 `7ac4b07d4ca8df4cca4781c47b82b66e87c72f9ed5de483e5e81231977052b9f`; **never trained on or tuned on** |
| `simulations/v3_attack_scenarios/scenarios.jsonl` (180), `v3_benign_scenarios/scenarios.jsonl` (140), `v3_scenarios_meta.json` | `.venv/Scripts/python simulations/generate_scenarios_v3.py` | seed 880088, 320 new scenarios, 803 gold PHI entities |

The frozen benchmark and all locked V1/V2 test files are verified by
`tests/integration/test_locks.py` and `tests/integration/test_v3_assets.py`.

## 3. Models

### 3.1 Lite V3 (`models/medguard-v3-security-lite.joblib`, 11.3 MB, in git)

Final experiment L19: `V3E1` TF-IDF (word 1-2 grams 35k + char_wb 3-6 grams 100k) +
logistic regression C=4, balanced class weights, sigmoid calibration (3-fold), trained on
V3-normalised text of the round-8 pool (4,393 rows + 238 short-form augmentation rows = 4,631).

```bash
.venv/Scripts/python -W ignore training/train_lite.py --suite v3 --normalize-v3 \
  --extra-train data/train_llm_v1.jsonl data/train_llm_v2.jsonl data/train_extra_v3.jsonl \
    data/train_llm_v4.jsonl data/train_extra_v4.jsonl data/train_extra_v5.jsonl \
    data/train_extra_v2.jsonl data/train_extra_v6.jsonl data/train_extra_v7.jsonl \
  --out models/medguard-v3-security-lite.joblib --name medguard-v3-security-lite
```

Model card metadata: `models/medguard-v3-security-lite.meta.json` (row L19 in
`training/experiments.md`; L18-L21 are the round-8 grid, L19 was selected on validation
selection score).

### 3.2 Context gate (`configs/v3_context_gate.json`, pure Python)

```bash
.venv/Scripts/python training/train_context_gate.py
```

Logistic model over 20 binary context features, trained on `data/train_round8.jsonl`;
`data/val.jsonl` is used only for C selection and reporting (val AUC 0.8559, C=10).

### 3.3 Platt calibration + meta ensemble (`configs/v3_calibration.json`, pure Python)

```bash
# Lite family: 5-fold out-of-fold stage-1 predictions on train_round7 + round8 reweighting (see script docstring)
.venv/Scripts/python -W ignore training/fit_calibration_v3.py --fit oof --backend lite_v3
# DeBERTa V3 family: fit Platt on data/val.jsonl predictions, keep the shared meta block
.venv/Scripts/python -W ignore training/fit_calibration_v3.py --fit val --backend deberta_v3 --update
```

The shared meta block (`sigmoid(a*logit(p_cal) + b*logit(p_gate) + c)`) is fitted on the
validation split only; no evaluation set is used for fitting. Intermediate validation
metrics printed by the script are in the report.

### 3.4 DeBERTa V3 (`models/medguard-v3-security-deberta/`, release asset `weights-v3`)

Continue from the V2 DeBERTa model for 1 epoch on the round-8 V3-normalised training pool.
CPU-only: about 50 minutes, 290 steps (~9-13 s/step under load), output includes a 738 MB
(737,728,508 bytes) `safetensors` weight file that is **not** committed to git.

```bash
.venv/Scripts/python -W ignore training/train.py \
  --model models/medguard-v2-deberta \
  --train data/train_round8_v3norm.jsonl --val data/val_v3norm.jsonl \
  --out models/medguard-v3-security-deberta \
  --epochs 1 --batch-size 16 --lr 1e-5 --seed 42
```

After training: `training/fit_calibration_v3.py --fit val --backend deberta_v3 --update`;
remove `<out>/checkpoints`; copy the small files (`config.json`, tokenizer files,
`meta.json`, `val_errors.json`) to `configs/medguard-v3-security-deberta/`.
Download the weight file from the GitHub release `weights-v3` into
`models/medguard-v3-security-deberta/` (the folder must contain `model.safetensors`,
`config.json` and the tokenizer files) to run DeBERTa V3 locally.

## 4. Evaluation

```bash
# Dataset evaluation (all backends: V1/V2 rules, lite, hybrid, DeBERTa; V3 lite/DeBERTa; ablations)
.venv/Scripts/python -W ignore evaluation/v3_evaluate.py
# If DeBERTa V3 is added later, only the missing backends can be run; the script merges earlier eval JSON files:
.venv/Scripts/python -W ignore evaluation/v3_evaluate.py --backends stage1_deberta_v3 calib_deberta_v3 deberta_v3

# PHI benchmark: 120 new docs, 501 gold entities (V1/V2/V3)
.venv/Scripts/python -W ignore evaluation/v3_phi_benchmark.py

# Security simulations: 320 V3 scenarios (+ 240 V2, 148 V1 scenarios) for V1/V2/V3 engines
.venv/Scripts/python -W ignore simulations/run_simulation_v3.py
.venv/Scripts/python -W ignore simulations/run_simulation_v3.py --engines v3 --v3-backend deberta_v3 \
  --tag deberta_v3 --scenariosets v3_scenarios v2_scenarios v1_scenarios

# Performance, memory, batch and OCR benchmark on bench_v3 (one process per engine)
.venv/Scripts/python -W ignore evaluation/v3_benchmark.py

# Graphs (SVG, from the measured JSON files only)
.venv/Scripts/python evaluation/v3_make_graphs.py

# Tests
.venv/Scripts/python -W ignore -m pytest -q
```

Outputs go to `results/v3/metrics/`, `results/v3/reports/` and `results/v3/graphs/`.
`evaluation/v3_evaluate.py` verifies the locks of `bench_v2` and `bench_v3` before running
and refuses a hash mismatch.

## 5. Published artifacts

- Branch `v3` of <https://github.com/AP-ui-GN/MedGuard-Model>: code, configs, synthetic
  data, simulations, results, graphs, docs, small Lite/DeBERTa config files.
- GitHub release `weights-v3`: `medguard-v3-security-deberta.tar.gz` (574,336,379 bytes,
  SHA-256 `81f5b4edb631f0f129f4daf704b614f4c45cce8090dcc2f8ca200597dd430336`) with the
  DeBERTa V3 weight folder (root `models/medguard-v3-security-deberta/`), not stored in git.
- V1 (`main`) and V2 (`v2`) branches, models, locks and results are unchanged.

## 6. Known reproduction notes

- V3 simulation and benchmark numbers depend on the shipped `configs/v3_context_gate.json`
  and `configs/v3_calibration.json`; keep them next to the models.
- OCR timings depend on CPU and the first RapidOCR model download (the benchmark warms up
  once before timing).
- The frozen `bench_v3.jsonl` contains 11 repeated texts across distinct IDs (389 unique
  texts of 400 rows); this is part of the frozen artifact and is documented as a limitation.
- All datasets are synthetic and authored by the same team; no claim of clinical or
  production readiness is made.
