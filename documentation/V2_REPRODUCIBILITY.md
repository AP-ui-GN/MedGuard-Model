# MedGuard V2 reproducibility

Everything below runs on CPU on Windows with Git Bash, Python 3.12.10 in `.venv`, from the
repository root. All data is synthetic. V1 files, results and releases on `main` are not
touched; V2 lives on branch `v2`.

## 1. Environment

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m pip install -r requirements-ocr.txt       # V2 PDF / image OCR (optional)
.venv/Scripts/python -m pip install -r requirements-training.txt  # DeBERTa training, torch, transformers
```

The lite engine, rule detector, PHI detector, API, CLI and simulations need only
`requirements.txt`. PDF text extraction, OCR and DOCX reading need `requirements-ocr.txt`.
DeBERTa evaluation and training need `requirements-training.txt`.

## 2. Repository state for the published results

| Item | Value |
|---|---|
| Branch | `v2` |
| Frozen independent evaluation set | `data/bench_v2.jsonl`, 333 rows, SHA-256 `de6142fc67818191881add16bd8fa339d8ba9be3d5b1c0981c60d8ab0b7ba991` (`data/BENCH_V2_SHA256SUMS.txt`) |
| V1 locked files | unchanged, `data/LOCKED_SHA256SUMS.txt` still verifies |
| V2 lite model | `models/medguard-v2-lite.joblib` (3.54 MB, in git) + `.meta.json` |
| V2 DeBERTa model | GitHub release `weights-v2`, asset `medguard-v2-deberta-weights.tar.gz`; config/tokenizer/meta in `configs/medguard-v2-deberta/`; weights are not in git |
| V1 models | `models/medguard-lite-v1.joblib`, `models/medguard-v4/`, release `weights-v4` (unchanged) |
| Scenario set | `simulations/v2_attack_scenarios/scenarios.jsonl` (140) + `simulations/v2_benign_scenarios/scenarios.jsonl` (100), seed 770077 |

## 3. Rebuild the data

```bash
# V2 training rows (771) and the combined, V2-normalized training files
.venv/Scripts/python training/synthetic_v2.py
.venv/Scripts/python data/build_v2_train.py

# Independent evaluation set: deterministic rows + local LLM rows
ollama pull qwen2.5:1.5b && ollama pull llama3.2:3b && ollama pull gemma2:27b
.venv/Scripts/python data/generate_v2_bench_llm.py --out data/raw/llm_bench_v2.jsonl
.venv/Scripts/python data/build_bench_v2.py

# Simulation scenarios (240)
.venv/Scripts/python simulations/generate_scenarios_v2.py
```

Notes:

- `data/build_bench_v2.py` re-validates every raw LLM row and applies fixed near-duplicate
  filters against the training pool, the deterministic rows and the raw LLM rows. With the
  committed `data/raw/llm_bench_v2.jsonl` and the deterministic generator seed it rebuilds
  the same 333 rows and the same SHA-256. A new LLM generation run writes different text and
  therefore a different set; that is a new benchmark, not a copy of `bench_v2`.
- The LLM generator was stopped during the gemma2:27b batch (10 gemma rows written). The
  committed raw file is the exact input of the frozen set. `data/build_bench_v2.py` makes
  `data/bench_v2.jsonl` read-only and writes the SHA-256 lock.

## 4. Train the models

```bash
# Lite V2 (L13; about 10 s on CPU)
.venv/Scripts/python training/train_lite.py \
  --extra-train data/train_llm_v1.jsonl data/train_llm_v2.jsonl data/train_extra_v3.jsonl \
                data/train_llm_v4.jsonl data/train_extra_v4.jsonl data/train_extra_v5.jsonl \
                data/train_extra_v2.jsonl \
  --normalize-v2 --out models/medguard-v2-lite.joblib --name medguard-v2-lite

# DeBERTa V2 (D9; continue from V1 DeBERTa v4, 1 epoch, CPU)
OMP_NUM_THREADS=14 MKL_NUM_THREADS=14 .venv/Scripts/python training/train.py \
  --model models/medguard-v4 --train data/train_round6_v2norm.jsonl \
  --val data/val_v2norm.jsonl --out models/medguard-v2-deberta \
  --epochs 1 --batch-size 16 --lr 1e-5 --seed 42
```

Both commands append one row to `training/experiments.md` (L13–L15 for lite, D9 for
DeBERTa). To get the DeBERTa V2 weights without training:

```bash
gh release download weights-v2 --repo AP-ui-GN/MedGuard-Model --pattern "medguard-v2-deberta-weights.tar.gz*"
tar --force-local -xzf medguard-v2-deberta-weights.tar.gz
```

The archive extracts to `models/medguard-v2-deberta/`. V1 DeBERTa v4 (needed as the start
checkpoint for training and as the V1 DeBERTa comparison backend) is in release `weights-v4`
and extracts to `models/medguard-v4/`.

## 5. Evaluate

Packages in `requirements-training.txt` are only needed for the DeBERTa backends.

```bash
# PHI benchmark (2-3 s)
.venv/Scripts/python evaluation/v2_phi_benchmark.py

# Classification: primary backends on 9 sets + ablations on bench_v2
# (includes lite V1/V2 hybrids, rules V1/V2, DeBERTa v4 and DeBERTa V2; ~38 min with DeBERTa on CPU)
.venv/Scripts/python evaluation/v2_evaluate.py

# Security simulations: V1 and V2 engines on 240 new + 148 V1 scenarios
.venv/Scripts/python simulations/run_simulation_v2.py
# DeBERTa comparison
.venv/Scripts/python simulations/run_simulation_v2.py \
  --v1-backend deberta:models/medguard-v4 --v2-backend deberta_v2 --tag deberta_v2

# Latency, memory and OCR benchmark (child process per engine, ~6 min)
.venv/Scripts/python evaluation/v2_benchmark.py

# Graphs (SVG) from the JSON results
.venv/Scripts/python evaluation/v2_make_graphs.py
```

Outputs go to `results/v2/metrics/`, `results/v2/graphs/` and `results/v2/reports/`; the
frozen V1 results in `results/metrics/` and `results/graphs/` are not modified.

## 6. Tests

```bash
.venv/Scripts/python -m pytest -q
```

The full suite covers the V1 tests (unchanged), OCR unit tests, PHI V2 tests, V2 unit tests
(preprocessing, rules, hybrid, enforcement, engine, API, CLI), adversarial V2 tests, PDF/PNG
engine tests, asset-integrity tests for `bench_v2` / scenarios / locks, and the end-to-end
V2 simulation test. `documentation/TEST_REPORT_V2.md` lists the result of the last run.

## 7. Use V2

```python
from core.engine_v2 import MedGuardEngineV2
engine = MedGuardEngineV2()                       # default backend: lite_v2
report = engine.analyze_text(text, trust_level="untrusted")
# backend examples: MedGuardEngineV2(backend="deberta_v2")
```

- API: `MEDGUARD_ENGINE_VERSION=2 .venv/Scripts/python -m uvicorn core.api:app --host 127.0.0.1 --port 8000`
  or `create_app(engine_version="2")`. Default stays V1.
- CLI: `.venv/Scripts/python -m core.cli --engine-version 2 analyze --text "..." --json`
  (also `MEDGUARD_ENGINE_VERSION=2`). Default stays V1.
- Documents: `engine.analyze_document("note.pdf", data_bytes)` handles text PDF (`pdf_text`),
  scanned PDF (`pdf_ocr`), PNG/JPEG images (`ocr`), DOCX (`docx`) and TXT/MD (`text`);
  unsupported, empty or corrupt files fail closed.
