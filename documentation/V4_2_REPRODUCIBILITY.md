# MedGuard V4.2 Reproducibility

## 1. Environment

- OS: Windows 11 (`Windows-11-10.0.26300-SP0`), AMD64.
- Python: 3.12.10 in the project virtual environment `.venv`.
- CPU: 16 physical / 16 logical cores, Intel64 Family 6 Model 204 Stepping 2.
- RAM: 31.43 GB total (reported by psutil during stress).
- Detector backends: existing V4 Lite model and existing V4 DeBERTa model in `models/medguard-v4-security-deberta` (weights preserved; not overwritten; large weight files not committed).
- OCR: local RapidOCR ONNX runtime; PDF text via PyMuPDF. No network calls are made by MedGuard or the evaluation harnesses.

Environment details are recorded in each evaluation JSON. The DeBERTa tokenizer emits a regex-pattern warning from the installed `transformers` version; it does not stop evaluation. The exact warning is retained in logs and should be checked when upgrading tokenizer libraries.

## 2. Frozen code and configuration

- Branch: `v4.2-reliability`.
- Code/dataset freeze commit: `a64477b7274f5c3a9a7429b336461fa6f06720d6`.
- Freeze manifest: `results/v4.2/freeze_manifest.json` (SHA-256 of code files, config and dataset files; `locked_evaluated_before_freeze=false`; `locked_used_for_tuning=false`).
- Config: `configs/engine_v42.json` (`lite_v4` backend by default; `deberta_v4` for DeBERTa).
- Datasets: `data/v42/v42_dev.jsonl`, `data/v42/v42_val.jsonl`, `data/v42/v42_locked.jsonl`; hashes in `data/v42/BENCH_V42_SHA256SUMS.txt`.

To verify the dataset hashes:

```bash
(cd data/v42 && sha256sum -c BENCH_V42_SHA256SUMS.txt)
```

## 3. Commands

Use `.venv/Scripts/python.exe -W ignore` on this Windows machine.

```bash
# Full test suite (790 tests)
.venv/Scripts/python.exe -W ignore -m pytest -q

# Campaign evaluation (all engines)
.venv/Scripts/python.exe -W ignore evaluation/v42_evaluate.py \
  --split dev --engines v1,v2,v3,v4,v4.1,v4.2-lite,v4.2-deberta \
  --out results/v4.2/eval_dev.json
.venv/Scripts/python.exe -W ignore evaluation/v42_evaluate.py \
  --split val --engines v1,v2,v3,v4,v4.1,v4.2-lite,v4.2-deberta \
  --out results/v4.2/eval_val.json

# Single locked final run (refuses to overwrite an existing final output)
.venv/Scripts/python.exe -W ignore evaluation/v42_evaluate.py \
  --split locked --final --engines v1,v2,v3,v4,v4.1,v4.2-lite,v4.2-deberta \
  --out results/v4.2/locked_final_eval.json

# PHI, OCR, agent and stress evaluations
.venv/Scripts/python.exe -W ignore evaluation/v42_phi_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v42_ocr_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v42_agent_simulation.py
.venv/Scripts/python.exe -W ignore evaluation/v42_agent_simulation.py \
  --split locked --final --out results/v4.2/agent_simulation_locked.json
.venv/Scripts/python.exe -W ignore evaluation/v42_stress.py

# Graphs and freeze manifest
.venv/Scripts/python.exe -W ignore evaluation/v42_make_graphs.py
.venv/Scripts/python.exe -W ignore evaluation/v42_freeze.py
```

## 4. Evaluation order and integrity

1. Development/validation work used only dev and validation splits.
2. Audit fixes were applied and all affected evaluations were rerun (dev, val, PHI, OCR, agent dev+val, stress).
3. The implementation was committed at `a64477b`; `evaluation/v42_freeze.py` wrote the freeze manifest.
4. The locked dataset hash was verified; no locked evaluation output existed.
5. Locked benchmark evaluation ran once with `--split locked --final`; locked agent holdout ran once.
6. Graphs and reports were generated from the measured JSON. No historical result file was edited.

The script records `final_evaluation=true` only for the locked final run. Re-running locked requires explicit `--overwrite-final`; do not rerun it without a new freeze and a documented reason.

## 5. Dataset generation

`evaluation/v42_build_datasets.py` generates all three splits from explicit separate bank definitions (`northvale_2028_v1`, `harborview_2029_v1`, `stonecrest_2030_v1`). Metadata records generators, seeds, category counts, source/template/attack-family/payload IDs, duplicate checks and cross-split overlap. All splits share one generator and one taxonomy; see `V4_2_LIMITATIONS.md`.

## 6. What was not verified

- No clean-install verification in a fresh environment was run for this branch.
- The locked evaluation and locked agent holdout refuse to overwrite existing outputs unless `--overwrite-final` is given. Do not rerun them without a new freeze.
- No release or model package was published.
- No real patient records, production endpoints, or clinical validation were used.
- Stress results come from one Windows machine and one run; they are not a universal reliability guarantee.
