# MedGuard V4.4 Reproducibility

## Starting state

- Baseline branch: `v4.3-reliability` at `f8b7ea1cc3054746686581e1be56e71bc2985c68` (verified during Phase 1).
- Baseline V4.3 test suite reproduced: 864 passed.
- V1 remains the default engine; V4/V4.1/V4.2/V4.3 modules and datasets were not modified.

## Environment and clean install

- Python virtual environment: `.venv/Scripts/python.exe` on Windows (Git Bash); Python version and package versions are recorded in `results/v4.4/stress_validation.json` under `machine`.
- **Clean-install check:** 16/16 clean-install smoke checks passed in a fresh isolated venv (Python 3.12.10). A fresh isolated venv was created outside the repository and installed with `pip install -e . -r requirements-dev.txt`; `pip check` reported no broken requirements. Result detail is in `results/v4.4/clean_install.json`.
- Packaging fix: the baseline `pyproject.toml` had no explicit setuptools package list, so setuptools rejected the flat layout with "Multiple top-level packages discovered". V4.4 adds `[tool.setuptools] packages = ["core"]`; Runtime API/CLI behavior is unchanged.
- The clean base+dev venv did not install `requirements-ocr.txt` or `requirements-training.txt`: PDF/OCR extraction and the DeBERTa backend are unavailable in that clean environment and were tested in the development venv only. The clean smoke checks cover V4.4 Lite, text API, auth/RBAC, failure handling, audit redaction and CLI.
- Existing V4 Lite `.joblib` and DeBERTa model files under `models/` are required locally; V4.4 adds no model weights and changes no tracked model files. Do not commit `.env` files or secrets.

## Freeze and hashes

- Freeze manifest: `results/v4.4/freeze_manifest.json` (`schema_version`, branch/commit at freeze, `created_utc`, hashed files, dataset hashes).
- Freeze created: 2027-01-01T21:55:08Z; branch: `v4.4-real-world-security`; commit recorded: `87f8735d49c43096a3fb303f8e97226bf6d3fd59`.
- Files hashed: 33.
- Dataset hashes are recorded in `data/v44/BENCH_V44_SHA256SUMS.txt` and in the freeze manifest; locked and external_challenge final evaluations verify hashes and the complete freeze file list before running.
- Dataset audit: `results/v4.4/dataset_audit.json` (errors: []; 5-gram max Jaccard: 0.3566).

## Reproduction commands

```bash
# 1. Build/audit datasets (already committed; deterministic builder)
.venv/Scripts/python.exe -W ignore evaluation/v44_build_datasets.py
.venv/Scripts/python.exe -W ignore evaluation/v44_dataset_audit.py

# 2. Dev/val evaluation (tuning splits)
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split dev --engines v4.3-lite,v4.3-deberta,v4.4-lite,v4.4-deberta --out results/v4.4/eval_dev.json
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split val --engines v4.3-lite,v4.3-deberta,v4.4-lite,v4.4-deberta --out results/v4.4/eval_val.json

# 3. Freeze (after the pre-freeze commit; do not edit frozen code/data afterwards)
.venv/Scripts/python.exe -W ignore evaluation/v44_freeze.py

# 4. Single final locked/external challenge evaluations (run once after freeze)
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split locked --final --out results/v4.4/locked_final_eval.json
.venv/Scripts/python.exe -W ignore evaluation/v44_evaluate.py --split external_challenge --final --out results/v4.4/external_challenge_final_eval.json

# 5. Supporting evaluations
.venv/Scripts/python.exe -W ignore evaluation/v44_phi_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v44_ocr_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v44_agent_simulation.py --split all --final
.venv/Scripts/python.exe -W ignore evaluation/v44_agent_simulation.py  # dev + val only (pre-freeze)
.venv/Scripts/python.exe -W ignore evaluation/v44_api_security.py
.venv/Scripts/python.exe -W ignore evaluation/v44_stress.py

# 6. Graphs and reports
.venv/Scripts/python.exe -W ignore evaluation/v44_make_graphs.py
.venv/Scripts/python.exe -W ignore evaluation/v44_write_reports.py

# 7. Tests
.venv/Scripts/python.exe -W ignore -m pytest tests/ -q
```

Note on args: the evaluator accepts `--engines` and `--out`; the exact commands used in
this run are also recorded in `results/v4.4/*.json` metadata and the final handoff.

## Artifacts and validation

- Result JSONs under `results/v4.4/`: dev/val/final evaluations, PHI, OCR, agent, API, stress/performance, dataset audit/sources/manifests, freeze manifest, test report, clean-install smoke report.
- Graphs under `results/v4.4/graphs/*.svg` plus `graph_manifest.json` (all generated from measured JSON).
- Documentation: 14 `documentation/V4_4_*.md` files generated from measured data.
- Full test result: 963 passed, 0 failed, 0 skipped, 963 total in 165.95 s.
- Clean-install smoke: 16/16 clean-install smoke checks passed in a fresh isolated venv (Python 3.12.10).
- Branch/commit at report generation: `v4.4-real-world-security` / `e1463af38ae581c180091af9a06d034a8c87f0e4`; final results/audit commit and remote verification are recorded in the final handoff.

## Reproducibility limitations

- PyTorch/CPU timing varies by machine and background load; performance numbers are local only.
- Model weights and Hugging Face tokenizer cache are local assets and not included in git.
- OCR quality can vary with system fonts/rendering libraries; fixtures and quality grades are recorded.
- Freeze hashes protect the tested code/config/data; documentation/report scripts are generated
  from measured results.
