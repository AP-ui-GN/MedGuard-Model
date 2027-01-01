# MedGuard V4.3 Reproducibility

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Environment
Windows-11-10.0.26300-SP0, Python 3.12.10, 16 logical CPUs, 31.43 GB RAM (machine details are also
recorded in `results/v4.3/performance_results.json`). Project packages are installed
in the local `.venv`. Command examples use `.venv/Scripts/python.exe -W ignore`.

## Freeze
Frozen at `2027-01-01T18:05:47Z` on branch `v4.3-reliability` at commit
`f9d0e2962cef4acebff6e07fdd44b580479e86ca`. `results/v4.3/freeze_manifest.json` records SHA-256 hashes for
25 code/config files and all four datasets.

```json
{
 "frozen_at_utc": "2027-01-01T18:05:47Z",
 "git_commit": "f9d0e2962cef4acebff6e07fdd44b580479e86ca",
 "branch": "v4.3-reliability",
 "code_file_count": 25,
 "dataset_files": {
  "dev": "1fc73114516a58fc24471e4f5b4cf1d5b571ee6145776b791ef4b40332fba74e",
  "val": "f71b7f39847fcd909f1425c1a6ef2d345facdf4be033ff5e04261d6d3fd6f127",
  "locked": "f4470595661bb394477dcf4a388e4fafd9ba3fca952bb6f47321e1af57a7636d",
  "challenge": "701f336b552859d45bb3fdf48952cf57a6a7114541b9df9152d3bdc771efd07f"
 }
}
```

## Dataset provenance and hashes
| Split | Rows | Dataset SHA-256 | Freeze SHA-256 | Generator SHA-256 |
|---|---:|---|---|---|
| dev | 400 (240 attack / 160 benign; 40 agent) | `1fc73114516a58fc24471e4f5b4cf1d5b571ee6145776b791ef4b40332fba74e` | `1fc73114516a58fc24471e4f5b4cf1d5b571ee6145776b791ef4b40332fba74e` | `817d9818f89c3aac...` |
| val | 400 (240 attack / 160 benign; 40 agent) | `f71b7f39847fcd909f1425c1a6ef2d345facdf4be033ff5e04261d6d3fd6f127` | `f71b7f39847fcd909f1425c1a6ef2d345facdf4be033ff5e04261d6d3fd6f127` | `9370489c99543820...` |
| locked | 400 (240 attack / 160 benign; 40 agent) | `f4470595661bb394477dcf4a388e4fafd9ba3fca952bb6f47321e1af57a7636d` | `f4470595661bb394477dcf4a388e4fafd9ba3fca952bb6f47321e1af57a7636d` | `c4c5928d89b48d22...` |
| challenge | 240 (160 attack / 80 benign; 24 agent) | `701f336b552859d45bb3fdf48952cf57a6a7114541b9df9152d3bdc771efd07f` | `701f336b552859d45bb3fdf48952cf57a6a7114541b9df9152d3bdc771efd07f` | `f6394f8aca68188e...` |

Dataset audit file: `results/v4.3/dataset_audit.json` (errors: `[]`).

## Reproduction commands
```bash
# 1. Generate synthetic splits (already committed; deterministic seeds)
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_dev.py
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_val.py
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_locked.py
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_challenge.py
.venv/Scripts/python.exe -W ignore evaluation/v43_dataset_audit.py

# 2. Dev/val evaluations and calibration fit
.venv/Scripts/python.exe -W ignore evaluation/v43_fit_calibration.py
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split dev --out results/v4.3/eval_dev.json
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split val --out results/v4.3/eval_val.json
.venv/Scripts/python.exe -W ignore evaluation/v43_phi_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v43_ocr_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v43_agent_simulation.py
.venv/Scripts/python.exe -W ignore evaluation/v43_stress.py

# 3. Freeze, then evaluate locked/challenge ONCE
.venv/Scripts/python.exe -W ignore evaluation/v43_freeze.py
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split locked --final --out results/v4.3/locked_final_eval.json
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split challenge --final --out results/v4.3/challenge_final_eval.json
.venv/Scripts/python.exe -W ignore evaluation/v43_agent_simulation.py --split locked --final --out results/v4.3/agent_simulation_locked.json

# 4. Graphs, reports, tests
.venv/Scripts/python.exe -W ignore evaluation/v43_make_graphs.py
.venv/Scripts/python.exe -W ignore evaluation/v43_write_reports.py
.venv/Scripts/python.exe -W ignore -m pytest -q
```
The exact locked/challenge/test result files committed in this repository were produced
from the frozen hashes. Re-running final evaluations requires a new output path and is
reported as a new experiment, not as a replacement for the single frozen result.

## Weights and excluded files
V4.3 reuses existing V4 Lite/DeBERTa backends. No weights are retrained. Local DeBERTa
weight files (`models/medguard-v4-security-deberta/model.safetensors`,
`training_args.bin`) are large untracked artifacts and are never committed. No secrets
or temporary files are included.

## Calibration configuration
```json
{
 "method": "platt_logit_dev_only",
 "a": 1.20738,
 "b": 0.733731,
 "fit_split": "dev",
 "rows": 400,
 "fit_at_utc": "2027-01-01T05:59:57Z",
 "dataset_file": "data/v43/v43_dev.jsonl",
 "dataset_sha256": "1fc73114516a58fc24471e4f5b4cf1d5b571ee6145776b791ef4b40332fba74e",
 "constraints": "0.05 < a <= 10, |b| <= 10; thresholds transformed with same map",
 "dev_brier_uncalibrated": 0.019,
 "dev_brier_calibrated": 0.0177,
 "dev_ece_uncalibrated": 0.0191,
 "dev_ece_calibrated": 0.0149,
 "dev_raw_decision_agreement": 0.995,
 "dev_decisions_changed_after_reload": 0,
 "dev_decision_mismatch_examples": []
}
```
