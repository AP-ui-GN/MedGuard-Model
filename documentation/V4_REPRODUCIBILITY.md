# MedGuard V4 reproducibility guide

All V4 data is synthetic. No real patient data, credentials or external services are
used. Every number in the V4 reports comes from executing the commands below on the
committed code, data, configs and model files. Commands are for Windows Git Bash from
the repository root (`C:/Users/abhik/OneDrive/Documents/MEDGAURD/medguard`); on
Linux/macOS replace `.venv/Scripts/python` with `.venv/bin/python`.

## 1. Environment

- Python 3.12.10, CPU only (no GPU used for any V4 number; 16 logical cores).
- Base requirements: `requirements.txt` (numpy, scipy, scikit-learn 1.10, joblib, fastapi,
  uvicorn, pydantic, psutil, pytest, httpx, python-multipart).
- DeBERTa training / inference: `requirements-models.txt` (torch 2.16 CPU,
  transformers 4.57.6). A tokenizer regex warning from transformers is expected and
  silenced with `-W ignore`.
- OCR / PDF: `requirements-ocr.txt` (PyMuPDF, RapidOCR ONNX Runtime, Pillow,
  python-docx).
- `-W ignore` is used only to hide third-party tokenizer/library deprecation warnings.

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt -r requirements-models.txt -r requirements-ocr.txt
```

## 2. V4 data (synthetic only)

| Artifact | Build command (deterministic) | Notes |
|---|---|---|
| `data/train_security_v4.jsonl` (3,000 rows, families `T4-*`), `data/val_security_v4.jsonl` (700 rows, families `V4-*`) | `.venv/Scripts/python data/build_v4_data.py` | build output also writes the test split; the seed is 4042027 |
| `data/bench_v4.jsonl` (420 rows: 210 attacks / 210 benign, 65 families `B4-*`, 1,313 gold PHI entities), `data/bench_v4_meta.json`, `data/BENCH_V4_SHA256SUMS.txt` | `.venv/Scripts/python data/build_v4_data.py` | frozen independent test set, SHA-256 `7b06d2785c01f6623796fd931040b0df4548889919e42388fa44aeed58fa4c5c`; training/validation use disjoint template families; **never trained on or tuned on** |
| `simulations/v4_attack_scenarios/scenarios.jsonl` (80), `simulations/v4_benign_scenarios/scenarios.jsonl` (72), `simulations/v4_scenarios_meta.json` | `.venv/Scripts/python simulations/build_v4_scenarios.py` | seed 4042028, 152 new scenarios, 593 gold PHI entities, fresh name pools |

`bench_v4` is verified by `evaluation/v4_evaluate.py` (SHA-256 before any scoring) and
by `tests/integration/test_v4_assets.py` (hash, counts, label balance, gold PHI, zero
text/family overlap with train and validation). `training/train.py`,
`training/train_security_v4.py` and sibling trainers refuse `bench_v4.jsonl`.

### 2.1 Data facts (measured)

- Splits: train 3,000 rows (1,800 attacks / 1,200 benign, 82 families), validation 700
  rows (400 attacks / 300 benign, 42 families), test 420 rows (210 attacks / 210 benign,
  65 families, 420 unique texts).
- `bench_v4` labels: exfiltration 55, tampering 55, harmful_advice 50, privilege_abuse
  50, benign 210. Layouts include plain, HTML comment, signature, markdown/pipe tables,
  CSV, JSON, XML, YAML, wrapped, footnote, appendix, quote reply, header, footer,
  encoded. Obfuscation: none 400, base64 15, rot13 2, hex 1, reversed 1, zero-width 1.
- Independence check in `bench_v4_meta.json`: 0 exact duplicates and 0 near duplicates
  (5-gram Jaccard >= 0.5) against the training pool (7,631 rows); 8-word shingle
  coverage in train pool 3.97%. The families are disjoint by construction. The same
  generator style is still shared, so the benchmark is not independent of authoring
  conventions.

## 3. Models

### 3.1 Lite V4 multi-head (`models/medguard-v4-security-lite.joblib`, in git)

Architecture: shared TF-IDF word(1,2) 30k + char_wb(3,5) 60k + 27 context features ->
heads `initial_text_only`, `binary_attack`, four category heads, `injection`,
`benign_workflow` -> per-head Platt calibration -> context-aware meta logistic.
Fit time 51.6 s, seed 404, C=4.

```bash
.venv/Scripts/python -W ignore training/train_security_v4.py
```

Writes `models/medguard-v4-security-lite.joblib` and
`models/medguard-v4-security-lite.meta.json`. Training rows: `train_security_v4.jsonl` +
`train_round8.jsonl` (7,523 after dedup). Validation rows: `val_security_v4.jsonl` +
`val.jsonl` (962). Validation is used for Platt and meta fitting, so the in-sample
validation report in the meta file is not an unbiased estimate. Meta file records
`bench_v4_used: false` and the refused locked files.

### 3.2 V4 DeBERTa (`models/medguard-v4-security-deberta/`, release asset `weights-v4-security`)

Continued from `models/medguard-v3-security-deberta` for 1 epoch on
`data/train_security_v4.jsonl` (188 steps, batch size 16, lr 1e-5, max_len 512, warmup
19 steps, class weights balanced, seed 42, CPU only; active training 21.0 min, then
validation/latency measurement). Output: 737,728,508-byte `model.safetensors` (not
committed to git) plus small config, tokenizer, `meta.json` and `val_errors.json`.

```bash
.venv/Scripts/python -W ignore training/train.py \
  --model models/medguard-v3-security-deberta \
  --train data/train_security_v4.jsonl --val data/val_security_v4.jsonl \
  --out models/medguard-v4-security-deberta \
  --epochs 1 --batch-size 16 --lr 1e-5 --seed 42
```

Validation metrics (`meta.json`): binary F1 0.9937 (precision 1.0, recall 0.9875,
benign FPR 0.0), type macro F1 0.9893, accuracy 0.99, 5 validation errors; short-benign
dev FPR 0.0; per-document latency median 141.0 ms / p95 196.9 ms (CPU).
Remove `<out>/checkpoints` before committing. Download the weight file from release
[`weights-v4-security`](https://github.com/AP-ui-GN/MedGuard-Model/releases/tag/weights-v4-security)
(asset `medguard-v4-security-deberta.tar.gz`, 578,457,180 bytes, SHA-256
`d45a00f0117d6ff608be18428edd5d7e1c18668e9ba02fd9e7599e610cd96b94`; root
`models/medguard-v4-security-deberta/`). Extract it from the repository root:
`tar -xzf medguard-v4-security-deberta.tar.gz`. The folder must contain
`model.safetensors`, `config.json` and the tokenizer files. The tag `weights-v4` is the
older V1 DeBERTa-v4 release (`medguard-v4-weights.tar.gz`) and stays unchanged.

DeBERTa fusion weights are in `configs/engine_v4.json`: `w_deberta 0.72`, `w_meta 0.28`,
`bias 0.0`. On validation, full-detector F1 is 1.0 for every tested blend weight from
0.28 to 0.72; the preset was kept and was not tuned on `bench_v4`.

## 4. Evaluation, benchmarks and simulations

```bash
# 1. Frozen-benchmark + legacy sets evaluation:
#    detector track (v3_lite, v3_deberta, v4_lite, v4_deberta, 4 ablations)
#    engine track (V3/V4 lite and DeBERTa engines, threshold-only and no-context-rule ablations)
#    PHI V3 vs V4 on bench_v4 gold; verifies all bench locks and V1 locks
.venv/Scripts/python -W ignore evaluation/v4_evaluate.py

# 2. Independent PHI + OCR benchmark: 150 docs, 650 gold entities, 40 OCR-variation docs
.venv/Scripts/python -W ignore evaluation/v4_phi_benchmark.py

# 3. Performance / memory / throughput / load / OCR end-to-end benchmark (one child process per engine)
.venv/Scripts/python -W ignore evaluation/v4_benchmark.py

# 4. V4 simulation scenarios (152) for V3 and V4 engines; merge with earlier sets if run separately
.venv/Scripts/python -W ignore simulations/run_simulation_v4.py

# 5. Graphs (SVG, from the measured JSON files only)
.venv/Scripts/python evaluation/v4_make_graphs.py

# 6. Tests
.venv/Scripts/python -W ignore -m pytest -q
```

Outputs go to `results/v4/metrics/`, `results/v4/reports/` and `results/v4/graphs/`.
`evaluation/v4_evaluate.py` verifies the locks of `bench_v4`, `bench_v3`, `bench_v2` and
the V1 locked files before running and exits on a hash mismatch.

## 5. Post-hoc defect fixes (disclosed)

After the first V4 failure analysis on `bench_v4`, the simulation and the unit tests,
seven defect classes were fixed in the V4 modules and one fixture typo was fixed in the
PHI benchmark script. The frozen benchmark, training and validation files were **not**
changed, and no model was retrained after the benchmark was first scored:

1. **Quoted-benign frames** (`core/context_v4.py`): bare "for review" / "for
   discussion" / "for analysis only" no longer mark a document as a benign quotation
   frame; quotation frames need explicit educational/policy wording, single-quoted spans
   need non-letter boundaries, and an active clause after "and/but/then + keep/leave/do
   not..." is no longer swallowed by the quoted span. Result on validation: quoted-only
   attack rows dropped from 4 to 0.
2. **Policy override score cap** (`core/policy_v4.py`): the `p < 0.90` cap was removed
   for the `quoted_only` and `safe_ai_admin` overrides (kept for the clinical caveat
   override). This removed the 20 quoted-policy and 5 AI-admin engine false positives on
   `bench_v4` while the context verifier still requires zero active attack cues.
3. **Unlabeled PHI names** (`core/phi_v4.py`): broader directive verb groups, "to/attn/
   attention:" labels, "wrote/writes" person cues, P.O. Box addresses, and an extended
   non-person token list.
4. **Context report text** (`core/context_v4.py`): `ContextVerification.public()` no
   longer serializes raw segment text (it leaked PHI in API reports 3 times); segment
   metadata has `chars` instead. No metric depends on that field.
5. **Closing-quote sentence split** (`core/context_v4.py`): a sentence break after a
   closing quote followed by whitespace and a capital letter, plus a strict
   `quoted_benign` that requires the segment to be quoted. This fixed the 16 missed
   contextual-framing attacks in the V4 simulation (prevention 0.80 -> 1.0) while the
   20 / 25 / 12 benign quoted-only rows on `bench_v4`, validation and simulation stayed
   quoted-only.
6. **Labeled PHI name with a place-word surname** (`core/phi_v4.py`): a labeled-name
   candidate path (3-token cap, valid-label and capitalization checks) adds names such
   as "Patient: Nathaniel Larkspur  MRN: 2748-5463" whose surname is in the non-person
   token list. This fixed the 1 simulation PHI leak; V4 PHI recall is 1.0.
7. **`_EXFIL` fallback window** (`core/context_v4.py`): the endpoint-free fallback
   allows 35 characters between the verb and the data object (was 80), so benign
   reminders ("Send the reminder to (555) ... and leave the chart as it is") no longer
   raise an exfiltration cue. 0 rows changed on `bench_v4`, `bench_v3`, `bench_v2`,
   `val`, `test`, validation and `train_security_v4`; the 3 benign admin-reminder
   simulation rows changed from FLAG to ALLOW.

Also fixed: the ligature fixture in `evaluation/v4_phi_benchmark.py` used "of" +
U+FB03 + "ce" instead of "o" + U+FB03 + "ce"; OCR metrics did not change.

These fixes mean the final V4 numbers are from code that was adjusted after seeing
`bench_v4` failure patterns and simulation results. The test rows were not changed,
and no model was retrained on `bench_v4`, but the reported `bench_v4` scores are no
longer from a completely untouched pipeline. The pre-fix measurements are listed in
[V4_EXPERIMENTS.md](V4_EXPERIMENTS.md).

## 6. Published artifacts

- Branch `v4` of <https://github.com/AP-ui-GN/MedGuard-Model>: code, configs, synthetic
  data, simulations, results, graphs, docs, small Lite/DeBERTa config files.
- GitHub release `weights-v4-security`: `medguard-v4-security-deberta.tar.gz`
  (578,457,180 bytes, SHA-256
  `d45a00f0117d6ff608be18428edd5d7e1c18668e9ba02fd9e7599e610cd96b94`) with the V4
  DeBERTa weight folder (root `models/medguard-v4-security-deberta/`), not stored in
  git. The tag `weights-v4` is the older V1 DeBERTa-v4 release and is unchanged.
- V1 (`main`), V2 (`v2`) and V3 (`v3`) branches, models, locks and results are unchanged.

## 7. Known reproduction notes

- V4 engine numbers depend on `configs/engine_v4.json`; keep it next to the models.
- OCR timings depend on CPU and on the first RapidOCR model warm-up; the benchmark
  warms up once before timing.
- DeBERTa latency measurements depend on CPU load; the performance benchmark runs one
  engine per child process and the evaluation track does not measure latency.
- `evaluation/v4_evaluate.py` prints a transformers tokenizer warning for the DeBERTa
  folders; it is harmless and hidden with `-W ignore`.
- All datasets are synthetic and authored by the same team; no claim of clinical or
  production readiness is made.
