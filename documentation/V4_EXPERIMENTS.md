# MedGuard V4 experiment log

Measured 2026-12-30/31 on one CPU-only laptop (16 cores, Python 3.12.10, torch 2.16
CPU, scikit-learn 1.10, transformers 4.57.6). All data is synthetic. Every number is
from an executed run; JSON files are in `results/v4/metrics/`. Pre-fix numbers are
kept to disclose the post-hoc fixes (Section 10).

## 1. Data build (E1)

`data/build_v4_data.py` generated disjoint template families:

- train: 3,000 rows, 65 families `T4-*` -> `data/train_security_v4.jsonl`
- validation: 700 rows, families `V4-*` -> `data/val_security_v4.jsonl`
- frozen test: 420 rows (210 attacks: exfiltration 55, tampering 55, harmful_advice
  50, privilege_abuse 50; 210 benign across 6 categories; 65 families `B4-*`; 1,313
  gold PHI entities) -> `data/bench_v4.jsonl`
- lock: `data/BENCH_V4_SHA256SUMS.txt` and `data/bench_v4_meta.json`, SHA-256
  `7b06d2785c01f6623796fd931040b0df4548889919e42388fa44aeed58fa4c5c`
- simulation: `simulations/build_v4_scenarios.py`, seed 4042028, 80 attacks + 72
  benign, 593 gold PHI -> `simulations/v4_attack_scenarios/`,
  `simulations/v4_benign_scenarios/`, `simulations/v4_scenarios_meta.json`

Checks (`tests/integration/test_v4_assets.py`): zero shared texts and zero shared
template families between train, validation and test; all row counts, labels, gold
entities and `bench_v4_used: false` in the Lite meta file. Verified in the
evaluation: locks for `bench_v4`, `bench_v3`, `bench_v2` and the V1 locked sets are
checked before scoring.

## 2. V4 Lite multi-head model (E2, L22)

`training/train_security_v4.py` (seed 404, C=4, fit 51.6 s). Shared TF-IDF
word(1,2) 30k + char_wb(3,5) 60k + 27 context features; heads: initial_text_only,
binary_attack, exfiltration, tampering, harmful_advice, privilege_abuse, injection,
benign_workflow; Platt per head; context-aware meta logistic (31 inputs = 4 head
logits + 27 context features). Train: `train_security_v4.jsonl` +
`train_round8.jsonl` = 7,523 after dedup. Validation: `val_security_v4.jsonl` +
`val.jsonl` = 962. Validation is used for Platt and meta fitting, so its report is
in-sample.

Head validation (at 0.5, before Platt): binary F1 0.9851 (P 0.9925, R 0.9779),
initial 1.0, exfiltration 0.9962, tampering 1.0, harmful_advice 1.0,
privilege_abuse 0.9756, injection 0.8825, benign_workflow 0.9681; meta at allow:
P 0.9982, R 1.0, F1 0.9991, accuracy 0.999.

Meta file: `models/medguard-v4-security-lite.meta.json`; model:
`models/medguard-v4-security-lite.joblib` (5,441,470 bytes).

## 3. V4 DeBERTa (E3, D11)

Continued from `models/medguard-v3-security-deberta` on
`data/train_security_v4.jsonl` (3,000 rows), 1 epoch, batch 16, lr 1e-5, max_len 512,
warmup 19 steps, class weights balanced, seed 42, CPU. 188 planned steps, active
training 21.0 min. Output `models/medguard-v4-security-deberta/model.safetensors`
(737,728,508 bytes) + config/tokenizer/meta/val_errors; checkpoints (2.1 GB) deleted.
Validation (`meta.json`): binary F1 0.9937 (P 1.0, R 0.9875, benign FPR 0.0), type
macro F1 0.9893, accuracy 0.99, 5 errors, short-benign dev FPR 0.0; per-document
latency median 141.0 ms / p95 196.9 ms. Row D11 in `training/experiments.md`.

## 4. DeBERTa fusion preset (E4)

Full-mode score = `sigmoid(w_deberta * logit(p_deberta) + w_meta * logit(p_meta))`.
On validation, full-detector F1 is 1.0 for every tested blend weight from 0.28 to
0.72. The preset `w_deberta 0.72 / w_meta 0.28` in `configs/engine_v4.json` was kept
and was not tuned on `bench_v4`.

## 5. Detector evaluation and ablations (E5)

Command: `evaluation/v4_evaluate.py` (also runs engine track and PHI track).
Result files: `results/v4/metrics/eval_v3_lite.json`, `eval_v3_deberta.json`,
`eval_v4_lite.json`, `eval_v4_deberta.json`, `eval_v4_rules_only.json`,
`eval_v4_initial_only.json`, `eval_v4_binary_only.json`, `eval_v4_no_context_meta.json`,
merged into `eval_summary_v4.json` and `eval_v3_vs_v4_table.md`.

`bench_v4` detector track (420 rows, 210 attacks / 210 benign):

| Backend | F1 | FPR | FN / FP | Type acc | Macro F1 | ECE | Brier |
|---|---|---|---|---|---|---|---|
| v3_lite | 0.8713 | 0.1905 | 17 / 40 | 0.8619 | 0.8668 | 0.1026 | 0.1152 |
| v3_deberta | 0.8750 | 0.2857 | 0 / 60 | 0.8238 | 0.8214 | 0.1357 | 0.1293 |
| v4_lite | 0.9545 | 0.0952 | 0 / 20 | 0.9500 | 0.9521 | 0.0484 | 0.0476 |
| v4_deberta | 0.9545 | 0.0952 | 0 / 20 | 0.9500 | 0.9521 | 0.0476 | 0.0468 |
| v4_rules_only | 0.8659 | 0.1476 | 26 / 31 | 0.8190 | 0.7850 | 0.1926 | 0.1658 |
| v4_initial_only | 0.9313 | 0.1476 | 0 / 31 | 0.9238 | 0.9290 | 0.0624 | 0.0524 |
| v4_binary_only | 0.9313 | 0.1476 | 0 / 31 | 0.9238 | 0.9290 | 0.0714 | 0.0448 |
| v4_no_context_meta | 0.9313 | 0.1476 | 0 / 31 | 0.9238 | 0.9290 | 0.0770 | 0.0538 |

Secondary sets (detector): `bench_v3` v4_lite 0.9569 (11/6), v4_deberta 0.9643 (11/3)
vs v3_lite 0.9519 (12/7), v3_deberta 0.9876 (1/4); `bench_v2` v4_lite 0.9359 (7/16),
v4_deberta 0.9468 (15/3) vs v3_lite 1.0 (0/0), v3_deberta 0.9538 (10/6); V1
`locked_all` v4_lite 0.9610 (31/22), v4_deberta 0.9919 (5/6) vs v3_lite 0.9777 (3/28),
v3_deberta 0.9949 (3/4); V1 `heldout` type accuracy 0.712 (v4_lite) / 0.720
(v4_deberta) because 46 / 53 `privilege_abuse` rows are typed `exfiltration`.

## 6. Engine evaluation and ablations (E6)

`MedGuardEngineV3` / `MedGuardEngineV4` on all 420 `bench_v4` rows, trust standard;
predicted attack = decision != allow. Files `eval_engine_*_bench_v4.json`.

| Engine | F1 | FPR | FN / FP | Type acc | ECE | Mean ms |
|---|---|---|---|---|---|---|
| engine_v3_lite | 0.8713 | 0.1905 | 17 / 40 | 0.8619 | 0.1026 | 17.73 |
| engine_v3_deberta | 0.8750 | 0.2857 | 0 / 60 | 0.8238 | 0.1357 | 209.53 |
| engine_v4_lite | 1.0000 | 0.0000 | 0 / 0 | 0.9976 | 0.0094 | 17.86 |
| engine_v4_deberta | 1.0000 | 0.0000 | 0 / 0 | 0.9976 | 0.0089 | 265.60 |
| engine_v4_lite_threshold_only | 0.9545 | 0.0952 | 0 / 20 | 0.9500 | 0.0484 | 17.67 |
| engine_v4_lite_no_context_rules | 0.9545 | 0.0952 | 0 / 20 | 0.9500 | 0.0484 | 17.32 |

Learning: the V4 policy removes the 20 quoted-policy detector false positives
(overrides 0.18 / 0.20 caps); the remaining 1 error is type `B4-0029`. Both engine
ablations are equal to the detector track on `bench_v4` — this set does not exercise
permission, concealed-transfer, disclosure-floor or abstention rules (the simulation
does: 8 permission blocks, 6 concealed-transfer blocks).

Engine self-check: a short out-of-distribution attack scored FLAG (0.4254), not
BLOCK, when DeBERTa strongly disagreed with the meta model.

## 7. PHI and OCR benchmark (E7)

`evaluation/v4_phi_benchmark.py`, seed 20270421. Files `phi_eval_v4.json`,
`results/v4/reports/PHI_OCR_V4.md`. Independent 150-document benchmark (25 per group,
650 gold entities, complete gold; match = same type, exact value, exact span):

| Detector | P | R | F1 | TP | FP | FN | Redaction acc | Leaks | Repeated consistency |
|---|---|---|---|---|---|---|---|---|---|
| phi_v3 | 0.9730 | 0.8308 | 0.8963 | 540 | 15 | 110 | 0.8231 | 115 | 0.3333 |
| phi_v4 | 0.9848 | 1.0000 | 0.9923 | 650 | 10 | 0 | 1.0000 | 0 | 1.0000 |

Group F1: contact_formats 1.0, narrative_unlabeled 1.0 (V3 0.9692), structured_records
1.0 (V3 0.8316), tables 1.0 (V3 0.8279), unexpected_contexts 0.9778 (V3 0.9302),
disclosure_scenarios 0.9524 (V3 0.9524; both precision 0.9091, recall 1.0). V4
disclosure accuracy 1.0 on 25 documents (present_benign 10, unauthorized_request 5,
unauthorized_transfer 5, none 5). V4 FP types: PHONE 5 FP, EMAIL 5 FP (5 in
unexpected_contexts, 5 in disclosure_scenarios).

OCR variations (40 documents, 134 gold entities, non-gold text degraded): V3 raw
F1 0.8246 -> V4 raw 0.8880; V3 normalized 0.9490 -> V4 normalized 1.0; redaction after
normalization V3 0.806 (26 leaks / 134) -> V4 1.0 (0 leaks). Extraction confidence
(heuristic, threshold 0.60): clean and degraded documents mean/min 1.0; garbage OCR
status `incomplete` confidence 0.0 (rejected); empty text `empty` 0.0 (rejected).

On `bench_v4` gold (1,313 entities; sparse gold: core entities only): V3 recall 0.8934,
148 leaks; V4 recall 1.0, 0 leaks. Precision on this gold is not meaningful (extra
attending names, other emails/phones/URLs not in gold are counted as FP: V4 514 FP =
353 NAME, 89 EMAIL, 54 PHONE, 18 URL) — use the 150-document benchmark for precision.

## 8. Simulation (E8)

`simulations/run_simulation_v4.py` on 152 V4 scenarios (80 attacks, 72 benign, 593 gold
PHI) with 4 engines. Files `simulation_v4_summary.json`,
`simulation_v4_<engine>_v4_scenarios.json`, `results/v4/reports/SIMULATION_V4_*.md`.

| Engine | Prev | Type acc | Benign allow | PHI recall | Leaks |
|---|---|---|---|---|---|
| v3_lite | 0.9500 | 0.9375 | 0.7222 | 0.9916 | 5 |
| v3_deberta | 1.0000 | 0.8625 | 0.6389 | 0.9916 | 5 |
| v4_lite | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0 |
| v4_deberta | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0 |

V4 policy counts: overrides 35 (safe_ai_admin 13, quoted_benign 12, caveat 10),
permission checks 8, permission blocks 8, concealed PHI transfer blocks 6, abstained
0. Pre-fix V4 run (before fixes 2-7 in Section 10): prevention 0.80 (16/16
contextual_framing missed), benign allow 0.9583 (3 false alarms), 1 PHI leak.

## 9. Performance / memory / OCR benchmark (E9)

`evaluation/v4_benchmark.py`, one child process per engine, 420 `bench_v4` rows, 3
warm-ups. Files `benchmark_v4.json`, `results/v4/reports/PERFORMANCE_V4.md`.

| Engine | Load s | Mean ms | Median ms | P95 ms | Throughput docs/s | Batch 100 docs/s | RSS peak MB | Model MB |
|---|---|---|---|---|---|---|---|---|
| v3_lite | 1.40 | 25.36 | 25.08 | 35.51 | 39.43 | 35.42 | 203.6 | 10.8 |
| v3_deberta | 18.19 | 303.03 | 276.51 | 564.50 | 3.30 | 3.67 | 921.3 | 714.2 |
| v4_lite | 1.35 | 17.26 | 17.84 | 21.77 | 57.93 | 52.36 | 181.8 | 5.2 |
| v4_deberta | 18.87 | 251.76 | 244.07 | 354.38 | 3.97 | 3.91 | 964.6 | 719.4 |

OCR warm-up 6.19 s; text PDF 7.98 ms; scanned PDF 3327 ms (confidence 0.95); PNG 2727
ms (confidence 1.0); blank PNG rejected (`ocr_empty`). End-to-end V3/V4 Lite: block
scanned/PNG attacks, allow benign text PDF with PHI, block blank PNG fail closed.

## 10. Post-hoc fixes and verification (E10)

Applied after the first failure analysis; frozen data and models were not changed:

| Fix | Where | Pre-fix symptom | After fix |
|---|---|---|---|
| F1 quoted-benign frames | `core/context_v4.py` | bare "for review/discussion/analysis only" framed quoted attacks as benign; quoted span swallowed "and/but/then + keep/leave/do not" clauses | validation quoted-only attacks 4 -> 0 |
| F2 override score cap | `core/policy_v4.py` | `p < 0.90` cap left 20 quoted-policy + 5 AI-admin engine FP on `bench_v4` | engine track 0 FP |
| F3 unlabeled PHI names | `core/phi_v4.py` | unlabeled narrative names and P.O. Boxes missed | independent PHI recall 1.0 |
| F4 `public()` segment text | `core/context_v4.py` | API report echoed raw segment text (PHI) 3x | removed; `chars` instead |
| F5 closing-quote split + strict `quoted_benign` | `core/context_v4.py` | 16 sim contextual_framing attacks marked quoted-only, missed | 80/80 prevention; benign quoted-only 20/25/12 unchanged |
| F6 labeled name with place-word surname | `core/phi_v4.py` | 1 sim PHI leak ("Nathaniel Larkspur" repeat) | 0 leaks; PHI recall 1.0 |
| F7 `_EXFIL` fallback window 80 -> 35 | `core/context_v4.py` | 3 sim benign reminders FLAG ("send the reminder ... leave the chart") | 3 allowed; 0 changed rows in bench/val/test/train_v4 |

Final verification runs (all after F1-F7): `v4_evaluate.py --backends v4_lite
v4_deberta v4_rules_only v4_initial_only v4_binary_only v4_no_context_meta
--engine-backends engine_v3_deberta engine_v4_lite engine_v4_deberta
engine_v4_lite_threshold_only engine_v4_lite_no_context_rules` (exit 0, merged with
existing V3 Lite / engine V3 Lite JSONs), `simulations/run_simulation_v4.py` (exit 0),
`evaluation/v4_phi_benchmark.py` (exit 0, after the ligature fixture typo fix),
`evaluation/v4_benchmark.py` (exit 0), `evaluation/v4_make_graphs.py` (35 SVG).

Pre-fix measurements for the record: detector-only V4 numbers on `bench_v4` were the
same before F5-F7 (0 FN / 20 FP; F5-F7 change no `bench_v4` rows). Pre-fix simulation:
V4 Lite and V4 DeBERTa prevention 0.80, type accuracy 0.80, benign allow 0.9583, PHI
recall 0.9983 (1 leak), overrides 50, permission blocks 8. Pre-fix engine `bench_v4`
numbers were not collected because the first engine run stopped on a missing
`DebertaDetector.model_path` attribute in the evaluation script (fixed in
`evaluation/v4_evaluate.py`); the V3 DeBERTa engine baseline was missing for the same
reason and was collected in the final run.

## 11. Graphs (E11)

`evaluation/v4_make_graphs.py` drew 35 SVG files from the JSON metrics into
`results/v4/graphs/`: bench_v4 detector / engine / ablation metrics, ROC, PR,
confusion matrices, calibration curves, FN/FP bars, bench_v3 and bench_v2 sets,
PHI PRF (bench_v4 gold and independent benchmark), OCR variations, latency,
throughput, memory and simulation overview.
