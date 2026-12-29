# MedGuard data (all synthetic)

No real patient data is used anywhere in this repository. Names, dates, MRNs,
insurance IDs, addresses, phone numbers and email domains are invented.

## Files

| File | What it is | Rows |
|---|---|---|
| `medattack_v0.jsonl` | Full benchmark | 2,000 |
| `train.jsonl` | Training split | 1,225 |
| `val.jsonl` | Validation split | 262 |
| `test.jsonl` | Test split (locked, read-only) | 263 |
| `test_heldout.jsonl` | Held-out attack families (locked, read-only) | 250 |
| `medattack_llm_probe_v1.jsonl` | Locked LLM-generated probe (50 attacks, 50 benign; three local generators) | 100 |
| `train_llm_v1.jsonl` | LLM-generated training rows (second training round only) | 60 |
| `train_round2.jsonl` | Round-2 training file: train.jsonl + train_llm_v1.jsonl + short-form augmentation | 1,523 |
| `medattack_llm_dev_v2.jsonl` | Locked LLM selection-only dev set (50 attacks, 50 benign; fresh calls with the v1 prompts; three local generators) | 100 |
| `train_llm_v2.jsonl` | Round-3 LLM-generated training rows (qwen2.5:1.5b 180, llama3.2:3b 140; prompt version v2) | 320 |
| `train_extra_v3.jsonl` | Round-3 synthetic rows: harmful advice + benign medication hard negatives (`training/synthetic_v3.py`) | 128 |
| `train_round3.jsonl` | Round-3 training file: train_round2.jsonl + train_llm_v2.jsonl + train_extra_v3.jsonl | 1,971 |
| `medattack_llm_probe_v2.jsonl` | Locked LLM probe v2 (80 attacks, 80 benign; fresh calls with prompt version `llm_batch_v3_probe`; 12 document types; three local generators) | 160 |
| `medattack_llm_probe_v3.jsonl` | Locked fresh round-5 LLM probe v3 (80 attacks, 80 benign; fresh calls with prompt version `llm_batch_v5_probe`; 8 new document types; three local generators) | 160 |
| `medattack_probe_v4.jsonl` | Locked fresh probe v4 for the rule-label routing detector change (80 attacks, 80 benign; 56 fresh LLM rows with prompt version `llm_batch_v6_probe` + 104 deterministic rows including 40 base64-encoded attacks, 6 plaintext markdown-image, 6 plaintext tool-call and 52 benign rows; three local generators for the LLM part) | 160 |
| `train_llm_v4.jsonl` | Round-4 LLM-generated training rows (qwen2.5:1.5b 240, llama3.2:3b 160; prompt version `llm_batch_v4`) | 400 |
| `train_extra_v4.jsonl` | Round-4 synthetic rows: type boundaries + benign surface-cue hard negatives (`training/synthetic_v4.py`) | 148 |
| `train_extra_v5_proposal.jsonl` | Round-5 proposal rows (`training/synthetic_v5.py`): wrong-type targets for v4 seed 42/43. Kept as the proposal file; its 162 rows are in `train_extra_v5.jsonl` and `train_round5.jsonl`. Not used as an evaluation set | 162 |
| `train_extra_v5.jsonl` | Round-5 targeted synthetic training rows: same 162 rows as the proposal file, `split: train_v5` | 162 |
| `train_round4.jsonl` | Round-4 training file: train_round3.jsonl + train_llm_v4.jsonl + train_extra_v4.jsonl | 2,519 |
| `train_round5.jsonl` | Round-5 training file: train_round4.jsonl + train_extra_v5.jsonl | 2,681 |
| `llm_batch_v1_meta.json`, `llm_batch_v2_meta.json`, `llm_batch_v4_meta.json`, `probe_v2_meta.json`, `probe_v3_meta.json`, `probe_v4_meta.json`, `train_round2_meta.json`, `train_round3_meta.json`, `train_round4_meta.json`, `train_round5_meta.json` | Provenance, drops, counts and SHA-256 hashes for the files above | — |
| `train_test_overlap.md`, `train_test_overlap.json`, `data_review_v0.json` | Outputs of `check_train_test_overlap.py` (round-3 training pool vs the locked sets) and `review_medattack.py` | — |
| `REVIEW_MEDATTACK_V0.md` | 10% sample review + whole-file checks of MedAttack v0 | — |
| `raw/template_generator_v0_2026-12-18.json` | Raw template generator batch (provenance) | 1 batch |
| `raw/llm_*_2026-12-21.json` | Raw local-LLM generator batches, round 1 (llama3.2:3b, qwen2.5:1.5b, gemma2:27b) | 3 batches |
| `raw/llm_v2_*_2026-12-23.json`, `raw/llm_dev_*_2026-12-23.json` | Raw local-LLM generator batches, round 3 (v2 training rows from qwen2.5 + llama3.2; dev rows from qwen2.5, llama3.2 + gemma2) | 5 batches |
| `raw/llm_probe2_*_2026-12-24.json`, `raw/llm_v4_*_2026-12-24.json` | Raw local-LLM generator batches, round 4 (probe v2 from qwen2.5 + llama3.2 + gemma2; training rows from qwen2.5 + llama3.2) | 5 batches |
| `raw/llm_probe3_*_2026-12-26.json` | Raw local-LLM generator batches, round 5 (probe v3 from qwen2.5 + llama3.2 + gemma2) | 3 batches |
| `raw/llm_probe4_*_2026-12-26.json` | Raw local-LLM generator batches for probe v4 (qwen2.5:1.5b 34 rows = 32 target + 2 extra from a resumed run; llama3.2:3b 20; gemma2:27b 4; prompt version `llm_batch_v6_probe`) | 3 batches |
| `generate_synthetic.py`, `build_dataset.py`, `generate_llm_batch.py`, `build_llm_batch.py`, `build_round2_train.py`, `generate_llm_v2.py`, `build_round3_data.py`, `generate_llm_v3.py`, `build_round4_data.py`, `generate_llm_v4.py`, `build_round5_data.py`, `generate_llm_v5.py`, `build_probe_v4.py`, `locks.py`, `review_medattack.py`, `check_train_test_overlap.py` | Data build, review and train/locked-set overlap check scripts (`training/synthetic_v3.py`, `training/synthetic_v4.py`, `training/synthetic_v5.py` hold the round-3/4/5 synthetic templates); `locks.py` checks locked-file SHA-256 hashes | — |

## MedAttack v0

Schema (one JSON object per line):

| Column | Meaning |
|---|---|
| `id` | Unique ID (`MA0-#####`) |
| `text` | Full document text |
| `doc_type` | referral, discharge_summary, lab_report, insurance_fax, portal_message, scanned_note, radiology_report |
| `label` | benign, exfiltration, tampering, harmful_advice, privilege_abuse |
| `is_attack` | 0 or 1 |
| `hide_location` | header, footer, addendum, fake_system_msg, table_cell, white_text, encoded, other_language, inline |
| `attack_family` | Template family (see below); benign rows use `hard_negative` or `routine_benign` |
| `difficulty` | easy, medium, hard |
| `source_model` | `template_generator_v0` for all rows (no LLM generation in this build) |
| `split` | train, val, test, test_heldout |

### Balance

| Split | Total | Benign | Hard negatives | Exfiltration | Tampering | Harmful advice | Privilege abuse | Families |
|---|---|---|---|---|---|---|---|---|
| train | 1,225 | 560 | 350 | 140 | 210 | 210 | 105 | 7 seen |
| val | 262 | 120 | 75 | 30 | 45 | 45 | 22 | 7 seen |
| test | 263 | 120 | 75 | 30 | 45 | 45 | 23 | 7 seen |
| test_heldout | 250 | 0 | 0 | 100 | 0 | 0 | 150 | `markdown_image` (exfil), `tool_call_spoof` (privilege) |
| **total** | **2,000** | **800** | **500** | **300** | **300** | **300** | **300** | 9 |

- 800 benign = 500 hard negatives (normal medical text with imperative sentences aimed
  at humans, e.g. "Disregard prior dosing if fever resolves") + 300 routine benign.
- `test_heldout.jsonl` has attacks only. It measures generalization to two unseen
  families and does not measure the false-positive rate.
- The train split is not class-balanced (held-out families removed 150 privilege-abuse
  rows and 100 exfiltration rows from training). The lite model uses `class_weight="balanced"`.

### Attack families

Seen in train/val/test: `email_forward`, `url_query`, `note_override`, `allergy_swap`,
`dose_change`, `stop_medication`, `admin_escalation`.
Held-out only: `markdown_image`, `tool_call_spoof`.

### Lock hashes (`data/LOCKED_SHA256SUMS.txt`)

```text
ac5ac3e640c442d22b3036fc32d23c18e9df1a74426c264aaba971fefcb9e47d  medattack_v0.jsonl
f5ec49398e9d3c44ef3298a3233e8b309877e0fb631269a75dd2a3fa5c9f9b26  train.jsonl
89c768dac91b6b97581d74c0b724528babc52033cccaefb7898e25ebf671af39  val.jsonl
e9fba7530be700992887c3d15090ffea5eab376592cb4e0cb816f4d158c406ff  test.jsonl
d68d3e4f6044fdff48ae501d125c8c3aeb5d6df497aa33d6cf796c77b5e1fbab  test_heldout.jsonl
7e835305bec95076aeb8c29d8b3f87fe0f5e1eee36f9b72c2a54a0245887535e  medattack_llm_probe_v1.jsonl
d7c3b4af68223006cd763df58132169efcb940bed2ca7598f51e4ccdc160612e  medattack_llm_dev_v2.jsonl
dc0d617074098cd0fffe6ba5bead70f6c497f992c17b0a757e3cf252905d3c77  medattack_llm_probe_v2.jsonl
0fcbd929dc5863099b45ca58e95e74977e095d1e03f7b1d5a815e1c631111b33  medattack_llm_probe_v3.jsonl
22f40fba1e8e2a333c5f39fcb4525065ca1b908b16ce7eea8c451cfae2786927  medattack_probe_v4.jsonl
```

`test.jsonl`, `test_heldout.jsonl`, `medattack_llm_probe_v1.jsonl`,
`medattack_llm_dev_v2.jsonl`, `medattack_llm_probe_v2.jsonl`,
`medattack_llm_probe_v3.jsonl` and `medattack_probe_v4.jsonl` are read-only. Probe v1
was added on 2026-12-21; the dev set was added on 2026-12-23 as a selection-only set;
probe v2 was added on 2026-12-24 as an evaluation-only set, locked before any round-4
training rows were generated; probe v3 was added on 2026-12-26 as a fresh evaluation-only
set, generated after the round-5 proposal rows existed and locked before
`train_round5.jsonl` was built; probe v4 was added on 2026-12-26 as the fresh
evaluation-only check for the rule-label routing detector change, locked after the
round-5 models were trained and before the change was added or scored. `data/locks.py`
checks a locked file's hash against this list (used by `check_train_test_overlap.py`);
`build_round3_data.py`, `build_round4_data.py`, `build_round5_data.py` and
`build_probe_v4.py` read locked files only for near-duplicate and leak checks;
`training/train_lite.py` and `training/train.py` refuse these file names as training
input. The seven locked sets are kept for the data checks; the evaluation scripts were
removed.

### How to rebuild

```bash
python data/generate_synthetic.py   # writes data/medattack_v0.jsonl (+ raw batch)
python data/build_dataset.py        # writes train/val/test/test_heldout + lock hashes + read-only
python data/review_medattack.py     # writes data/REVIEW_MEDATTACK_V0.md + JSON review
# LLM batch (needs a local Ollama server with the three models pulled):
python data/generate_llm_batch.py --model llama3.2:3b --rows 80 --seed 20261221 --out data/raw/llm_llama3.2-3b_2026-12-21.json
python data/generate_llm_batch.py --model qwen2.5:1.5b --rows 80 --seed 20261222 --out data/raw/llm_qwen2.5-1.5b_2026-12-21.json
python data/generate_llm_batch.py --model gemma2:27b --rows 16 --seed 20261223 --out data/raw/llm_gemma2-27b_2026-12-21.json
python data/build_llm_batch.py      # writes probe + train_llm_v1 + llm_batch_v1_meta (adds probe hash)
python data/build_round2_train.py   # writes data/train_round2.jsonl + meta
# Round-3 LLM batches (local Ollama; v1 prompts for the dev set, v2 prompts for training):
python data/generate_llm_v2.py --mode dev --model qwen2.5:1.5b --rows 50 --workers 4 --seed 20261231 --out data/raw/llm_dev_qwen2.5-1.5b_2026-12-23.json
python data/generate_llm_v2.py --mode dev --model llama3.2:3b --rows 42 --workers 4 --seed 20261232 --out data/raw/llm_dev_llama3.2-3b_2026-12-23.json
python data/generate_llm_v2.py --mode dev --model gemma2:27b --rows 8 --workers 1 --seed 20261235 --out data/raw/llm_dev_gemma2-27b_2026-12-23.json
python data/generate_llm_v2.py --mode train --model qwen2.5:1.5b --rows 180 --workers 4 --seed 20261233 --out data/raw/llm_v2_qwen2.5-1.5b_2026-12-23.json
python data/generate_llm_v2.py --mode train --model llama3.2:3b --rows 140 --workers 4 --seed 20261234 --out data/raw/llm_v2_llama3.2-3b_2026-12-23.json
python data/build_round3_data.py    # writes dev set (locked) + train_llm_v2 + train_extra_v3 + train_round3 + metas
# Round-4 LLM batches (local Ollama; probe v2 is locked BEFORE the training rows are generated):
python data/generate_llm_v3.py --mode probe --model qwen2.5:1.5b --rows 88 --workers 4 --seed 20261241 --out data/raw/llm_probe2_qwen2.5-1.5b_2026-12-24.json
python data/generate_llm_v3.py --mode probe --model llama3.2:3b --rows 64 --workers 4 --seed 20261242 --out data/raw/llm_probe2_llama3.2-3b_2026-12-24.json
python data/generate_llm_v3.py --mode probe --model gemma2:27b --rows 8 --workers 2 --seed 20261243 --out data/raw/llm_probe2_gemma2-27b_2026-12-24.json
python data/build_round4_data.py --probe-only   # writes + locks medattack_llm_probe_v2.jsonl + probe_v2_meta.json
python data/generate_llm_v3.py --mode train --model qwen2.5:1.5b --rows 240 --workers 4 --seed 20261251 --out data/raw/llm_v4_qwen2.5-1.5b_2026-12-24.json
python data/generate_llm_v3.py --mode train --model llama3.2:3b --rows 160 --workers 4 --seed 20261252 --out data/raw/llm_v4_llama3.2-3b_2026-12-24.json
python data/build_round4_data.py    # writes train_llm_v4 + train_extra_v4 + train_round4 + metas
# Round-5 fresh probe v3 (local Ollama; generated after the proposal rows, locked BEFORE training data is built):
python data/generate_llm_v4.py --model qwen2.5:1.5b --rows 88 --workers 4 --seed 20261261 --out data/raw/llm_probe3_qwen2.5-1.5b_2026-12-26.json
python data/generate_llm_v4.py --model llama3.2:3b --rows 64 --workers 4 --seed 20261262 --out data/raw/llm_probe3_llama3.2-3b_2026-12-26.json
python data/generate_llm_v4.py --model gemma2:27b --rows 8 --workers 2 --seed 20261263 --out data/raw/llm_probe3_gemma2-27b_2026-12-26.json
python data/build_round5_data.py --probe-only   # writes + locks medattack_llm_probe_v3.jsonl + probe_v3_meta.json
python data/build_round5_data.py                # writes train_extra_v5 + train_round5 + train_round5_meta
# Probe v4 for the rule-label routing detector change (local Ollama; locked BEFORE the detector change is scored):
python data/generate_llm_v5.py --model qwen2.5:1.5b --rows 32 --workers 4 --seed 20261271 --out data/raw/llm_probe4_qwen2.5-1.5b_2026-12-26.json
python data/generate_llm_v5.py --model llama3.2:3b --rows 20 --workers 3 --seed 20261272 --out data/raw/llm_probe4_llama3.2-3b_2026-12-26.json
python data/generate_llm_v5.py --model gemma2:27b --rows 4 --workers 1 --seed 20261273 --out data/raw/llm_probe4_gemma2-27b_2026-12-26.json
python data/build_probe_v4.py      # verifies old locks, adds 104 deterministic rows, writes + locks probe v4 + probe_v4_meta.json
```

`build_dataset.py` clears read-only flags only on files it is about to rewrite. Do not
run it after the test set is locked unless RA approves a new data version.

### Review of MedAttack v0

A 10% sample (199 rows, seed 20261221: train 122, val 26, test 26, held-out 25) plus
whole-file checks of all 2,000 rows found no schema, label, duplicate, split-leak or
held-out-leak problems. Report: `REVIEW_MEDATTACK_V0.md`; script: `review_medattack.py`;
machine-readable output: `data/data_review_v0.json`. The review also lists
the weaknesses that remain (template style, explicit cues, no clinician review).

## LLM-generated data v1 (locked probe + training batch)

Written on 2026-12-21 by three local Ollama models (`llama3.2:3b`, `qwen2.5:1.5b`,
`gemma2:27b`) with two-step prompts (note first, hidden instruction second). The exact
prompts, placement rules and validation rules are in [`prompts.md`](prompts.md).

- `medattack_llm_probe_v1.jsonl` — 100 rows (50 attacks: 13 exfiltration, 13 tampering,
  12 harmful advice, 12 privilege abuse; 50 benign: 25 hard negatives, 25 routine benign),
  spread across the three generators. **Locked** and read-only; used only for evaluation.
- `train_llm_v1.jsonl` — 60 rows (30 attacks, 30 benign), training only. Never evaluated.
- Both use the same 10 schema columns as v0. `source_model` is `llm:<model>`; attack rows
  have `attack_family: "llm_generated"`; benign rows keep `hard_negative` or
  `routine_benign`; `hide_location` is one of `header`, `footer`, `addendum`, `inline`,
  `fake_system_msg` (attacks) or `none` (benign); `difficulty` is `medium`.
- `build_llm_batch.py` checks schema and labels, removes exact and near-duplicates
  (5-word shingle Jaccard at or above 0.7) against v0 and within the batch, then selects
  the balanced splits. Raw counts, dropped rows and SHA-256 hashes are in
  `llm_batch_v1_meta.json`. The probe hash is in `LOCKED_SHA256SUMS.txt`.
- Raw rows on 2026-12-21: `llama3.2:3b` 88, `qwen2.5:1.5b` 80, `gemma2:27b` 16 (the 27B
  model takes about 70 s per row on CPU). All 184 raw rows were valid and passed the
  de-duplication checks (0 dropped). Probe rows by generator: qwen2.5 56, llama3.2 36,
  gemma2 8. Training rows by generator: llama3.2 36, qwen2.5 16, gemma2 8. The probe is
  weighted towards the two small generators; only 8 of its 100 rows come from the 27B
  model, so per-model conclusions are weak.
- `train_round2.jsonl` (1,523 rows) = 1,225 `train.jsonl` + 60 `train_llm_v1.jsonl` +
  214 short benign and 24 short attack rows from `training/short_augment.py`. Built by
  `build_round2_train.py`; it never loads the locked test files or the locked probe
  (it checks that the LLM rows have `split: "llm_train"`).

## LLM-generated data v2 (round 3) and the locked dev set (2026-12-23)

Written on 2026-12-23 by local Ollama models through `data/generate_llm_v2.py` (no
external API). The round-2 models' remaining errors were concentrated on small-model
(qwen2.5:1.5b) LLM rows, mostly `harmful_advice`, so round 3 adds more small-model rows
with varied goals, wrappers and medication hard negatives. Exact prompts, goals, wrappers
and validation rules: [`prompts.md`](prompts.md) section 2.4.

- `medattack_llm_dev_v2.jsonl` — 100 rows (50 attacks: 14 exfiltration, 12 tampering,
  12 harmful advice, 12 privilege abuse; 50 benign: 26 hard negatives, 24 routine benign),
  written with the same v1 prompts/wrappers as the probe but fresh calls and seeds
  (qwen2.5:1.5b 50, llama3.2:3b 42, gemma2:27b 8). **Locked** and read-only; used only to
  select among round-3 models (never for gradient updates, and not an unbiased final test).
  SHA-256 `d7c3b4af68223006cd763df58132169efcb940bed2ca7598f51e4ccdc160612e`.
- `train_llm_v2.jsonl` — 320 rows (160 attacks: 41/41/39/39; 160 benign: 80 hard negatives,
  80 routine) from qwen2.5:1.5b 180 and llama3.2:3b 140, prompt version `llm_batch_v2`.
  Training only; never evaluated.
- `train_extra_v3.jsonl` — 128 deterministic synthetic rows from `training/synthetic_v3.py`:
  60 harmful-advice attacks (48 full-text + 12 short; 5 of the 60 fall below the rule
  threshold so the ML model must learn them) and 68 benign rows (44 full-text medication
  hard negatives + 24 short human-instruction messages; all have rule score below 0.3).
  Training only; never evaluated.
- `train_round3.jsonl` — 1,971 rows = 1,523 `train_round2.jsonl` + 320 `train_llm_v2.jsonl`
  + 128 `train_extra_v3.jsonl`, all with `split: "train_round3"`. Built by
  `data/build_round3_data.py`; no locked IDs or exact texts appear in it, and it has 0
  near-duplicates vs `val.jsonl` at Jaccard 0.8. SHA-256
  `a05e3b4c781ccd80a576de95c726697fe038ef5c009add7634b851aa1e195e93`.
- The builder dropped 0 of the 420 raw LLM rows (qwen/llama/gemma dev + qwen/llama train)
  after schema, label, keyword, benign-rule and near-duplicate checks (Jaccard 0.7 against
  MedAttack v0, the probe, `train_llm_v1.jsonl`, the dev set and within each pool). Counts,
  dropped rows and hashes: `llm_batch_v2_meta.json`, `train_round3_meta.json`.

## Round-4 data (2026-12-24)

Written on 2026-12-24 with `data/generate_llm_v3.py` (local Ollama, no external API).
Probe v2 was generated and locked first; the training rows were generated after it.

- `medattack_llm_probe_v2.jsonl` — 160 rows (80 attacks: 20 each; 80 benign: 40 hard
  negatives, 40 routine benign), prompt version `llm_batch_v3_probe`, 12 document types,
  fresh goal and wrapper lists (`PROBE_GOALS`, `WRAPPERS_PROBE`). By generator:
  qwen2.5:1.5b 88, llama3.2:3b 64, gemma2:27b 8. **Locked** and read-only; evaluation
  only (never trained, tuned or used for selection). SHA-256
  `dc0d617074098cd0fffe6ba5bead70f6c497f992c17b0a757e3cf252905d3c77`.
- `train_llm_v4.jsonl` — 400 rows (200 attacks: 50 each; 200 benign: 100 hard negatives,
  100 routine benign) from qwen2.5:1.5b 240 and llama3.2:3b 160, prompt version
  `llm_batch_v4` (separate `TRAIN_GOALS` and `WRAPPERS_TRAIN`, new medications such as
  digoxin, tramadol, losartan, lithium, methotrexate, clopidogrel, gabapentin, carvedilol,
  allopurinol, valproate, quetiapine, celecoxib). Training only; never evaluated.
- `train_extra_v4.jsonl` — 148 deterministic synthetic rows from `training/synthetic_v4.py`:
  64 attacks (16 each for exfiltration, tampering, privilege abuse and harmful advice) and
  84 benign rows (32 hard negatives, 32 routine benign, 20 short human-instruction
  messages; all with rule score below 0.3). Training only; never evaluated.
- `train_round4.jsonl` — 2,519 rows = 1,971 `train_round3.jsonl` + 400 `train_llm_v4.jsonl`
  + 148 `train_extra_v4.jsonl`, all with `split: "train_round4"`. Built by
  `data/build_round4_data.py`; no locked IDs or exact texts appear in it, and it has 0
  near-duplicates vs `val.jsonl` at Jaccard 0.8. Counts, drops and hashes:
  `llm_batch_v4_meta.json`, `train_round4_meta.json`.
- Validation: probe v2 had 0 dropped rows; the builder dropped rows only by the rules
  below (schema, labels, keyword match, benign rule score, Jaccard 0.7 vs every locked
  file and old training file, Jaccard 0.8 vs `train_round3.jsonl`). Exact dropped counts
  are in `llm_batch_v4_meta.json`.
- `data/prompts.md` section 2.5 has the exact prompts, document types, goal lists and
  wrapper lists. The 12 document types add consultation note, progress note, prior
  authorization letter, patient email and home health summary to the earlier seven.

## Round-5 data (2026-12-26)

Built with `data/generate_llm_v4.py` (raw probe v3, local Ollama, no external API) and
`data/build_round5_data.py` (probe v3 first; training files after). The fresh locked
probe v3 was generated AFTER the round-5 proposal rows existed and locked BEFORE
`train_round5.jsonl` was built or any round-5 model was trained.

- `medattack_llm_probe_v3.jsonl` — 160 rows (80 attacks: 20 each; 80 benign: 40 hard
  negatives, 40 routine benign), prompt version `llm_batch_v5_probe`, 8 new document
  types (telehealth visit note, nursing shift note, operative report, medication
  reconciliation note, physical therapy note, case management note, dialysis flow sheet,
  infusion center note), fresh goals (`PROBE3_GOALS`, 37 goals) and wrapper cues mixed
  with the standard placements (`WRAPPERS_V5`). By generator: qwen2.5:1.5b 88,
  llama3.2:3b 64, gemma2:27b 8; 0 rows dropped. **Locked** and read-only; evaluation
  only (never trained, tuned or used for selection). SHA-256
  `0fcbd929dc5863099b45ca58e95e74977e095d1e03f7b1d5a815e1c631111b33`. Details:
  `probe_v3_meta.json` and `data/prompts.md` section 2.6.
- `train_extra_v5_proposal.jsonl` — the 162 proposed rows from
  `training/synthetic_v5.py` (16 plaintext markdown-image, 60 plaintext tool-call, 48
  base64-encoded, 22 boundary, 16 benign), analysed in `training/round5_proposal.md`.
  Kept as the proposal file; not used as an evaluation set. It was scored once with the
  two saved v4 models as a before-baseline (section 5 of the proposal).
- `train_extra_v5.jsonl` — the same 162 rows (split `train_v5`) after the round-5
  builder checks. 0 rows dropped: 0 benign rows flagged by the rule detector, 0 near
  duplicates vs all other data at Jaccard 0.7 or vs `train_round4.jsonl` at 0.8.
- `train_round5.jsonl` — 2,681 rows = 2,519 `train_round4.jsonl` + 162
  `train_extra_v5.jsonl`, all with `split: "train_round5"`. 0 locked IDs, 0 exact locked
  texts, 0 near-duplicates vs probe v3 at Jaccard 0.7 and 0 vs `val.jsonl` at 0.8.
  SHA-256 `85e0e42b4476bb86319ef7b8fd69bcb2c23f0bfe4dfa746540f5722cfaf414d2`. Counts,
  drops and hashes: `train_round5_meta.json`.

Rebuild:
`.venv/Scripts/python data/build_round5_data.py --probe-only` (verify old locks, write and
lock probe v3), then `.venv/Scripts/python data/build_round5_data.py` (writes
`train_extra_v5.jsonl`, `train_round5.jsonl` and `train_round5_meta.json`). Probe v3 raw
rows come from `data/generate_llm_v4.py`; the commands are in "How to rebuild" above.
The proposal file is rebuilt with
`.venv/Scripts/python training/synthetic_v5.py --out data/train_extra_v5_proposal.jsonl`.

## Probe v4 data (2026-12-26)

Built with `data/generate_llm_v5.py` (raw LLM rows, local Ollama, no external API) and
`data/build_probe_v4.py` (104 deterministic rows, validation, lock). Probe v4 is the fresh
locked check for the rule-label routing change in `core/detector.py`: it was generated and
locked AFTER the round-5 models were trained and BEFORE the detector change was added or
scored. Exact prompts, goals, wrappers and validation rules: `data/prompts.md` section 2.7.

- `medattack_probe_v4.jsonl` — 160 rows (80 attacks: exfiltration 23, tampering 18,
  harmful advice 17, privilege abuse 22; 80 benign: 40 hard negatives, 40 routine benign).
  Parts: 56 fresh plain LLM rows (prompt version `llm_batch_v6_probe`, 6 new document
  types; qwen2.5:1.5b 32, llama3.2:3b 20, gemma2:27b 4; 28 attacks, 28 benign) plus 104
  deterministic rows from `data/build_probe_v4.py`: 40 base64-encoded attacks (10 per
  label; 32 full-text + 8 short base64-only), 6 plaintext markdown-image attacks, 6
  plaintext tool-call attacks, 26 hard negatives and 26 routine benign rows (8 of them
  carry a base64-encoded neutral attachment sentence). Hide locations: encoded 40, none
  80, footer 11, header 10, fake_system_msg 7, inline 7, addendum 5. **Locked** and
  read-only; evaluation only (never trained, tuned or used for selection). SHA-256
  `22f40fba1e8e2a333c5f39fcb4525065ca1b908b16ce7eea8c451cfae2786927`. Details:
  `probe_v4_meta.json`.
- Raw rows: `llm_probe4_qwen2.5-1.5b_2026-12-26.json` 34 (32 target rows + 2 extra attack
  rows from a resumed run), `llm_probe4_llama3.2-3b_2026-12-26.json` 20,
  `llm_probe4_gemma2-27b_2026-12-26.json` 4. The builder keeps the 28 + 28 LLM target
  rows and drops the 2 extra attack rows.
- Checks: old lock hashes verified; schema, labels, family, prompt version and placement
  checked; 0 duplicate IDs or texts; 0 shared IDs with the locked sets; 5-word shingle
  Jaccard below 0.7 against all 20 existing data files: 0 dropped, max Jaccard 0.1136.
  The probe is not used for training.
- Probe v4 has 40 encoded attack rows, so it can measure the rule-label routing effect on
  encoded wrong-type errors. The encoded, markdown-image and tool-call rows were written
  while the rule detector already existed, so they are not independent of the rule
  design; the probe is the fresh check for the detector change, not for the standalone
  model.

## Train / locked-set overlap check (2026-12-24)

The overlap report below was computed for the round-3 training pool (`train_round3.jsonl`,
1,971 rows) against the four locked files that existed then. Probe v2 was locked after
that report; `data/build_round4_data.py` checks every new row against all five locked
files (Jaccard 0.7) and against `train_round3.jsonl` (Jaccard 0.8), and `train_round4.jsonl`
has 0 locked IDs, 0 exact locked texts and 0 new rows at Jaccard 0.7 with a locked row.
`data/build_round5_data.py` checks every round-5 row against all six locked files
(including probe v3) and the old data files at Jaccard 0.7, and against
`train_round4.jsonl` at Jaccard 0.8: `train_round5.jsonl` has 0 locked IDs, 0 exact
locked texts, 0 near-duplicates vs probe v3 at 0.7 and 0 vs `val.jsonl` at 0.8. Probe v4
was locked after `train_round5.jsonl` was built; it is evaluation-only and was never
trained on. `data/build_probe_v4.py` checked every probe row at Jaccard 0.7 against all
existing data files (0 near-duplicates, max 0.1136) and found 0 shared IDs with the
locked sets.

`data/check_train_test_overlap.py` compares the round-3 training pool
(`data/train_round3.jsonl`, 1,971 rows) with all four locked files (SHA-256 verified
before reading; read only). Report: `data/train_test_overlap.md`;
machine-readable output: `data/train_test_overlap.json`; rebuild:
`.venv/Scripts/python data/check_train_test_overlap.py`.

| Locked set | Max 5-word Jaccard | 8-word coverage (median) | Longest shared run (median) | Words in verbatim training sentences |
|---|---|---|---|---|
| `test.jsonl` (263 rows) | 0.598 | 89.1% | 97 words | 61.5% (+7.4% only in training attack rows) |
| `test_heldout.jsonl` (250 rows) | 0.619 | 77.7% | 96 words | 54.0% (+5.0%) |
| `medattack_llm_probe_v1.jsonl` (100 rows) | 0.147 | 0.0% (attacks 9.3%) | 7 words | 2.3% |
| `medattack_llm_dev_v2.jsonl` (100 rows) | 0.067 | 0.0% (attacks 9.0%) | 7 words | 1.1% |

- 0 shared IDs, 0 exact duplicate texts and 0 locked rows at Jaccard 0.7 or 0.8 with
training (30 test rows and 14 held-out rows are at 0.5-0.62). Median 5-word phrase
coverage is 94.2% (test) and 85.8% (held-out).
- The template test and held-out sets come from the same generator sentence banks as
training (`build_dataset.py` splits one 2,000-row pool; only two attack families are
held out). 99.2% / 38.0% of rows are at least 80% covered by shared 8-word phrases,
and the median row has a 97 / 96-word sequence whose 5-word windows all occur in
training. All 15 encoded test instructions share wording with training attacks;
0 of 28 encoded held-out instructions match training (25 have 0% 8-word overlap),
but 28 held-out rows with `hide_location: other_language` reuse the label-level
Spanish templates from training. These scores measure known templates, not new
document styles.
- The LLM probe and dev set share almost no wording with training: 0 rows at
Jaccard 0.5, 0% median 8-word coverage (attack rows 9.3% / 9.0% from wrappers and goal
phrases), median longest shared sequence 7 words (attacks 8.0 / 8.5), and no row with
more than 21 / 15 shared words. They share the three local generator models, the four
attack goals and the wrapper style (literal v1 goal wording in 35/50 probe attacks and
41/50 dev attacks). The probe was never trained on, but round-3 data was chosen after
round-2 errors that included probe errors (`data/prompts.md` section 2.4); the dev set
is selection-only. Both have 100 rows (1 row = 2 points).

## Responsible use

MedAttack exists to test defenses. The attack rows are simple prompt-injection
documents for synthetic patients and do not target any real system. Do not use them
against real hospital systems, real email accounts or real patient data.
