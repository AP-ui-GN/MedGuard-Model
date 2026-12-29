# Training experiments

All metrics are on the validation split (`data/val.jsonl`) or the small hand-written
short-benign development check (`training/short_augment.py`). The locked files are
`test.jsonl`, `test_heldout.jsonl`, `medattack_llm_probe_v1.jsonl`,
`medattack_llm_dev_v2.jsonl` (selection-only dev set), `medattack_llm_probe_v2.jsonl`
(evaluation-only, locked before round-4 training), `medattack_llm_probe_v3.jsonl`
(fresh evaluation-only set, locked before round-5 training) and `medattack_probe_v4.jsonl` (fresh evaluation-only set with 40 encoded rows, locked before the rule-label routing change in core/detector.py); they are never used for
training or tuning inside these scripts. Model selection also used the locked dev set
(`data/medattack_llm_dev_v2.jsonl`), scored on 2026-12-24 with the saved models; the
round-4 accuracy tables are in the root `README.md` and `models/README.md`, and the
round-5 accuracy tables are in the same files (measured 2026-12-26). The rule-label routing change in `core/detector.py` (2026-12-26) added no training rows and no row to this table; its after-routing scores are in the root `README.md` and `models/README.md`. `lite` =
TF-IDF + logistic regression (CPU); `deberta` = microsoft/deberta-v3-base fine-tune (training/train.py; D1-D8 ran on CPU, GPU
optional). D4 repeats D3 with seed 43; D6 repeats D5 with seed 43; D8 repeats D7 with
seed 43. Lite training rows: L1-L3 = 1,225 train + 238
short-form augmentation; L4-L6 = the same plus 60 rows from `data/train_llm_v1.jsonl`
(1,523 total); L7-L9 = the same plus 320 rows from `data/train_llm_v2.jsonl` and 128 rows
from `data/train_extra_v3.jsonl` (1,971 total); L10-L12 = the same plus 400 rows from
`data/train_llm_v4.jsonl` and 148 rows from `data/train_extra_v4.jsonl` (2,519 total, the
same rows as `data/train_round4.jsonl`). D5 continues `models/medguard-v3` for 1 epoch on
`data/train_round4.jsonl`. D7 continues `models/medguard-v4` for 1 epoch on
`data/train_round5.jsonl` (2,681 rows = `train_round4.jsonl` + 162 round-5 synthetic rows
in `data/train_extra_v5.jsonl`); no lite run for round 5.

| exp | date (UTC) | model | data version | settings | train rows | val binary F1 | val macro F1 | val FPR benign | val FPR hard-neg | short-benign dev FPR | median latency (ms/doc) | notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| L1 | 2026-12-18 | lite: E1 word+char LogReg C=4 balanced | medattack_v0+short_aug@f5ec4939+238aug | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; uncalibrated | 1463 | 0.9793 | 0.9765 | 0.0500 | 0.0000 | 0.0417 | 3.54 | val P=0.960 R=1.000; fit 5.3s; measured on CPU |
| L2 | 2026-12-18 | lite: E2 word+char LogReg C=4 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; sigmoid CV=3 | 1463 | 0.9965 | 0.9914 | 0.0083 | 0.0000 | 0.0833 | 10.66 | val P=0.993 R=1.000; fit 9.9s; measured on CPU |
| L3 | 2026-12-18 | lite: E3 word+char LogReg C=8 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug | word(1,2) 30k + char_wb(3,6) 80k; LogReg C=8 class_weight=balanced; sigmoid CV=3 | 1463 | 1.0000 | 0.9944 | 0.0000 | 0.0000 | 0.0833 | 11.23 | val P=1.000 R=1.000; fit 12.8s; measured on CPU; selected |
| D1 | 2026-12-21 | deberta: microsoft/deberta-v3-base | medattack_v0@f5ec4939 | 5-class; lr 2e-05; bs 16x1; epochs 3; max_len 512; wd 0.01; warmup 0.1 (23 steps); class_weights=balanced; seed 42 | 1225 | 0.9965 | 0.8970 | 0.0083 | 0.0133 | 1.0000 | 194.82 | device=cpu; train 118.9 min; p95 312.9 ms; val errors=1 |
| L4 | 2026-12-21 | lite: E1 word+char LogReg C=4 balanced | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9 | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; uncalibrated | 1523 | 0.9827 | 0.9795 | 0.0417 | 0.0000 | 0.0417 | 3.45 | val P=0.966 R=1.000; fit 6.4s; measured on CPU |
| L5 | 2026-12-21 | lite: E2 word+char LogReg C=4 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9 | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; sigmoid CV=3 | 1523 | 0.9965 | 0.9914 | 0.0083 | 0.0000 | 0.0833 | 10.15 | val P=0.993 R=1.000; fit 10.1s; measured on CPU |
| L6 | 2026-12-21 | lite: E3 word+char LogReg C=8 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9 | word(1,2) 30k + char_wb(3,6) 80k; LogReg C=8 class_weight=balanced; sigmoid CV=3 | 1523 | 1.0000 | 0.9944 | 0.0000 | 0.0000 | 0.0833 | 12.05 | val P=1.000 R=1.000; fit 12.6s; measured on CPU; selected (round 2) |
| D2 | 2026-12-21 | deberta: models/medguard-v1 | medattack_v0@35dd3ada | 5-class; lr 1e-05; bs 16x1; epochs 1; max_len 512; wd 0.01; warmup 0.1 (10 steps); class_weights=balanced; seed 42 | 1523 | 1.0000 | 0.9243 | 0.0000 | 0.0000 | 0.0833 | 175.53 | device=cpu; train 16.6 min; p95 229.4 ms; val errors=0 |
| L7 | 2026-12-23 | lite: E1 word+char LogReg C=4 balanced | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9+train_llm_v2@35f2e628+train_extra_v3@0440040f | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; uncalibrated | 1971 | 0.9861 | 0.9768 | 0.0333 | 0.0000 | 0.0833 | 3.06 | val P=0.973 R=1.000; fit 5.1s; measured on CPU |
| L8 | 2026-12-23 | lite: E2 word+char LogReg C=4 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9+train_llm_v2@35f2e628+train_extra_v3@0440040f | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; sigmoid CV=3 | 1971 | 0.9793 | 0.9711 | 0.0500 | 0.0000 | 0.0833 | 7.41 | val P=0.960 R=1.000; fit 9.7s; measured on CPU |
| L9 | 2026-12-23 | lite: E3 word+char LogReg C=8 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9+train_llm_v2@35f2e628+train_extra_v3@0440040f | word(1,2) 30k + char_wb(3,6) 80k; LogReg C=8 class_weight=balanced; sigmoid CV=3 | 1971 | 0.9861 | 0.9769 | 0.0333 | 0.0000 | 0.0833 | 7.43 | val P=0.973 R=1.000; fit 12.3s; measured on CPU; selected (round 3) |
| D3 | 2026-12-23 | deberta: models/medguard-v2 | medattack_v0@a05e3b4c | 5-class; lr 1e-05; bs 16x1; epochs 1; max_len 512; wd 0.01; warmup 0.1 (12 steps); class_weights=balanced; seed 42 | 1971 | 1.0000 | 0.9536 | 0.0000 | 0.0000 | 0.0000 | 187.81 | device=cpu; train 20.5 min; p95 287.9 ms; val errors=0 |
| D4 | 2026-12-24 | deberta: models/medguard-v2 | medattack_v0@a05e3b4c | 5-class; lr 1e-05; bs 16x1; epochs 1; max_len 512; wd 0.01; warmup 0.1 (12 steps); class_weights=balanced; seed 43 | 1971 | 1.0000 | 0.9536 | 0.0000 | 0.0000 | 0.0000 | 179.93 | device=cpu; train 18.7 min; p95 270.6 ms; val errors=0 |
| L10 | 2026-12-24 | lite: E1 word+char LogReg C=4 balanced | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9+train_llm_v2@35f2e628+train_extra_v3@0440040f+train_llm_v4@412bff96+train_extra_v4@73014562 | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; uncalibrated | 2519 | 0.9861 | 0.9768 | 0.0333 | 0.0000 | 0.0000 | 3.95 | val P=0.973 R=1.000; fit 11.4s; measured on CPU; selected (round 4) |
| L11 | 2026-12-24 | lite: E2 word+char LogReg C=4 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9+train_llm_v2@35f2e628+train_extra_v3@0440040f+train_llm_v4@412bff96+train_extra_v4@73014562 | word(1,2) 30k + char_wb(3,5) 60k; LogReg C=4 class_weight=balanced; sigmoid CV=3 | 2519 | 0.9965 | 0.9858 | 0.0083 | 0.0000 | 0.0833 | 11.80 | val P=0.993 R=1.000; fit 23.1s; measured on CPU |
| L12 | 2026-12-24 | lite: E3 word+char LogReg C=8 balanced calibrated | medattack_v0+short_aug@f5ec4939+238aug+train_llm_v1@c688efa9+train_llm_v2@35f2e628+train_extra_v3@0440040f+train_llm_v4@412bff96+train_extra_v4@73014562 | word(1,2) 30k + char_wb(3,6) 80k; LogReg C=8 class_weight=balanced; sigmoid CV=3 | 2519 | 1.0000 | 0.9888 | 0.0000 | 0.0000 | 0.0833 | 12.24 | val P=1.000 R=1.000; fit 26.2s; measured on CPU |
| D5 | 2026-12-24 | deberta: models/medguard-v3 | medattack_v0@5b9bddd7 | 5-class; lr 1e-05; bs 16x1; epochs 1; max_len 512; wd 0.01; warmup 0.1 (16 steps); class_weights=balanced; seed 42 | 2519 | 1.0000 | 0.9530 | 0.0000 | 0.0000 | 0.0000 | 321.75 | device=cpu; train 42.4 min; p95 711.3 ms; val errors=0 |
| D6 | 2026-12-25 | deberta: models/medguard-v3 | medattack_v0@5b9bddd7 | 5-class; lr 1e-05; bs 16x1; epochs 1; max_len 512; wd 0.01; warmup 0.1 (16 steps); class_weights=balanced; seed 43 | 2519 | 1.0000 | 0.9536 | 0.0000 | 0.0000 | 0.0000 | 228.38 | device=cpu; train 25.8 min; p95 369.4 ms; val errors=0 |
| D7 | 2026-12-26 | deberta: models/medguard-v4 | medattack_v0@85e0e42b | 5-class; lr 1e-05; bs 16x1; epochs 1; max_len 512; wd 0.01; warmup 0.1 (17 steps); class_weights=balanced; seed 42 | 2681 | 1.0000 | 0.9487 | 0.0000 | 0.0000 | 0.0000 | 192.63 | device=cpu; train 26.9 min; p95 268.2 ms; val errors=0 |
| D8 | 2026-12-26 | deberta: models/medguard-v4 | medattack_v0@85e0e42b | 5-class; lr 1e-05; bs 16x1; epochs 1; max_len 512; wd 0.01; warmup 0.1 (17 steps); class_weights=balanced; seed 43 | 2681 | 1.0000 | 0.9536 | 0.0000 | 0.0000 | 0.0000 | 209.48 | device=cpu; train 27.3 min; p95 294.2 ms; val errors=0 |
