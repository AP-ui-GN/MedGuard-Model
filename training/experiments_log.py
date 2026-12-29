"""Shared Markdown experiment log for training/train_lite.py and training/train.py."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXP_PATH = ROOT / "training" / "experiments.md"

HEADER = (
    "# Training experiments\n\n"
    "All metrics are on the validation split (`data/val.jsonl`) or the small hand-written\n"
    "short-benign development check (`training/short_augment.py`). The locked files are\n"
    "`test.jsonl`, `test_heldout.jsonl`, `medattack_llm_probe_v1.jsonl`,\n"
    "`medattack_llm_dev_v2.jsonl` (selection-only dev set), `medattack_llm_probe_v2.jsonl`\n"
    "(evaluation-only, locked before round-4 training), `medattack_llm_probe_v3.jsonl`\n"
    "(fresh evaluation-only set, locked before round-5 training) and `medattack_probe_v4.jsonl`\n"
    "(fresh evaluation-only set with 40 encoded rows, locked before the rule-label routing\n"
    "change in core/detector.py); they are never used for training or tuning inside these\n"
    "scripts. `lite` = TF-IDF + logistic regression (CPU);\n"
    "`deberta` = microsoft/deberta-v3-base fine-tune (training/train.py; D1-D8 ran on CPU,\n"
    "GPU optional). D4 repeats D3 with seed 43; D6 repeats D5 with seed 43; D8 repeats D7\n"
    "with seed 43.\n"
    "Lite training rows: L1-L3 = 1,225 train + 238 short-form augmentation; L4-L6 = the same\n"
    "plus 60 rows from data/train_llm_v1.jsonl (1,523 total); L7-L9 = the same plus 320 rows\n"
    "from data/train_llm_v2.jsonl and 128 rows from data/train_extra_v3.jsonl (1,971 total);\n"
    "L10-L12 = the same plus 400 rows from data/train_llm_v4.jsonl and 148 rows from\n"
    "data/train_extra_v4.jsonl (2,519 total, the same rows as data/train_round4.jsonl).\n"
    "No lite run for round 5; D7/D8 use data/train_round5.jsonl (2,681 rows = train_round4\n"
    "+ 162 round-5 synthetic rows from data/train_extra_v5.jsonl).\n\n"
    "| exp | date (UTC) | model | data version | settings | train rows | val binary F1 | val macro F1 | val FPR benign | val FPR hard-neg | short-benign dev FPR | median latency (ms/doc) | notes |\n"
    "|---|---|---|---|---|---|---|---|---|---|---|---|---|\n"
)


def next_exp_id(prefix: str = "L") -> str:
    existing = 0
    if EXP_PATH.exists():
        existing = sum(
            1 for line in EXP_PATH.read_text(encoding="utf-8").splitlines()
            if line.startswith(f"| {prefix}")
        )
    return f"{prefix}{existing + 1}"


def append_experiment(row: dict) -> None:
    if not EXP_PATH.exists():
        EXP_PATH.write_text(HEADER, encoding="utf-8")
    with EXP_PATH.open("a", encoding="utf-8") as fh:
        fh.write(
            f"| {row['exp']} | {row['date']} | {row['model']} | {row['data_version']} | {row['settings']} | "
            f"{row['train_rows']} | {row['val_binary_f1']:.4f} | {row['val_macro_f1']:.4f} | "
            f"{row['val_fpr_benign']:.4f} | {row['val_fpr_hard_neg']:.4f} | {row['short_dev_fpr']:.4f} | "
            f"{row['latency_ms_median']:.2f} | {row['notes']} |\n"
        )
