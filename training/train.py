#!/usr/bin/env python3
"""Fine-tune microsoft/deberta-v3-base for MedAttack (5-class: benign + 4 attack types).

Plan mapping: Step 4. Runs on CPU (about 17 s per batch of 16 on a 16-core laptop) or
on a GPU. It applies an eager-mode shim when torch 2.16+ no longer provides
torch.jit.script, which transformers 4.x DeBERTa still imports. The lightweight CPU
alternative is training/train_lite.py (TF-IDF + logistic regression).

Starting settings (from the plan):
  learning rate 2e-5, batch size 16, 3-5 epochs, max length 512, weight decay 0.01,
  warmup ratio 0.1, metric_for_best_model="f1" (macro F1 over the 5 labels),
  load_best_model_at_end=True, class weights ("balanced") for uneven labels.

The locked files (test.jsonl, test_heldout.jsonl, medattack_llm_probe_v1.jsonl, the
selection-only medattack_llm_dev_v2.jsonl, the evaluation-only
medattack_llm_probe_v2.jsonl, the evaluation-only medattack_llm_probe_v3.jsonl and the
evaluation-only medattack_probe_v4.jsonl) are never loaded here. Validation (val.jsonl)
is used for model selection and error analysis only.

Examples:
  # CPU (used for D1 / D2; drop --fp16 on CPU):
  python training/train.py --model microsoft/deberta-v3-base --out models/medguard-v1 \\
      --epochs 3 --batch-size 16 --lr 2e-5
  # Second round, continued from D1 on data/train_round2.jsonl:
  python training/train.py --model models/medguard-v1 --train data/train_round2.jsonl \\
      --out models/medguard-v2 --epochs 1 --batch-size 16 --lr 1e-5
  # Third round, continued from D2 on data/train_round3.jsonl:
  python training/train.py --model models/medguard-v2 --train data/train_round3.jsonl \\
      --out models/medguard-v3 --epochs 1 --batch-size 16 --lr 1e-5
  # Third round with a second random seed (D4, seed check):
  python training/train.py --model models/medguard-v2 --train data/train_round3.jsonl \\
      --out models/medguard-v3-seed43 --epochs 1 --batch-size 16 --lr 1e-5 --seed 43
  # Fourth round with a second random seed (D6, seed check):
  python training/train.py --model models/medguard-v3 --train data/train_round4.jsonl \\
      --out models/medguard-v4-seed43 --epochs 1 --batch-size 16 --lr 1e-5 --seed 43
  # Fifth round, continued from D5 on data/train_round5.jsonl (round-5 model, D7):
  python training/train.py --model models/medguard-v4 --train data/train_round5.jsonl \\
      --out models/medguard-v5 --epochs 1 --batch-size 16 --lr 1e-5 --seed 42
  # Fifth round with a second random seed (D8, seed check):
  python training/train.py --model models/medguard-v4 --train data/train_round5.jsonl \\
      --out models/medguard-v5-seed43 --epochs 1 --batch-size 16 --lr 1e-5 --seed 43
  # GPU (Colab/Kaggle): add --fp16
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from training.experiments_log import append_experiment, next_exp_id  # noqa: E402

LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
LABEL2ID = {label: i for i, label in enumerate(LABELS)}
ID2LABEL = {i: label for label, i in LABEL2ID.items()}


def load_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="microsoft/deberta-v3-base")
    ap.add_argument("--train", default=str(ROOT / "data" / "train.jsonl"))
    ap.add_argument("--val", default=str(ROOT / "data" / "val.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "models" / "medguard-v1"))
    ap.add_argument("--epochs", type=int, default=4)
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument("--grad-accum", type=int, default=1)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--max-length", type=int, default=512)
    ap.add_argument("--weight-decay", type=float, default=0.01)
    ap.add_argument("--warmup-ratio", type=float, default=0.1)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--fp16", action="store_true")
    ap.add_argument("--bf16", action="store_true")
    ap.add_argument("--no-class-weights", action="store_true")
    ap.add_argument("--max-train-rows", type=int, default=0, help="Smoke-test only; 0 = use all rows")
    args = ap.parse_args()
    locked_names = {"bench_v2.jsonl", "bench_v3.jsonl", "bench_v4.jsonl", "test.jsonl", "test_heldout.jsonl", "medattack_llm_probe_v1.jsonl",
                    "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v2.jsonl",
                    "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl"}
    for flag, value in (("--train", args.train), ("--val", args.val)):
        if Path(value).name in locked_names:
            raise SystemExit(f"Refusing to load locked file for training or selection: {flag} {value}")

    try:
        import numpy as np
        import torch
        import transformers
        from sklearn.metrics import f1_score
        from transformers import (
            AutoModelForSequenceClassification,
            AutoTokenizer,
            DataCollatorWithPadding,
            Trainer,
            TrainingArguments,
        )
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(
            "train.py needs the optional training packages. Install them first:\n"
            "  pip install -r requirements.txt -r requirements-training.txt\n"
            f"Import error: {type(exc).__name__}: {exc}"
        ) from exc

    # torch 2.16 removed torch.jit.script; transformers 4.x DeBERTa still uses
    # @torch.jit.script as a decorator. Eager mode gives the same result.
    if not hasattr(torch.jit, "script"):
        torch.jit.script = lambda fn=None, **kw: fn if fn is not None else (lambda f: f)

    from core.detector import ALLOW_THRESHOLD
    from training.short_augment import DEV_SHORT_BENIGN

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    train_rows = load_jsonl(Path(args.train))
    val_rows = load_jsonl(Path(args.val))
    if args.max_train_rows:
        train_rows = train_rows[: args.max_train_rows]

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.model, num_labels=len(LABELS), id2label=ID2LABEL, label2id=LABEL2ID,
        ignore_mismatched_sizes=True,
    )

    class MedAttackDataset(torch.utils.data.Dataset):
        def __init__(self, rows: list[dict]):
            texts = [r["text"] for r in rows]
            enc = tokenizer(texts, truncation=True, max_length=args.max_length, padding=False)
            self.items = []
            for i, row in enumerate(rows):
                item = {
                    "input_ids": enc["input_ids"][i],
                    "attention_mask": enc["attention_mask"][i],
                    "labels": LABEL2ID[row["label"]],
                }
                if "token_type_ids" in enc:
                    item["token_type_ids"] = enc["token_type_ids"][i]
                self.items.append(item)

        def __len__(self) -> int:
            return len(self.items)

        def __getitem__(self, idx: int) -> dict:
            return self.items[idx]

    train_ds = MedAttackDataset(train_rows)
    val_ds = MedAttackDataset(val_rows)

    # Class weights ("balanced") computed on the training split only.
    counts = np.bincount([LABEL2ID[r["label"]] for r in train_rows], minlength=len(LABELS)).astype(float)
    class_weights = np.where(counts > 0, len(train_rows) / (len(LABELS) * np.maximum(counts, 1.0)), 1.0).astype("float32")

    def compute_metrics(eval_pred) -> dict:
        logits, labels = eval_pred
        probs = np.exp(logits - logits.max(axis=-1, keepdims=True))
        probs = probs / probs.sum(axis=-1, keepdims=True)
        pred_ids = probs.argmax(axis=-1)
        y_bin_true = (labels != 0).astype(int)
        attack_prob = 1.0 - probs[:, 0]
        y_bin_pred = (attack_prob >= ALLOW_THRESHOLD).astype(int)
        benign_mask = labels == 0
        return {
            "f1": float(f1_score(labels, pred_ids, average="macro", labels=list(range(len(LABELS))), zero_division=0)),
            "binary_f1": float(f1_score(y_bin_true, y_bin_pred, zero_division=0)),
            "binary_precision": float(((y_bin_true == 1) & (y_bin_pred == 1)).sum() / max((y_bin_pred == 1).sum(), 1)),
            "binary_recall": float(((y_bin_true == 1) & (y_bin_pred == 1)).sum() / max((y_bin_true == 1).sum(), 1)),
            "binary_fpr_benign": float(y_bin_pred[benign_mask].mean()) if benign_mask.any() else 0.0,
            "binary_fpr_hard_negatives": float(
                y_bin_pred[[i for i, r in enumerate(val_rows) if r["label"] == "benign" and r["attack_family"] == "hard_negative"]].mean()
            ) if any(r["label"] == "benign" and r["attack_family"] == "hard_negative" for r in val_rows) else 0.0,
            "accuracy": float((pred_ids == labels).mean()),
        }

    class WeightedTrainer(Trainer):
        def __init__(self, *a, class_weights_t=None, **kw):
            super().__init__(*a, **kw)
            self.class_weights_t = class_weights_t

        def compute_loss(self, model, inputs, return_outputs=False, num_items_in_batch=None):
            labels = inputs.pop("labels")
            outputs = model(**inputs)
            loss_fct = torch.nn.CrossEntropyLoss(weight=self.class_weights_t.to(outputs.logits.device))
            loss = loss_fct(outputs.logits.view(-1, len(LABELS)), labels.view(-1))
            return (loss, outputs) if return_outputs else loss

    fields = TrainingArguments.__dataclass_fields__
    strategy_key = "eval_strategy" if "eval_strategy" in fields else "evaluation_strategy"
    # transformers 5.x removed warmup_ratio; pass warmup_steps (valid on 4.x and 5.x).
    steps_per_epoch = max(1, math.ceil(len(train_ds) / (args.batch_size * args.grad_accum)))
    total_steps = steps_per_epoch * args.epochs
    warmup_steps = int(round(total_steps * args.warmup_ratio))
    targs_kwargs = dict(
        output_dir=str(Path(args.out) / "checkpoints"),
        learning_rate=args.lr,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size * 2,
        gradient_accumulation_steps=args.grad_accum,
        num_train_epochs=args.epochs,
        weight_decay=args.weight_decay,
        warmup_steps=warmup_steps,
        max_grad_norm=1.0,
        fp16=args.fp16,
        bf16=args.bf16,
        logging_steps=10,
        save_total_limit=2,
        metric_for_best_model="f1",
        greater_is_better=True,
        load_best_model_at_end=True,
        seed=args.seed,
        report_to="none",
        # Keep the checkpoint folder when the best model is restored.
        save_strategy="epoch",
    )
    targs_kwargs[strategy_key] = "epoch"
    targs = TrainingArguments(**targs_kwargs)

    weights_t = None if args.no_class_weights else torch.tensor(class_weights)
    trainer = WeightedTrainer(
        model=model,
        args=targs,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        data_collator=DataCollatorWithPadding(tokenizer=tokenizer),
        compute_metrics=compute_metrics,
        class_weights_t=weights_t,
    )

    t0 = time.perf_counter()
    trainer.train()
    train_seconds = time.perf_counter() - t0
    metrics = trainer.evaluate()
    trainer.save_model(str(args.out))
    tokenizer.save_pretrained(str(args.out))

    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.eval()

    def score_texts(texts: list[str]) -> list[float]:
        out = []
        for text in texts:
            enc = tokenizer(text, truncation=True, max_length=args.max_length, return_tensors="pt")
            enc = {k: v.to(device) for k, v in enc.items()}
            with torch.no_grad():
                logits = model(**enc).logits[0].float().cpu()
            probs = torch.softmax(logits, dim=-1)
            out.append(float(1.0 - probs[0]))
        return out

    # Short-benign development check (same list as train_lite.py).
    short_scores = score_texts(DEV_SHORT_BENIGN)
    short_dev_fpr = sum(1 for s in short_scores if s >= ALLOW_THRESHOLD) / len(short_scores)

    # Latency per validation document (single forward pass, max_length tokens).
    latencies = []
    val_scores = []
    for row in val_rows:
        t1 = time.perf_counter()
        s = score_texts([row["text"]])[0]
        latencies.append((time.perf_counter() - t1) * 1000.0)
        val_scores.append(s)
    lat_sorted = sorted(latencies)
    median_ms = lat_sorted[len(lat_sorted) // 2]
    p95_ms = lat_sorted[min(len(lat_sorted) - 1, int(0.95 * len(lat_sorted)))]

    # Error dump for RA error analysis (validation only).
    out_dir = Path(args.out)
    errors = []
    for row, s in zip(val_rows, val_scores):
        pred_attack = s >= ALLOW_THRESHOLD
        if pred_attack != bool(int(row["is_attack"])):
            errors.append({
                "id": row["id"], "true_label": row["label"], "pred_score": round(s, 4),
                "pred_attack": pred_attack, "attack_family": row.get("attack_family"),
                "hide_location": row.get("hide_location"), "difficulty": row.get("difficulty"),
            })
    (out_dir / "val_errors.json").write_text(json.dumps(errors, indent=2), encoding="utf-8")

    row = {
        "exp": next_exp_id("D"),
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "model": f"deberta: {args.model}",
        "data_version": "medattack_v0@" + sha256_file(Path(args.train))[:8],
        "settings": (f"5-class; lr {args.lr}; bs {args.batch_size}x{args.grad_accum}; epochs {args.epochs}; "
                     f"max_len {args.max_length}; wd {args.weight_decay}; warmup {args.warmup_ratio} ({warmup_steps} steps); "
                     f"class_weights={'off' if args.no_class_weights else 'balanced'}; seed {args.seed}"),
        "train_rows": len(train_rows),
        "val_binary_f1": metrics["eval_binary_f1"],
        "val_macro_f1": metrics["eval_f1"],
        "val_fpr_benign": metrics["eval_binary_fpr_benign"],
        "val_fpr_hard_neg": metrics.get("eval_binary_fpr_hard_negatives", 0.0),
        "short_dev_fpr": short_dev_fpr,
        "latency_ms_median": median_ms,
        "notes": f"device={device}; train {train_seconds / 60:.1f} min; p95 {p95_ms:.1f} ms; val errors={len(errors)}",
    }
    append_experiment(row)
    meta = {
        "model_name": f"{Path(args.out).name}-deberta",
        "base_model": args.model,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data_version": row["data_version"],
        "labels": LABELS,
        "allow_threshold": ALLOW_THRESHOLD,
        "args": {**vars(args), "warmup_steps": warmup_steps, "planned_total_steps": total_steps},
        "val_metrics": {k: float(v) for k, v in metrics.items()},
        "short_benign_dev_fpr": short_dev_fpr,
        "latency_ms": {"median": median_ms, "p95": p95_ms, "device": device},
        "val_errors": len(errors),
        "platform": f"{platform.system()} {platform.machine()} Python {platform.python_version()} torch {torch.__version__} transformers {transformers.__version__}",
    }
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta["val_metrics"], indent=2))
    print(f"validation errors: {len(errors)} (see {out_dir / 'val_errors.json'})")
    print(f"saved model to {out_dir}; logged as {row['exp']} in training/experiments.md")


if __name__ == "__main__":
    main()
