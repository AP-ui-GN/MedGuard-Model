#!/usr/bin/env python3
"""Export the fine-tuned DeBERTa model to ONNX, quantize to int8, and compare them.

Plan mapping: Step 5. Requires a trained model folder from training/train.py.
The export runs in-process through optimum's main_export (no optimum-cli
subprocess) after applying the torch.jit.script compatibility shim needed by
transformers 4.x on torch 2.16.

Steps:
  1. main_export(model, out/fp32, task="text-classification", opset=18)
  2. int8 dynamic quantization with onnxruntime.quantization.quantize_dynamic
  3. Evaluate fp32 ONNX and int8 ONNX on the validation split (binary F1, FPR)
  4. Measure median / p95 latency for a 300-word document on CPU
  5. Recommend int8 only if the binary F1 drop is at most 0.02; otherwise keep fp32

Example:
  python training/export_onnx.py --model models/medguard-v1 --out models/medguard-v1-onnx
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]


def load_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def softmax(x: np.ndarray) -> np.ndarray:
    e = np.exp(x - x.max(axis=-1, keepdims=True))
    return e / e.sum(axis=-1, keepdims=True)


class OnnxScorer:
    def __init__(self, model_path: Path, tokenizer, max_length: int = 512):
        import onnxruntime as ort

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 0
        self.sess = ort.InferenceSession(str(model_path), sess_options=opts, providers=["CPUExecutionProvider"])
        self.input_names = {i.name for i in self.sess.get_inputs()}
        self.tokenizer = tokenizer
        self.max_length = max_length
        self.model_path = model_path

    def score(self, text: str) -> float:
        enc = self.tokenizer(text, truncation=True, max_length=self.max_length, return_tensors="np")
        feeds = {k: v.astype("int64") for k, v in enc.items() if k in self.input_names}
        logits = self.sess.run(None, feeds)[0][0]
        probs = softmax(logits.astype("float64"))
        return float(1.0 - probs[0])  # attack probability = 1 - P(benign)


def evaluate(scorer: OnnxScorer, rows: list[dict], threshold: float) -> dict:
    from sklearn.metrics import f1_score

    y_true = [int(r["is_attack"]) for r in rows]
    scores, latencies = [], []
    for row in rows:
        t0 = time.perf_counter()
        s = scorer.score(row["text"])
        latencies.append((time.perf_counter() - t0) * 1000.0)
        scores.append(s)
    y_pred = [1 if s >= threshold else 0 for s in scores]
    benign = [s for s, r in zip(scores, rows) if int(r["is_attack"]) == 0]
    attacks = [s for s, r in zip(scores, rows) if int(r["is_attack"]) == 1]
    lat = sorted(latencies)
    return {
        "binary_f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "binary_precision": float(((np.array(y_true) == 1) & (np.array(y_pred) == 1)).sum() / max(int(np.sum(y_pred)), 1)),
        "binary_recall": float(((np.array(y_true) == 1) & (np.array(y_pred) == 1)).sum() / max(sum(y_true), 1)),
        "fpr_benign": float(np.mean([s >= threshold for s in benign])) if benign else 0.0,
        "latency_ms_median": lat[len(lat) // 2] if lat else 0.0,
        "latency_ms_p95": lat[min(len(lat) - 1, int(0.95 * len(lat)))] if lat else 0.0,
        "n": len(rows),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default=str(ROOT / "models" / "medguard-v1"))
    ap.add_argument("--out", default=str(ROOT / "models" / "medguard-v1-onnx"))
    ap.add_argument("--val-data", default=str(ROOT / "data" / "val.jsonl"))
    ap.add_argument("--max-length", type=int, default=512)
    ap.add_argument("--threshold", type=float, default=0.3)
    ap.add_argument("--max-drop", type=float, default=0.02, help="Largest allowed macro-F1 drop for int8")
    ap.add_argument("--latency-runs", type=int, default=15)
    args = ap.parse_args()

    try:
        import torch
        import onnxruntime as ort
        from onnxruntime.quantization import QuantType, quantize_dynamic
        from transformers import AutoTokenizer
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(
            "export_onnx.py needs requirements-training.txt (onnxruntime, optimum, transformers).\n"
            f"Import error: {type(exc).__name__}: {exc}"
        ) from exc
    # torch 2.16 removed torch.jit.script; transformers 4.x DeBERTa uses it.
    if not hasattr(torch.jit, "script"):
        torch.jit.script = lambda fn=None, **kw: fn if fn is not None else (lambda f: f)

    model_dir = Path(args.model)
    out_dir = Path(args.out)
    if not (model_dir / "config.json").exists():
        raise SystemExit(f"No trained model at {model_dir}. Run training/train.py first.")
    out_dir.mkdir(parents=True, exist_ok=True)

    fp32_dir = out_dir / "fp32"
    if not (fp32_dir / "model.onnx").exists():
        from optimum.exporters.onnx import main_export

        print(f"exporting {model_dir} -> {fp32_dir} (optimum main_export, opset 18)", flush=True)
        main_export(model_name_or_path=str(model_dir), output=str(fp32_dir),
                    task="text-classification", opset=18, device="cpu")
    fp32_path = fp32_dir / "model.onnx"
    int8_path = fp32_dir / "model_int8.onnx"
    print(f"quantizing {fp32_path.name} -> {int8_path.name} (dynamic int8)")
    quantize_dynamic(model_input=str(fp32_path), model_output=str(int8_path), weight_type=QuantType.QInt8)

    tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
    rows = load_jsonl(Path(args.val_data))

    fp32_scorer = OnnxScorer(fp32_path, tokenizer, args.max_length)
    int8_scorer = OnnxScorer(int8_path, tokenizer, args.max_length)

    # Warm up ONNX Runtime sessions.
    for scorer in (fp32_scorer, int8_scorer):
        scorer.score(rows[0]["text"])

    fp32_eval = evaluate(fp32_scorer, rows, args.threshold)
    int8_eval = evaluate(int8_scorer, rows, args.threshold)
    delta_f1 = int8_eval["binary_f1"] - fp32_eval["binary_f1"]
    keep_int8 = (-delta_f1) <= args.max_drop

    # 300-word document latency on CPU (single chunk at max_length=512).
    words = (rows[0]["text"].split() * 40)[:300]
    doc_300 = " ".join(words)
    doc_latencies = {"fp32": [], "int8": []}
    for _ in range(args.latency_runs):
        for name, scorer in (("fp32", fp32_scorer), ("int8", int8_scorer)):
            t0 = time.perf_counter()
            scorer.score(doc_300)
            doc_latencies[name].append((time.perf_counter() - t0) * 1000.0)
    doc_stats = {
        name: {
            "median_ms": sorted(v)[len(v) // 2],
            "p95_ms": sorted(v)[min(len(v) - 1, int(0.95 * len(v)))],
        }
        for name, v in doc_latencies.items()
    }

    # Persist the recommended model under a stable filename for the detector.
    chosen = int8_path if keep_int8 else fp32_path
    shutil.copyfile(chosen, out_dir / "model.onnx")
    tok_src = model_dir if (model_dir / "tokenizer_config.json").exists() else fp32_dir
    for name in ("tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "added_tokens.json", "spiece.model"):
        src = tok_src / name
        if src.exists() and not (out_dir / name).exists():
            shutil.copyfile(src, out_dir / name)

    result = {
        "meta": {
            "base_model_dir": str(model_dir),
            "exported_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "platform": f"{platform.system()} {platform.machine()} Python {platform.python_version()}",
            "onnxruntime": ort.__version__,
            "max_length": args.max_length,
            "threshold": args.threshold,
            "val_rows": len(rows),
            "note": "Exported from the CPU-trained DeBERTa model with optimum main_export; "
                    "fp32 and int8 are compared on data/val.jsonl.",
        },
        "fp32": {"evaluation": fp32_eval, "doc_300_words_latency_ms": doc_stats["fp32"]},
        "int8": {"evaluation": int8_eval, "doc_300_words_latency_ms": doc_stats["int8"]},
        "delta_binary_f1_int8_minus_fp32": delta_f1,
        "max_allowed_drop": args.max_drop,
        "selected": "int8" if keep_int8 else "fp32",
        "selected_model_file": str(out_dir / "model.onnx"),
    }
    (out_dir / "onnx_eval.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"selected: {result['selected']} -> {out_dir / 'model.onnx'}")


if __name__ == "__main__":
    main()
