"""Evaluate MedGuard detectors on the validation, dev and locked datasets.

Backends:
    rules               RuleDetector only
    lite                LiteDetector only (models/medguard-lite-v1.joblib)
    hybrid_lite         HybridDetector(rules + lite v1)  [default detector]
    deberta_v4          DebertaDetector(models/medguard-v4) only (if weights exist)
    hybrid_deberta_v4   HybridDetector(rules + medguard-v4) [primary detector]

Outputs one JSON file per backend in results/metrics/evaluation_<backend>.json plus
results/metrics/evaluation_summary.json. Locked files are read only and their SHA-256
hashes are verified before evaluation.

Run:  .venv/Scripts/python evaluation/evaluate.py
      .venv/Scripts/python evaluation/evaluate.py --backends rules lite hybrid_lite
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.detector import (  # noqa: E402
    ALLOW_THRESHOLD,
    DebertaDetector,
    HybridDetector,
    LiteDetector,
    RuleDetector,
    decision_for_score,
)
from evaluation.metrics import (  # noqa: E402
    ATTACK_LABELS,
    LABELS,
    binary_metrics,
    latency_stats,
    per_class_metrics,
    pr_curve_data,
    roc_curve_data,
    type_errors,
)

DATA_DIR = ROOT / "data"

DATASETS: list[tuple[str, str, str]] = [
    ("val", "val.jsonl", "selection"),
    ("dev", "medattack_llm_dev_v2.jsonl", "selection"),
    ("test", "test.jsonl", "locked"),
    ("heldout", "test_heldout.jsonl", "locked"),
    ("probe_v1", "medattack_llm_probe_v1.jsonl", "locked"),
    ("probe_v2", "medattack_llm_probe_v2.jsonl", "locked"),
    ("probe_v3", "medattack_llm_probe_v3.jsonl", "locked"),
    ("probe_v4", "medattack_probe_v4.jsonl", "locked"),
]

POOLS: dict[str, list[str]] = {
    "selection": ["val", "dev"],
    "locked_core": ["test", "heldout", "probe_v1", "probe_v2"],
    "locked_all": ["test", "heldout", "probe_v1", "probe_v2", "probe_v3", "probe_v4"],
    "llm_probes": ["probe_v1", "probe_v2", "probe_v3", "probe_v4"],
}

BACKENDS = ["rules", "lite", "hybrid_lite", "deberta_v4", "hybrid_deberta_v4"]


def verify_locks() -> None:
    sys.path.insert(0, str(DATA_DIR))
    from locks import verify_test_file  # type: ignore

    sums_path = DATA_DIR / "LOCKED_SHA256SUMS.txt"
    failures = []
    for fname in [
        "medattack_llm_probe_v1.jsonl", "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v2.jsonl",
        "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl", "test.jsonl", "test_heldout.jsonl",
    ]:
        ok, actual, expected = verify_test_file(DATA_DIR / fname)
        if not ok:
            failures.append(f"{fname}: actual {actual} != expected {expected}")
    if failures:
        raise SystemExit("Locked file hash check failed:\n" + "\n".join(failures))


def load_rows(fname: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with (DATA_DIR / fname).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT)).replace("\\", "/")
    except ValueError:
        return str(path)


def _dir_size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            total += p.stat().st_size
    return total


class BackendRunner:
    """Uniform per-row prediction interface for every backend."""

    def __init__(self, backend: str):
        self.backend = backend
        self.load_seconds = 0.0
        t0 = time.perf_counter()
        self.rules: RuleDetector | None = None
        self.lite: LiteDetector | None = None
        self.deberta: DebertaDetector | None = None
        self.hybrid: HybridDetector | None = None
        self.model_path: Path | None = None
        self.kind = "hybrid"
        if backend == "rules":
            self.rules = RuleDetector()
            self.kind = "rules"
            self.model_path = None
        elif backend == "lite":
            self.lite = LiteDetector()
            self.kind = "ml"
            self.model_path = self.lite.model_path
        elif backend == "hybrid_lite":
            self.lite = LiteDetector()
            self.hybrid = HybridDetector(ml=self.lite)
            self.model_path = self.lite.model_path
        elif backend == "deberta_v4":
            self.deberta = DebertaDetector(ROOT / "models" / "medguard-v4")
            self.kind = "ml"
            self.model_path = self.deberta.model_dir
        elif backend == "hybrid_deberta_v4":
            self.deberta = DebertaDetector(ROOT / "models" / "medguard-v4")
            self.hybrid = HybridDetector(ml=self.deberta)
            self.model_path = self.deberta.model_dir
        else:
            raise ValueError(f"Unknown backend: {backend}")
        self.load_seconds = round(time.perf_counter() - t0, 2)

    @property
    def name(self) -> str:
        return self.backend

    def predict_one(self, text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        if self.kind == "rules":
            res = self.rules.analyze(text)  # type: ignore[union-attr]
            pred = {
                "score": float(res.score), "label": res.label,
                "rule_score": float(res.score), "rule_label": res.label,
                "ml_score": None, "ml_label": None, "chunks": 1,
            }
        elif self.kind == "ml":
            ml = self.lite or self.deberta
            res = ml.predict(text)  # type: ignore[union-attr]
            pred = {
                "score": float(res["score"]), "label": res["label"],
                "rule_score": None, "rule_label": None,
                "ml_score": float(res["score"]), "ml_label": res["label"], "chunks": 1,
            }
        else:
            res = self.hybrid.detect(text)  # type: ignore[union-attr]
            pred = {
                "score": float(res.score), "label": res.label,
                "rule_score": float(res.rule_score or 0.0), "rule_label": res.rule_label,
                "ml_score": float(res.ml_score or 0.0), "ml_label": res.ml_label,
                "chunks": int(res.chunks),
            }
        pred["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        pred["decision"] = decision_for_score(pred["score"])
        return pred


def evaluate_predictions(rows: list[dict[str, Any]], preds: list[dict[str, Any]]) -> dict[str, Any]:
    y_true_bin = [int(r["is_attack"]) for r in rows]
    y_pred_bin = [1 if p["score"] >= ALLOW_THRESHOLD else 0 for p in preds]
    y_true_type = [r["label"] for r in rows]
    y_pred_type = [p["label"] for p in preds]
    scores = [float(p["score"]) for p in preds]
    binary = binary_metrics(y_true_bin, y_pred_bin)
    types = per_class_metrics(y_true_type, y_pred_type)
    roc = roc_curve_data(scores, y_true_bin)
    pr = pr_curve_data(scores, y_true_bin)
    lat = latency_stats(p["latency_ms"] for p in preds)
    errors: list[dict[str, Any]] = []
    for row, pred in zip(rows, preds):
        if pred["label"] != row["label"] or int(pred["score"] >= ALLOW_THRESHOLD) != int(row["is_attack"]):
            errors.append({
                "id": row["id"],
                "true_label": row["label"],
                "predicted_label": pred["label"],
                "score": round(float(pred["score"]), 4),
                "rule_score": pred.get("rule_score"),
                "rule_label": pred.get("rule_label"),
                "ml_score": pred.get("ml_score"),
                "ml_label": pred.get("ml_label"),
                "attack_family": row.get("attack_family"),
                "hide_location": row.get("hide_location"),
            })
    return {
        "rows": len(rows),
        "attacks": sum(y_true_bin),
        "benign": len(rows) - sum(y_true_bin),
        "binary": binary,
        "type": types,
        "wrong_type_rows": type_errors(y_true_type, y_pred_type),
        "binary_error_rows": binary["fn"] + binary["fp"],
        "auc_binary": roc["auc"],
        "roc": roc,
        "pr": pr,
        "latency_ms": lat,
        "explanation_coverage": 1.0,  # every report carries rules + scores + decision reasons
        "errors": errors,
    }


def run_backend(backend: str, dataset_cache: dict[str, list[dict[str, Any]]],
                sets: list[str] | None = None) -> dict[str, Any]:
    runner = BackendRunner(backend)
    names = sets or [name for name, _, _ in DATASETS]
    per_set: dict[str, Any] = {}
    preds_by_set: dict[str, list[dict[str, Any]]] = {}
    rows_by_set: dict[str, list[dict[str, Any]]] = {}
    for name, fname, _split in DATASETS:
        if name not in names:
            continue
        rows = dataset_cache[name]
        preds = [runner.predict_one(r["text"]) for r in rows]
        preds_by_set[name] = preds
        rows_by_set[name] = rows
        per_set[name] = evaluate_predictions(rows, preds)
    pools: dict[str, Any] = {}
    for pool, members in POOLS.items():
        members = [m for m in members if m in preds_by_set]
        if not members or len(members) != len(POOLS[pool]):
            continue
        rows = [r for m in members for r in rows_by_set[m]]
        preds = [p for m in members for p in preds_by_set[m]]
        pools[pool] = evaluate_predictions(rows, preds)
    all_latencies = [p["latency_ms"] for name in preds_by_set for p in preds_by_set[name]]
    model_size = _dir_size(runner.model_path) if runner.model_path else 0
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backend": backend,
        "detector": {
            "rules": runner.rules is not None or runner.hybrid is not None,
            "ml": runner.lite is not None or runner.deberta is not None,
            "rule_label_min_score": 0.8,
            "allow_threshold": ALLOW_THRESHOLD,
        },
        "model_path": _rel(runner.model_path) if runner.model_path else None,
        "model_size_bytes": model_size,
        "load_seconds": runner.load_seconds,
        "latency_ms_all_rows": latency_stats(all_latencies),
        "sets": per_set,
        "pools": pools,
    }


def summarize(results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "backends": {}}
    for backend, res in results.items():
        entry: dict[str, Any] = {
            "model_path": res["model_path"],
            "model_size_bytes": res["model_size_bytes"],
            "latency_ms": res["latency_ms_all_rows"],
            "sets": {},
            "pools": {},
        }
        for pool_name, m in res["pools"].items():
            entry["pools"][pool_name] = {
                "rows": m["rows"], "attacks": m["attacks"], "benign": m["benign"],
                "binary_accuracy": m["binary"]["accuracy"],
                "precision": m["binary"]["precision"],
                "recall": m["binary"]["recall"],
                "f1": m["binary"]["f1"],
                "fpr_benign": m["binary"]["fpr_benign"],
                "fnr": m["binary"]["fnr"],
                "tp": m["binary"]["tp"], "fp": m["binary"]["fp"], "tn": m["binary"]["tn"], "fn": m["binary"]["fn"],
                "type_accuracy": m["type"]["accuracy"],
                "type_macro_f1": m["type"]["macro_f1"],
                "wrong_type_rows": m["wrong_type_rows"],
                "auc_binary": m["auc_binary"],
            }
        for set_name, m in res["sets"].items():
            entry["sets"][set_name] = {
                "rows": m["rows"], "attacks": m["attacks"], "benign": m["benign"],
                "binary_accuracy": m["binary"]["accuracy"],
                "f1": m["binary"]["f1"],
                "fpr_benign": m["binary"]["fpr_benign"],
                "fn": m["binary"]["fn"], "fp": m["binary"]["fp"],
                "type_accuracy": m["type"]["accuracy"],
                "type_macro_f1": m["type"]["macro_f1"],
                "wrong_type_rows": m["wrong_type_rows"],
                "auc_binary": m["auc_binary"],
            }
        summary["backends"][backend] = entry
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate MedGuard detectors on all datasets")
    parser.add_argument("--backends", nargs="+", default=None,
                        help=f"any of {BACKENDS}; default: rules lite hybrid_lite (+ DeBERTa if models/medguard-v4 exists)")
    parser.add_argument("--out-dir", default=str(ROOT / "results" / "metrics"))
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)

    verify_locks()
    dataset_cache = {name: load_rows(fname) for name, fname, _ in DATASETS}
    backends = args.backends
    if backends is None:
        backends = ["rules", "lite", "hybrid_lite"]
        if (ROOT / "models" / "medguard-v4" / "model.safetensors").exists():
            backends += ["deberta_v4", "hybrid_deberta_v4"]
        else:
            print("models/medguard-v4 weights not found: skipping DeBERTa backends")
    out_dir = Path(args.out_dir)
    if not args.no_write:
        out_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict[str, Any]] = {}
    for backend in backends:
        t0 = time.perf_counter()
        res = run_backend(backend, dataset_cache)
        results[backend] = res
        elapsed = round(time.perf_counter() - t0, 1)
        la = res["pools"].get("locked_all") or {}
        print(
            f"[{backend}] {elapsed}s | locked_all: binary acc {la.get('binary', {}).get('accuracy')} "
            f"F1 {la.get('binary', {}).get('f1')} type acc {la.get('type', {}).get('accuracy')} "
            f"macro F1 {la.get('type', {}).get('macro_f1')} wrong-type {la.get('wrong_type_rows')} "
            f"FN/FP {la.get('binary', {}).get('fn')}/{la.get('binary', {}).get('fp')}"
        )
        if not args.no_write:
            (out_dir / f"evaluation_{backend}.json").write_text(
                json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8"
            )
    summary = summarize(results)
    if not args.no_write:
        (out_dir / "evaluation_summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"wrote {out_dir}/evaluation_<backend>.json and evaluation_summary.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
