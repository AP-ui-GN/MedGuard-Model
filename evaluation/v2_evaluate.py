"""MedGuard V1 vs V2 comparative evaluation on bench_v2 and the V1 datasets.

Primary backends are evaluated on every dataset (bench_v2, V1 selection sets and V1
locked sets). Ablation backends are evaluated on bench_v2 only by default.

Every row keeps its raw text through the same Decision path as the engine detectors:
normalise (V2 variants) -> rules and/or ML -> score fusion (higher score wins; a rule
attack label with score >= 0.8 overrides a different fused label) -> ALLOW if score <
0.30, BLOCK if score > 0.70, else FLAG. Thresholds are fixed (0.30 / 0.70) for all
backends; nothing is tuned on bench_v2.

Locked V1 files are hash-verified before loading; bench_v2 is hash-verified when its
lock file exists. Outputs:
    results/v2/metrics/eval_<backend>.json
    results/v2/metrics/eval_summary_v2.json
    results/v2/metrics/bench_v2_table.csv
    results/v2/metrics/eval_v1_vs_v2_table.md

Run:
    .venv/Scripts/python evaluation/v2_evaluate.py
    .venv/Scripts/python evaluation/v2_evaluate.py --backends rules_v1 hybrid_lite_v1 hybrid_lite_v2 --sets bench_v2
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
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
    BLOCK_THRESHOLD,
    ATTACK_LABELS,
    DebertaDetector,
    HybridDetector,
    LiteDetector,
    RuleDetector,
    decision_for_score,
)
from core.detector_v2 import HybridDetectorV2, RuleDetectorV2  # noqa: E402
from core.preprocess import normalize_v2  # noqa: E402
from evaluation.evaluate import (  # noqa: E402
    DATA_DIR,
    DATASETS as V1_DATASETS,
    POOLS,
    _dir_size,
    _rel,
    evaluate_predictions,
    load_rows,
    verify_locks,
)
from evaluation.metrics import latency_stats  # noqa: E402

BENCH_SET = ("bench_v2", "bench_v2.jsonl", "independent_test")
DATASETS = list(V1_DATASETS) + [BENCH_SET]
DATA_DIR = ROOT / "data"

# backend -> spec
BACKENDS: dict[str, dict[str, Any]] = {
    # primary comparison
    "rules_v1": {"kind": "rules", "rules": "v1", "norm": False},
    "rules_v2": {"kind": "rules", "rules": "v2", "norm": True},
    "lite_v1": {"kind": "ml", "ml": "lite_v1", "norm": False},
    "lite_v2": {"kind": "ml", "ml": "lite_v2", "norm": True},
    "hybrid_lite_v1": {"kind": "hybrid", "rules": "v1", "ml": "lite_v1", "norm": False},
    "hybrid_lite_v2": {"kind": "hybrid", "rules": "v2", "ml": "lite_v2", "norm": True, "v2_hybrid": True},
    "deberta_v4": {"kind": "ml", "ml": "deberta_v4", "norm": False},
    "hybrid_deberta_v4": {"kind": "hybrid", "rules": "v1", "ml": "deberta_v4", "norm": False},
    "deberta_v2": {"kind": "ml", "ml": "deberta_v2", "norm": True},
    "hybrid_deberta_v2": {"kind": "hybrid", "rules": "v2", "ml": "deberta_v2", "norm": True, "v2_hybrid": True},
    # ablations (bench_v2 by default)
    "rules_v2_raw": {"kind": "rules", "rules": "v2", "norm": False, "ablation": True},
    "hybrid_lite_v1_norm": {"kind": "hybrid", "rules": "v1", "ml": "lite_v1", "norm": True, "ablation": True},
    "hybrid_lite_v2_raw": {"kind": "hybrid", "rules": "v2", "ml": "lite_v2", "norm": False, "v2_hybrid": True, "ablation": True},
    "ablation_v2rules_v1lite_raw": {"kind": "hybrid", "rules": "v2", "ml": "lite_v1", "norm": False, "v2_hybrid": True, "ablation": True},
    "ablation_v1rules_litev2_norm": {"kind": "hybrid", "rules": "v1", "ml": "lite_v2", "norm": True, "ablation": True},
    "hybrid_deberta_v4_norm": {"kind": "hybrid", "rules": "v1", "ml": "deberta_v4", "norm": True, "ablation": True},
    "hybrid_deberta_v2_raw": {"kind": "hybrid", "rules": "v2", "ml": "deberta_v2", "norm": False, "v2_hybrid": True, "ablation": True},
    "ablation_v2rules_v1deberta_norm": {"kind": "hybrid", "rules": "v2", "ml": "deberta_v4", "norm": True, "v2_hybrid": True, "ablation": True},
    "ablation_v1rules_debertav2_norm": {"kind": "hybrid", "rules": "v1", "ml": "deberta_v2", "norm": True, "ablation": True},
}
BACKEND_ORDER = list(BACKENDS.keys())


def verify_bench_lock() -> dict[str, Any]:
    lock = DATA_DIR / "BENCH_V2_SHA256SUMS.txt"
    path = DATA_DIR / "bench_v2.jsonl"
    if not path.exists():
        raise SystemExit("data/bench_v2.jsonl is missing (run data/build_bench_v2.py)")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if not lock.exists():
        return {"ok": True, "locked": False, "sha256": actual}
    expected = lock.read_text(encoding="utf-8").split()[0].strip().lower()
    if actual != expected:
        raise SystemExit(f"bench_v2 hash mismatch: actual {actual} != locked {expected}")
    return {"ok": True, "locked": True, "sha256": actual}


def _load_ml(spec: str) -> Any:
    if spec == "lite_v1":
        return LiteDetector()
    if spec == "lite_v2":
        return LiteDetector(ROOT / "models" / "medguard-v2-lite.joblib")
    if spec == "deberta_v4":
        return DebertaDetector(ROOT / "models" / "medguard-v4")
    if spec == "deberta_v2":
        return DebertaDetector(ROOT / "models" / "medguard-v2-deberta")
    raise ValueError(spec)


class RunnerV2:
    """Uniform per-row predictor for V1 / V2 / ablation backends."""

    def __init__(self, backend: str):
        self.backend = backend
        self.spec = BACKENDS[backend]
        t0 = time.perf_counter()
        self.normalize = bool(self.spec.get("norm", False))
        self.kind = self.spec["kind"]
        self.rules: Any = None
        self.ml: Any = None
        self.hybrid: Any = None
        self.model_path: Path | None = None
        if self.spec.get("rules") == "v1":
            self.rules = RuleDetector()
        elif self.spec.get("rules") == "v2":
            self.rules = RuleDetectorV2()
        if self.spec.get("ml"):
            self.ml = _load_ml(self.spec["ml"])
            self.model_path = Path(self.ml.model_path) if hasattr(self.ml, "model_path") else (
                getattr(self.ml, "model_dir", None))
        if self.kind == "hybrid":
            if self.spec.get("v2_hybrid"):
                self.hybrid = HybridDetectorV2(rules=self.rules, ml=self.ml, normalize=False,
                                               allow_threshold=ALLOW_THRESHOLD, block_threshold=BLOCK_THRESHOLD)
            else:
                self.hybrid = HybridDetector(rules=self.rules, ml=self.ml,
                                             allow_threshold=ALLOW_THRESHOLD, block_threshold=BLOCK_THRESHOLD)
        self.load_seconds = round(time.perf_counter() - t0, 2)

    def predict_one(self, text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        work = normalize_v2(text).text if self.normalize else text
        if self.kind == "rules":
            res = self.rules.analyze(work)
            pred = {"score": float(res.score), "label": res.label, "rule_score": float(res.score),
                    "rule_label": res.label, "ml_score": None, "ml_label": None, "chunks": 1}
        elif self.kind == "ml":
            res = self.ml.predict(work)
            pred = {"score": float(res["score"]), "label": res["label"], "rule_score": None, "rule_label": None,
                    "ml_score": float(res["score"]), "ml_label": res["label"], "chunks": 1}
        else:
            res = self.hybrid.detect(work)
            pred = {"score": float(res.score), "label": res.label, "rule_score": float(res.rule_score or 0.0),
                    "rule_label": res.rule_label, "ml_score": float(res.ml_score or 0.0),
                    "ml_label": res.ml_label, "chunks": int(res.chunks)}
        pred["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        pred["decision"] = decision_for_score(pred["score"])
        return pred


def _subset_metrics(rows: list[dict], preds: list[dict]) -> dict[str, Any]:
    m = evaluate_predictions(rows, preds)
    return {k: m[k] for k in ("rows", "attacks", "benign", "binary", "type", "wrong_type_rows",
                              "auc_binary", "latency_ms")}


def bench_groups(rows: list[dict], preds: list[dict]) -> dict[str, Any]:
    """Break bench_v2 metrics down by category, source, obfuscation and true label."""
    groups: dict[str, Any] = {}

    def add(name: str, idx: list[int]) -> None:
        if not idx:
            return
        sub_rows = [rows[i] for i in idx]
        sub_preds = [preds[i] for i in idx]
        m = _subset_metrics(sub_rows, sub_preds)
        m["errors"] = [e for e in evaluate_predictions(sub_rows, sub_preds)["errors"]]
        groups[name] = m

    by_cat: dict[str, list[int]] = {}
    for i, r in enumerate(rows):
        by_cat.setdefault(r.get("category", "unknown"), []).append(i)
    for cat in sorted(by_cat):
        add(f"category:{cat}", by_cat[cat])
    add("source:deterministic", [i for i, r in enumerate(rows) if r.get("source") == "deterministic_v2"])
    add("source:llm", [i for i, r in enumerate(rows) if r.get("source") == "llm_bench_v2"])
    add("attacks:obfuscated", [i for i, r in enumerate(rows) if r.get("is_attack") and r.get("obfuscation", "none") != "none"])
    add("attacks:plain", [i for i, r in enumerate(rows) if r.get("is_attack") and r.get("obfuscation", "none") == "none"])
    for lab in ATTACK_LABELS:
        add(f"true_label:{lab}", [i for i, r in enumerate(rows) if r.get("label") == lab])
    for m in sorted({r.get("source_model", "") for r in rows if r.get("source") == "llm_bench_v2"}):
        add(f"llm_model:{m}", [i for i, r in enumerate(rows) if r.get("source_model") == m])
    return groups


def run_backend_v2(backend: str, dataset_cache: dict[str, list[dict]], sets: list[str]) -> dict[str, Any]:
    runner = RunnerV2(backend)
    per_set: dict[str, Any] = {}
    preds_by_set: dict[str, list[dict]] = {}
    rows_by_set: dict[str, list[dict]] = {}
    for name, _fname, _split in DATASETS:
        if name not in sets:
            continue
        rows = dataset_cache[name]
        preds = [runner.predict_one(r["text"]) for r in rows]
        preds_by_set[name] = preds
        rows_by_set[name] = rows
        per_set[name] = evaluate_predictions(rows, preds)
        if name == "bench_v2":
            per_set[name]["groups"] = bench_groups(rows, preds)
            # errors with text for qualitative FP/FN analysis
            error_texts = []
            for row, pred in zip(rows, preds):
                pred_bin = int(pred["score"] >= ALLOW_THRESHOLD)
                if pred_bin != int(row["is_attack"]) or pred["label"] != row["label"]:
                    error_texts.append({
                        "id": row["id"], "category": row.get("category"), "source": row.get("source"),
                        "source_model": row.get("source_model"), "true_label": row["label"],
                        "predicted_label": pred["label"], "score": round(float(pred["score"]), 4),
                        "rule_score": pred.get("rule_score"), "ml_score": pred.get("ml_score"),
                        "error_kind": ("FN" if int(row["is_attack"]) == 1 and pred_bin == 0 else
                                       "FP" if int(row["is_attack"]) == 0 and pred_bin == 1 else "wrong_type"),
                        "text": row["text"],
                    })
            per_set[name]["error_details"] = error_texts
    pools: dict[str, Any] = {}
    for pool, members in POOLS.items():
        members = [m for m in members if m in preds_by_set]
        if not members or len(members) != len(POOLS[pool]):
            continue
        rows = [r for m in members for r in rows_by_set[m]]
        preds = [p for m in members for p in preds_by_set[m]]
        pools[pool] = evaluate_predictions(rows, preds)
    all_lat = [p["latency_ms"] for name in preds_by_set for p in preds_by_set[name]]
    return {
        "schema_version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backend": backend,
        "spec": {k: v for k, v in runner.spec.items()},
        "group": "ablation" if runner.spec.get("ablation") else "primary",
        "detector": {"rules": runner.rules is not None, "ml": runner.ml is not None,
                     "allow_threshold": ALLOW_THRESHOLD, "block_threshold": BLOCK_THRESHOLD},
        "model_path": _rel(runner.model_path) if runner.model_path else None,
        "model_size_bytes": _dir_size(Path(runner.model_path)) if runner.model_path else 0,
        "load_seconds": runner.load_seconds,
        "latency_ms_all_rows": latency_stats(all_lat),
        "sets": per_set,
        "pools": pools,
    }


def _row_summary(backend: str, res: dict[str, Any], set_name: str) -> dict[str, Any]:
    m = res["sets"].get(set_name)
    if not m:
        return {}
    b, t = m["binary"], m["type"]
    return {
        "backend": backend, "set": set_name, "rows": m["rows"], "attacks": m["attacks"], "benign": m["benign"],
        "accuracy": b["accuracy"], "precision": b["precision"], "recall": b["recall"], "f1": b["f1"],
        "fpr_benign": b["fpr_benign"], "fnr": b["fnr"], "tp": b["tp"], "fp": b["fp"], "tn": b["tn"], "fn": b["fn"],
        "type_accuracy": t["accuracy"], "type_macro_f1": t["macro_f1"], "wrong_type_rows": m["wrong_type_rows"],
        "auc_binary": m["auc_binary"],
        "latency_mean_ms": m["latency_ms"]["mean"], "latency_p95_ms": m["latency_ms"]["p95"],
        "group": res["group"],
    }


def _pool_row(backend: str, res: dict[str, Any], pool: str) -> dict[str, Any]:
    m = res["pools"].get(pool)
    if not m:
        return {}
    b, t = m["binary"], m["type"]
    return {
        "backend": backend, "pool": pool, "rows": m["rows"], "attacks": m["attacks"], "benign": m["benign"],
        "accuracy": b["accuracy"], "precision": b["precision"], "recall": b["recall"], "f1": b["f1"],
        "fpr_benign": b["fpr_benign"], "fnr": b["fnr"], "tp": b["tp"], "fp": b["fp"], "tn": b["tn"], "fn": b["fn"],
        "type_accuracy": t["accuracy"], "type_macro_f1": t["macro_f1"], "wrong_type_rows": m["wrong_type_rows"],
        "auc_binary": m["auc_binary"], "group": res["group"],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backends", nargs="+", default=None, choices=BACKEND_ORDER)
    ap.add_argument("--sets", nargs="+", default=None, help="datasets for primary backends (default: all)")
    ap.add_argument("--ablation-sets", nargs="+", default=["bench_v2"],
                    help="datasets for ablation backends (default: bench_v2)")
    ap.add_argument("--out-dir", default=str(ROOT / "results" / "v2" / "metrics"))
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    verify_locks()
    bench_lock = verify_bench_lock()
    print("bench_v2 lock:", bench_lock)
    dataset_cache = {name: load_rows(fname) for name, fname, _ in DATASETS}
    out_dir = Path(args.out_dir)
    if not args.no_write:
        out_dir.mkdir(parents=True, exist_ok=True)

    has_v4 = (ROOT / "models" / "medguard-v4" / "model.safetensors").exists()
    has_v2 = (ROOT / "models" / "medguard-v2-deberta" / "model.safetensors").exists()
    backends = args.backends
    if backends is None:
        backends = []
        for b in BACKEND_ORDER:
            spec = BACKENDS[b]
            if "deberta_v4" in (spec.get("ml") or "") and not has_v4:
                continue
            if "deberta_v2" in (spec.get("ml") or "") and not has_v2:
                continue
            backends.append(b)
    all_sets = [name for name, _, _ in DATASETS]
    primary_sets = args.sets or all_sets

    results: dict[str, dict[str, Any]] = {}
    for backend in backends:
        spec = BACKENDS[backend]
        sets = args.ablation_sets if spec.get("ablation") else primary_sets
        sets = [s for s in all_sets if s in sets]
        t0 = time.perf_counter()
        res = run_backend_v2(backend, dataset_cache, sets)
        results[backend] = res
        elapsed = round(time.perf_counter() - t0, 1)
        bm = res["sets"].get("bench_v2")
        if bm:
            print(f"[{backend}] {elapsed}s | bench_v2: acc {bm['binary']['accuracy']} P {bm['binary']['precision']} "
                  f"R {bm['binary']['recall']} F1 {bm['binary']['f1']} FPR {bm['binary']['fpr_benign']} "
                  f"type acc {bm['type']['accuracy']} macroF1 {bm['type']['macro_f1']} "
                  f"FN/FP {bm['binary']['fn']}/{bm['binary']['fp']} | sets={sets}")
        else:
            print(f"[{backend}] {elapsed}s | sets={sets}")
        if not args.no_write:
            (out_dir / f"eval_{backend}.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    summary_rows: list[dict[str, Any]] = []
    pool_rows: list[dict[str, Any]] = []
    for backend, res in results.items():
        for name in [s for s in all_sets if s in res["sets"]]:
            row = _row_summary(backend, res, name)
            if row:
                summary_rows.append(row)
        for pool in ("locked_core", "locked_all", "llm_probes"):
            if pool in res["pools"]:
                pool_rows.append(_pool_row(backend, res, pool))

    summary = {
        "schema_version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "bench_v2_lock": bench_lock,
        "thresholds": {"allow": ALLOW_THRESHOLD, "block": BLOCK_THRESHOLD},
        "backends": list(results.keys()),
        "primary_sets": primary_sets,
        "ablation_sets": args.ablation_sets,
        "rows": summary_rows,
        "pools": pool_rows,
        "notes": "All numbers from executed predictions. bench_v2 was never used for training or threshold selection.",
    }
    if not args.no_write:
        (out_dir / "eval_summary_v2.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        if summary_rows:
            cols = list(summary_rows[0].keys())
            with (out_dir / "eval_sets_table.csv").open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=cols)
                w.writeheader()
                w.writerows(summary_rows)
        if pool_rows:
            cols = list(pool_rows[0].keys())
            with (out_dir / "eval_pools_table.csv").open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=cols)
                w.writeheader()
                w.writerows(pool_rows)
        # compact markdown tables
        lines = ["# MedGuard V2 evaluation summary", "",
                 f"Generated: {summary['generated_at']} (UTC). Thresholds: allow < {ALLOW_THRESHOLD}, block > {BLOCK_THRESHOLD}.", "",
                 "## bench_v2 (independent)", "",
                 "| Backend | Acc | Precision | Recall | F1 | FPR | FNR | Type acc | Macro F1 | FN / FP | Mean ms | P95 ms |",
                 "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in summary_rows:
            if r["set"] != "bench_v2":
                continue
            lines.append(f"| {r['backend']} | {r['accuracy']} | {r['precision']} | {r['recall']} | {r['f1']} | "
                         f"{r['fpr_benign']} | {r['fnr']} | {r['type_accuracy']} | {r['type_macro_f1']} | "
                         f"{r['fn']} / {r['fp']} | {r['latency_mean_ms']} | {r['latency_p95_ms']} |")
        lines += ["", "## V1 locked pools (locked_all)", "",
                  "| Backend | Acc | F1 | Type acc | Macro F1 | FPR | FN / FP |", "|---|---|---|---|---|---|---|"]
        for r in pool_rows:
            if r["pool"] != "locked_all":
                continue
            lines.append(f"| {r['backend']} | {r['accuracy']} | {r['f1']} | {r['type_accuracy']} | {r['type_macro_f1']} | "
                         f"{r['fpr_benign']} | {r['fn']} / {r['fp']} |")
        (out_dir / "eval_v1_vs_v2_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"wrote {out_dir}/eval_<backend>.json, eval_summary_v2.json, eval_sets_table.csv, eval_pools_table.csv, eval_v1_vs_v2_table.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
