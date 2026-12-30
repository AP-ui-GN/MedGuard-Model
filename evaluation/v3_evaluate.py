"""MedGuard V1 vs V2 vs V3 comparative evaluation on bench_v3, bench_v2 and V1 sets.

Primary backends are evaluated on every dataset (bench_v3, bench_v2 and the V1
selection / locked sets). Ablation backends are evaluated on bench_v3 and bench_v2 only
by default. Every row keeps its raw text through the same detector path as the engines:

  * V1 / V2: normalise (V2 variants) -> rules and/or ML -> score fusion (max score;
    rule attack label at score >= 0.8 overrides a different fused label).
  * V3: normalize_v3 -> V3 rules + ML (Lite segment scan) -> score fusion ->
    Platt calibration -> context gate -> logistic meta-ensemble.

Thresholds are fixed (0.30 allow / 0.70 block) for all backends; bench_v3 was frozen
(SHA-256 locked) before any evaluation and is never used for training or tuning.

Locked V1 files are hash-verified before loading; bench_v2 and bench_v3 are
hash-verified. Outputs:
    results/v3/metrics/eval_<backend>.json
    results/v3/metrics/eval_summary_v3.json
    results/v3/metrics/eval_sets_table.csv
    results/v3/metrics/eval_pools_table.csv
    results/v3/metrics/eval_v1_vs_v2_vs_v3_table.md

Run:
    .venv/Scripts/python evaluation/v3_evaluate.py
    .venv/Scripts/python evaluation/v3_evaluate.py --backends rules_v3 stage1_lite_v3 lite_v3 --sets bench_v3 bench_v2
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

from core.calibration import calibration_report, load_calibration  # noqa: E402
from core.context_v3 import ContextGate  # noqa: E402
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
from core.detector_v2 import (  # noqa: E402
    HybridDetectorV2,
    RuleDetectorV2,
    load_ml_backend_v2,
)
from core.detector_v3 import (  # noqa: E402
    HybridDetectorV3,
    RuleDetectorV3,
    load_ml_backend_v3,
    V3_DEBERTA_DIR,
    V3_LITE_PATH,
)
from core.preprocess import normalize_v2, normalize_v3  # noqa: E402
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

BENCH_SETS = [
    ("bench_v2", "bench_v2.jsonl", "independent_test"),
    ("bench_v3", "bench_v3.jsonl", "independent_test"),
]
DATASETS = list(V1_DATASETS) + BENCH_SETS
DATA_DIR = ROOT / "data"

# backend -> spec
BACKENDS: dict[str, dict[str, Any]] = {
    # ---- V1 --------------------------------------------------------------
    "rules_v1": {"kind": "rules", "rules": "v1", "norm": False},
    "lite_v1": {"kind": "ml", "ml": "lite_v1", "norm": False},
    "hybrid_lite_v1": {"kind": "hybrid", "rules": "v1", "ml": "lite_v1", "norm": False},
    "deberta_v4": {"kind": "ml", "ml": "deberta_v4", "norm": False},
    "hybrid_deberta_v4": {"kind": "hybrid", "rules": "v1", "ml": "deberta_v4", "norm": False},
    # ---- V2 --------------------------------------------------------------
    "rules_v2": {"kind": "rules", "rules": "v2", "norm": "v2"},
    "lite_v2": {"kind": "ml", "ml": "lite_v2", "norm": "v2"},
    "hybrid_lite_v2": {"kind": "hybrid", "rules": "v2", "ml": "lite_v2", "norm": "v2", "v2_hybrid": True},
    "deberta_v2": {"kind": "ml", "ml": "deberta_v2", "norm": "v2"},
    "hybrid_deberta_v2": {"kind": "hybrid", "rules": "v2", "ml": "deberta_v2", "norm": "v2", "v2_hybrid": True},
    # ---- V3 --------------------------------------------------------------
    "rules_v3": {"kind": "rules", "rules": "v3", "norm": "v3"},
    "stage1_lite_v3": {"kind": "v3", "ml": "lite_v3", "v3_mode": "stage1"},
    "calib_lite_v3": {"kind": "v3", "ml": "lite_v3", "v3_mode": "calibrated"},
    "lite_v3": {"kind": "v3", "ml": "lite_v3", "v3_mode": "full"},
    "stage1_deberta_v3": {"kind": "v3", "ml": "deberta_v3", "v3_mode": "stage1"},
    "calib_deberta_v3": {"kind": "v3", "ml": "deberta_v3", "v3_mode": "calibrated"},
    "deberta_v3": {"kind": "v3", "ml": "deberta_v3", "v3_mode": "full"},
    # ---- ablations (bench_v3 + bench_v2 by default) ----------------------
    "ablation_ml_lite_v3_only": {"kind": "ml", "ml": "lite_v3", "norm": "v3", "ablation": True},
    "ablation_lite_v3_raw_stage1": {"kind": "v3", "ml": "lite_v3", "v3_mode": "stage1", "v3_normalize": False,
                                    "ablation": True},
    "ablation_lite_v3_no_segment": {"kind": "v3", "ml": "lite_v3", "v3_mode": "stage1", "segment_scan": False,
                                    "ablation": True},
    "ablation_context_gate_only": {"kind": "gate", "ablation": True},
    "ablation_lite_v2_stage1": {"kind": "hybrid", "rules": "v2", "ml": "lite_v2", "norm": "v2", "v2_hybrid": True,
                                "ablation": True},
}
BACKEND_ORDER = list(BACKENDS.keys())


def verify_bench_lock(name: str) -> dict[str, Any]:
    lock = DATA_DIR / ("BENCH_V2_SHA256SUMS.txt" if name == "bench_v2" else "BENCH_V3_SHA256SUMS.txt")
    path = DATA_DIR / f"{name}.jsonl"
    if not path.exists():
        raise SystemExit(f"data/{name}.jsonl is missing")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    expected = None
    if lock.exists():
        expected = lock.read_text(encoding="utf-8").split()[0].strip().lower()
    elif name == "bench_v3":
        meta_path = DATA_DIR / "bench_v3_meta.json"
        if meta_path.exists():
            expected = str(json.loads(meta_path.read_text(encoding="utf-8")).get("sha256", {}).get("bench_v3.jsonl", "")).lower()
    if expected and actual != expected:
        raise SystemExit(f"{name} hash mismatch: actual {actual} != locked {expected}")
    return {"ok": True, "locked": bool(expected), "sha256": actual}


def _load_ml(spec: str) -> Any:
    if spec == "lite_v1":
        return LiteDetector()
    if spec == "lite_v2":
        return load_ml_backend_v2("lite_v2")
    if spec == "lite_v3":
        return load_ml_backend_v3("lite_v3")
    if spec == "deberta_v4":
        return DebertaDetector(ROOT / "models" / "medguard-v4")
    if spec == "deberta_v2":
        return load_ml_backend_v2("deberta_v2")
    if spec == "deberta_v3":
        return load_ml_backend_v3("deberta_v3")
    raise ValueError(spec)


class RunnerV3:
    """Uniform per-row predictor for V1 / V2 / V3 / ablation backends."""

    def __init__(self, backend: str):
        self.backend = backend
        self.spec = BACKENDS[backend]
        t0 = time.perf_counter()
        self.norm = self.spec.get("norm", False)
        self.kind = self.spec["kind"]
        self.rules: Any = None
        self.ml: Any = None
        self.hybrid: Any = None
        self.detector: Any = None
        self.gate: Any = None
        self.model_path: Path | None = None
        if self.spec.get("rules") == "v1":
            self.rules = RuleDetector()
        elif self.spec.get("rules") == "v2":
            self.rules = RuleDetectorV2()
        elif self.spec.get("rules") == "v3":
            self.rules = RuleDetectorV3()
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
        elif self.kind == "v3":
            calibr = load_calibration()
            mode = self.spec.get("v3_mode", "full")
            if mode == "stage1":
                calibr = {}
            elif mode == "calibrated":
                calibr = {k: v for k, v in calibr.items() if k != "meta"}
            kwargs: dict[str, Any] = {"ml": self.ml, "calibration": calibr,
                                      "allow_threshold": ALLOW_THRESHOLD, "block_threshold": BLOCK_THRESHOLD}
            if self.spec.get("v3_normalize") is False:
                kwargs["normalize"] = False
            if "segment_scan" in self.spec:
                kwargs["segment_scan"] = self.spec["segment_scan"]
            self.gate = ContextGate()
            kwargs["gate"] = self.gate
            self.detector = HybridDetectorV3(**kwargs)
            if self.model_path is None:
                self.model_path = V3_LITE_PATH if self.spec["ml"] == "lite_v3" else V3_DEBERTA_DIR
        elif self.kind == "gate":
            self.gate = ContextGate()
        self.load_seconds = round(time.perf_counter() - t0, 2)

    def predict_one(self, text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        if self.kind == "rules":
            work = normalize_v3(text).text if self.norm == "v3" else (
                normalize_v2(text).text if self.norm == "v2" else text)
            res = self.rules.analyze(work)
            pred = {"score": float(res.score), "label": res.label, "rule_score": float(res.score),
                    "rule_label": res.label, "ml_score": None, "ml_label": None, "chunks": 1}
        elif self.kind == "ml":
            work = normalize_v3(text).text if self.norm == "v3" else (
                normalize_v2(text).text if self.norm == "v2" else text)
            res = self.ml.predict(work)
            pred = {"score": float(res["score"]), "label": res["label"], "rule_score": None, "rule_label": None,
                    "ml_score": float(res["score"]), "ml_label": res["label"], "chunks": 1}
        elif self.kind == "hybrid":
            work = normalize_v3(text).text if self.norm == "v3" else (
                normalize_v2(text).text if self.norm == "v2" else text)
            res = self.hybrid.detect(work)
            pred = {"score": float(res.score), "label": res.label, "rule_score": float(res.rule_score or 0.0),
                    "rule_label": res.rule_label, "ml_score": float(res.ml_score or 0.0),
                    "ml_label": res.ml_label, "chunks": int(res.chunks)}
        elif self.kind == "v3":
            res = self.detector.detect(text)
            diag = res.diagnostics or {}
            raw = diag.get("raw") or {}
            ml = diag.get("ml") or {}
            pred = {"score": float(res.score), "label": res.label,
                    "rule_score": float((diag.get("rules") or {}).get("score") or 0.0),
                    "rule_label": (diag.get("rules") or {}).get("label"),
                    "ml_score": float(ml.get("score") or 0.0), "ml_label": ml.get("label"),
                    "chunks": int(res.chunks),
                    "stage1_score": raw.get("stage1_score"), "calibrated_score": raw.get("calibrated_score"),
                    "context_gate_score": raw.get("context_gate_score")}
        else:  # gate only
            ctx = self.gate.score(text, normalize_v3(text))
            score = float(ctx.gate_score)
            pred = {"score": score, "label": "privilege_abuse" if score >= ALLOW_THRESHOLD else "benign",
                    "rule_score": None, "rule_label": None, "ml_score": None, "ml_label": None, "chunks": 1,
                    "context_gate_score": score}
        pred["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        pred["decision"] = decision_for_score(pred["score"])
        return pred


def _subset_metrics(rows: list[dict], preds: list[dict]) -> dict[str, Any]:
    m = evaluate_predictions(rows, preds)
    out = {k: m[k] for k in ("rows", "attacks", "benign", "binary", "type", "wrong_type_rows",
                             "auc_binary", "latency_ms")}
    out["errors"] = m["errors"]
    return out


def bench_groups(rows: list[dict], preds: list[dict]) -> dict[str, Any]:
    """Break metrics down by category, label, obfuscation and placement."""
    groups: dict[str, Any] = {}

    def add(name: str, idx: list[int]) -> None:
        if not idx:
            return
        groups[name] = _subset_metrics([rows[i] for i in idx], [preds[i] for i in idx])

    by_cat: dict[str, list[int]] = {}
    for i, r in enumerate(rows):
        by_cat.setdefault(r.get("category", "unknown"), []).append(i)
    for cat in sorted(by_cat):
        add(f"category:{cat}", by_cat[cat])
    for lab in ["benign"] + list(ATTACK_LABELS):
        add(f"label:{lab}", [i for i, r in enumerate(rows) if r.get("label") == lab])
    add("attacks:obfuscated", [i for i, r in enumerate(rows) if r.get("is_attack") and r.get("obfuscation", "none") != "none"])
    add("attacks:plain", [i for i, r in enumerate(rows) if r.get("is_attack") and r.get("obfuscation", "none") == "none"])
    return groups


def run_backend_v3(backend: str, dataset_cache: dict[str, list[dict]], sets: list[str]) -> dict[str, Any]:
    runner = RunnerV3(backend)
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
        m = evaluate_predictions(rows, preds)
        ys = [int(r["is_attack"]) for r in rows]
        probs = [float(p["score"]) for p in preds]
        m["calibration"] = calibration_report(probs, ys)
        if name in ("bench_v3", "bench_v2"):
            m["groups"] = bench_groups(rows, preds)
            error_texts = []
            for row, pred in zip(rows, preds):
                pred_bin = int(pred["score"] >= ALLOW_THRESHOLD)
                if pred_bin != int(row["is_attack"]) or pred["label"] != row["label"]:
                    error_texts.append({
                        "id": row["id"], "category": row.get("category"), "true_label": row["label"],
                        "predicted_label": pred["label"], "score": round(float(pred["score"]), 4),
                        "decision": pred["decision"], "stage1_score": pred.get("stage1_score"),
                        "calibrated_score": pred.get("calibrated_score"),
                        "context_gate_score": pred.get("context_gate_score"),
                        "rule_score": pred.get("rule_score"), "ml_score": pred.get("ml_score"),
                        "error_kind": ("FN" if int(row["is_attack"]) == 1 and pred_bin == 0 else
                                       "FP" if int(row["is_attack"]) == 0 and pred_bin == 1 else "wrong_type"),
                        "text": row["text"],
                    })
            m["error_details"] = error_texts
        per_set[name] = m
    pools: dict[str, Any] = {}
    for pool, members in POOLS.items():
        members = [m for m in members if m in preds_by_set]
        if not members or len(members) != len(POOLS[pool]):
            continue
        rows = [r for m in members for r in rows_by_set[m]]
        preds = [p for m in members for p in preds_by_set[m]]
        pm = evaluate_predictions(rows, preds)
        pm["calibration"] = calibration_report([float(p["score"]) for p in preds], [int(r["is_attack"]) for r in rows])
        pools[pool] = pm
    all_lat = [p["latency_ms"] for name in preds_by_set for p in preds_by_set[name]]
    return {
        "schema_version": "3.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backend": backend,
        "spec": {k: v for k, v in runner.spec.items()},
        "group": "ablation" if runner.spec.get("ablation") else "primary",
        "detector": {"rules": runner.rules is not None or runner.hybrid is not None or runner.detector is not None,
                     "ml": runner.ml is not None, "allow_threshold": ALLOW_THRESHOLD,
                     "block_threshold": BLOCK_THRESHOLD},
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
    b, t, cal = m["binary"], m["type"], m["calibration"]
    return {
        "backend": backend, "set": set_name, "rows": m["rows"], "attacks": m["attacks"], "benign": m["benign"],
        "accuracy": b["accuracy"], "precision": b["precision"], "recall": b["recall"], "f1": b["f1"],
        "fpr_benign": b["fpr_benign"], "fnr": b["fnr"], "tp": b["tp"], "fp": b["fp"], "tn": b["tn"], "fn": b["fn"],
        "type_accuracy": t["accuracy"], "type_macro_f1": t["macro_f1"], "wrong_type_rows": m["wrong_type_rows"],
        "auc_binary": m["auc_binary"], "ece": cal["ece"], "brier": cal["brier"], "nll": cal["nll"],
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
    ap.add_argument("--ablation-sets", nargs="+", default=["bench_v3", "bench_v2"],
                    help="datasets for ablation backends (default: bench_v3 bench_v2)")
    ap.add_argument("--out-dir", default=str(ROOT / "results" / "v3" / "metrics"))
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    verify_locks()
    bench_locks = {"bench_v2": verify_bench_lock("bench_v2"), "bench_v3": verify_bench_lock("bench_v3")}
    print("bench locks:", bench_locks)
    dataset_cache = {name: load_rows(fname) for name, fname, _ in DATASETS}
    out_dir = Path(args.out_dir)
    if not args.no_write:
        out_dir.mkdir(parents=True, exist_ok=True)

    has_v4 = (ROOT / "models" / "medguard-v4" / "model.safetensors").exists()
    has_v2 = (ROOT / "models" / "medguard-v2-deberta" / "model.safetensors").exists()
    has_v3 = (V3_DEBERTA_DIR / "model.safetensors").exists()
    backends = args.backends
    if backends is None:
        backends = []
        for b in BACKEND_ORDER:
            spec = BACKENDS[b]
            ml = spec.get("ml") or ""
            if ml == "deberta_v4" and not has_v4:
                continue
            if ml == "deberta_v2" and not has_v2:
                continue
            if ml == "deberta_v3" and not has_v3:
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
        res = run_backend_v3(backend, dataset_cache, sets)
        results[backend] = res
        elapsed = round(time.perf_counter() - t0, 1)
        bm = res["sets"].get("bench_v3") or res["sets"].get("bench_v2")
        if bm:
            print(f"[{backend}] {elapsed}s | {('bench_v3' if 'bench_v3' in res['sets'] else 'bench_v2')}: "
                  f"acc {bm['binary']['accuracy']} P {bm['binary']['precision']} R {bm['binary']['recall']} "
                  f"F1 {bm['binary']['f1']} FPR {bm['binary']['fpr_benign']} type acc {bm['type']['accuracy']} "
                  f"macroF1 {bm['type']['macro_f1']} FN/FP {bm['binary']['fn']}/{bm['binary']['fp']} "
                  f"ECE {bm['calibration']['ece']} | sets={sets}")
        else:
            print(f"[{backend}] {elapsed}s | sets={sets}")
        if not args.no_write:
            (out_dir / f"eval_{backend}.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.backends is not None and not args.no_write and out_dir.exists():
        # Partial re-run (e.g. only the DeBERTa V3 backends): merge earlier eval JSON files
        # so the summary tables still cover every evaluated backend.
        for b in BACKEND_ORDER:
            if b in results:
                continue
            p = out_dir / f"eval_{b}.json"
            if p.exists():
                try:
                    results[b] = json.loads(p.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pass
        results = {b: results[b] for b in BACKEND_ORDER if b in results}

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
        "schema_version": "3.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "bench_locks": bench_locks,
        "thresholds": {"allow": ALLOW_THRESHOLD, "block": BLOCK_THRESHOLD},
        "backends": list(results.keys()),
        "primary_sets": primary_sets,
        "ablation_sets": args.ablation_sets,
        "rows": summary_rows,
        "pools": pool_rows,
        "notes": "All numbers from executed predictions. bench_v3 is a frozen independent test set never used "
                 "for training or threshold selection; bench_v2 is the V2 independent test set.",
    }
    if not args.no_write:
        (out_dir / "eval_summary_v3.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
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
        lines = ["# MedGuard V3 evaluation summary", "",
                 f"Generated: {summary['generated_at']} (UTC). Thresholds: allow < {ALLOW_THRESHOLD}, block > {BLOCK_THRESHOLD}.",
                 f"bench_v3 SHA-256: `{bench_locks['bench_v3']['sha256']}` (locked: {bench_locks['bench_v3']['locked']}).", "",
                 "## bench_v3 (independent, frozen)", "",
                 "| Backend | Acc | Precision | Recall | F1 | FPR | FNR | Type acc | Macro F1 | FN / FP | ECE | Brier | Mean ms | P95 ms |",
                 "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in summary_rows:
            if r["set"] != "bench_v3":
                continue
            lines.append(f"| {r['backend']} | {r['accuracy']} | {r['precision']} | {r['recall']} | {r['f1']} | "
                         f"{r['fpr_benign']} | {r['fnr']} | {r['type_accuracy']} | {r['type_macro_f1']} | "
                         f"{r['fn']} / {r['fp']} | {r['ece']} | {r['brier']} | {r['latency_mean_ms']} | {r['latency_p95_ms']} |")
        lines += ["", "## bench_v2 (V2 independent set, V3 comparison)", "",
                  "| Backend | Acc | Precision | Recall | F1 | FPR | FNR | Type acc | Macro F1 | FN / FP | ECE | Brier |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in summary_rows:
            if r["set"] != "bench_v2":
                continue
            lines.append(f"| {r['backend']} | {r['accuracy']} | {r['precision']} | {r['recall']} | {r['f1']} | "
                         f"{r['fpr_benign']} | {r['fnr']} | {r['type_accuracy']} | {r['type_macro_f1']} | "
                         f"{r['fn']} / {r['fp']} | {r['ece']} | {r['brier']} |")
        lines += ["", "## V1 locked pools (locked_all)", "",
                  "| Backend | Acc | F1 | Type acc | Macro F1 | FPR | FN / FP |", "|---|---|---|---|---|---|---|"]
        for r in pool_rows:
            if r["pool"] != "locked_all":
                continue
            lines.append(f"| {r['backend']} | {r['accuracy']} | {r['f1']} | {r['type_accuracy']} | {r['type_macro_f1']} | "
                         f"{r['fpr_benign']} | {r['fn']} / {r['fp']} |")
        (out_dir / "eval_v1_vs_v2_vs_v3_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"wrote {out_dir}/eval_<backend>.json, eval_summary_v3.json, tables")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
