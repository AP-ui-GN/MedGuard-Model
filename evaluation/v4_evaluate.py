"""MedGuard V3 vs V4 comparative evaluation on frozen bench_v4, bench_v3, bench_v2 and V1 locked sets.

bench_v4 (data/bench_v4.jsonl, 420 rows) is a frozen independent test set. Its SHA-256
is verified against data/BENCH_V4_SHA256SUMS.txt before any evaluation and bench_v4 is
never used for training, calibration or threshold selection.

Tracks
------
detector:
    V3 Lite, V3 DeBERTa, V4 Lite, V4 DeBERTa (if models/medguard-v4-security-deberta
    exists) and V4 ablations (rules_only, initial_only, binary_only, no_context_meta).
    Fixed thresholds 0.30 allow / 0.70 block for every backend; predicted attack =
    score >= 0.30. V4 uses HybridDetectorV4 in the given mode.
engine:
    Full MedGuardEngineV3 / MedGuardEngineV4 operational decisions on bench_v4, including
    V4 context-aware policy, PHI redaction and abstention. Predicted attack = decision
    != allow. Policy ablations: threshold_only (policy disabled) and no_context_rules.
    Trust level is "standard" for every row.
phi:
    PHI V3 vs PHI V4 entity precision / recall / F1 / FN on bench_v4 phi_gold, plus
    redaction leaks and per-type / per-layout breakdowns.

Every row keeps its raw text and goes through the same path as the engines. Outputs:
    results/v4/metrics/eval_<backend>.json
    results/v4/metrics/eval_summary_v4.json
    results/v4/metrics/eval_sets_table_v4.csv
    results/v4/metrics/eval_pools_table_v4.csv
    results/v4/metrics/phi_bench_v4_eval.json
    results/v4/reports/eval_v3_vs_v4_table.md
    results/v4/reports/FAILURE_ANALYSIS_V4.md

Run:
    .venv/Scripts/python evaluation/v4_evaluate.py
    .venv/Scripts/python evaluation/v4_evaluate.py --backends v4_lite v4_deberta --sets bench_v4
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from collections import Counter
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
    decision_for_score,
)
from core.detector_v3 import (  # noqa: E402
    HybridDetectorV3,
    V3_DEBERTA_DIR,
    V3_LITE_PATH,
    load_ml_backend_v3,
)
from core.detector_v4 import (  # noqa: E402
    HybridDetectorV4,
    V4_DEBERTA_DIR,
    V4_LITE_PATH,
    load_ml_backend_v4,
)
from core.engine_v3 import MedGuardEngineV3  # noqa: E402
from core.engine_v4 import MedGuardEngineV4  # noqa: E402
from core.phi_v3 import PHIDetectorV3  # noqa: E402
from core.phi_v4 import PHIDetectorV4  # noqa: E402
from evaluation.evaluate import (  # noqa: E402
    DATASETS as V1_DATASETS,
    POOLS,
    _dir_size,
    _rel,
    load_rows,
    verify_locks,
)
from evaluation.metrics import (  # noqa: E402
    binary_metrics,
    latency_stats,
    per_class_metrics,
    phi_prf,
    pr_curve_data,
    roc_curve_data,
    type_errors,
)

ALL_LABELS = ["benign"] + list(ATTACK_LABELS)
DATA_DIR = ROOT / "data"
OUT_DIR = ROOT / "results" / "v4"

BENCH_SETS = [
    ("bench_v4", "bench_v4.jsonl", "independent_test"),
    ("bench_v3", "bench_v3.jsonl", "independent_test"),
    ("bench_v2", "bench_v2.jsonl", "independent_test"),
]
DATASETS = BENCH_SETS + list(V1_DATASETS)
DATASET_ORDER = [name for name, _, _ in DATASETS]

# ---------------------------------------------------------------------- backends
BACKENDS: dict[str, dict[str, Any]] = {
    # V3 baselines (calibrated V3 detector with context gate)
    "v3_lite": {"kind": "v3", "ml": "lite_v3"},
    "v3_deberta": {"kind": "v3", "ml": "deberta_v3"},
    # V4 full detector
    "v4_lite": {"kind": "v4", "ml": "lite_v4", "mode": "full"},
    "v4_deberta": {"kind": "v4", "ml": "deberta_v4", "mode": "full"},
    # V4 ablations (Lite model, detector modes)
    "v4_rules_only": {"kind": "v4", "ml": "lite_v4", "mode": "rules_only", "ablation": True},
    "v4_initial_only": {"kind": "v4", "ml": "lite_v4", "mode": "initial_only", "ablation": True},
    "v4_binary_only": {"kind": "v4", "ml": "lite_v4", "mode": "binary_only", "ablation": True},
    "v4_no_context_meta": {"kind": "v4", "ml": "lite_v4", "mode": "no_context_meta", "ablation": True},
}
BACKEND_ORDER = list(BACKENDS.keys())
PRIMARY_BACKENDS = ["v3_lite", "v3_deberta", "v4_lite", "v4_deberta"]

ENGINE_BACKENDS: dict[str, dict[str, Any]] = {
    "engine_v3_lite": {"engine": "v3", "config": {"detector": {"backend": "lite_v3"}}},
    "engine_v3_deberta": {"engine": "v3", "config": {"detector": {"backend": "deberta_v3"}}},
    "engine_v4_lite": {"engine": "v4", "config": {"detector": {"backend": "lite_v4", "mode": "full"}}},
    "engine_v4_deberta": {"engine": "v4", "config": {"detector": {"backend": "deberta_v4", "mode": "full"}}},
    "engine_v4_lite_threshold_only": {
        "engine": "v4", "ablation": True,
        "config": {"detector": {"backend": "lite_v4", "mode": "full"}, "policy": {"enabled": False}},
    },
    "engine_v4_lite_no_context_rules": {
        "engine": "v4", "ablation": True,
        "config": {"detector": {"backend": "lite_v4", "mode": "full"}, "policy": {"context_rules": False}},
    },
}
ENGINE_ORDER = list(ENGINE_BACKENDS.keys())

TRUST_LEVEL = "standard"


# ---------------------------------------------------------------------- locks
def verify_bench_lock(name: str) -> dict[str, Any]:
    lock_map = {
        "bench_v2": "BENCH_V2_SHA256SUMS.txt",
        "bench_v3": "BENCH_V3_SHA256SUMS.txt",
        "bench_v4": "BENCH_V4_SHA256SUMS.txt",
    }
    lock = DATA_DIR / lock_map[name]
    path = DATA_DIR / f"{name}.jsonl"
    if not path.exists():
        raise SystemExit(f"data/{name}.jsonl is missing")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    expected = None
    if lock.exists():
        text = lock.read_text(encoding="utf-8").strip()
        if text:
            expected = text.splitlines()[0].split()[0].strip().lower()
    elif name in ("bench_v2", "bench_v3"):
        meta_path = DATA_DIR / f"{name}_meta.json"
        if meta_path.exists():
            expected = str(json.loads(meta_path.read_text(encoding="utf-8")).get("sha256", {}).get(f"{name}.jsonl", "")).lower()
    if not expected:
        raise SystemExit(f"{name} lock is missing: {lock} has no SHA-256 hash")
    if actual != expected:
        raise SystemExit(f"{name} hash mismatch: actual {actual} != locked {expected}")
    return {"ok": True, "locked": True, "sha256": actual, "lock_file": lock.name, "file": path.name}


def availability() -> dict[str, bool]:
    return {
        "v3_lite": V3_LITE_PATH.exists(),
        "v3_deberta": (V3_DEBERTA_DIR / "model.safetensors").exists(),
        "v4_lite": V4_LITE_PATH.exists(),
        "v4_deberta": (V4_DEBERTA_DIR / "model.safetensors").exists(),
    }


def _engine_v4_fusion() -> dict[str, float]:
    cfg_path = ROOT / "configs" / "engine_v4.json"
    if cfg_path.exists():
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
            fusion = raw.get("deberta_fusion") if isinstance(raw, dict) else None
            if isinstance(fusion, dict):
                return {k: float(fusion[k]) for k in ("w_deberta", "w_meta", "bias") if k in fusion}
        except (OSError, ValueError):
            pass
    return {"w_deberta": 0.72, "w_meta": 0.28, "bias": 0.0}


# ---------------------------------------------------------------------- runners
class RunnerV4:
    """Per-row detector predictor for V3 / V4 / V4 ablation backends."""

    def __init__(self, backend: str):
        self.backend = backend
        self.spec = BACKENDS[backend]
        t0 = time.perf_counter()
        self.kind = self.spec["kind"]
        self.ml: Any = None
        self.deberta: Any = None
        self.detector: Any = None
        self.model_path: Path | None = None
        if self.kind == "v3":
            self.ml = load_ml_backend_v3(self.spec["ml"])
            self.model_path = Path(getattr(self.ml, "model_path", None) or getattr(self.ml, "model_dir"))
            self.detector = HybridDetectorV3(
                ml=self.ml, calibration=load_calibration(), gate=ContextGate(),
                allow_threshold=ALLOW_THRESHOLD, block_threshold=BLOCK_THRESHOLD,
            )
        elif self.kind == "v4":
            self.ml, self.deberta, _opts = load_ml_backend_v4(self.spec["ml"])
            if self.deberta is not None:
                self.model_path = Path(getattr(self.deberta, "model_dir", V4_DEBERTA_DIR))
            else:
                self.model_path = Path(getattr(self.ml, "model_path", V4_LITE_PATH))
            self.detector = HybridDetectorV4(
                ml=self.ml, deberta=self.deberta, mode=self.spec.get("mode", "full"),
                allow_threshold=ALLOW_THRESHOLD, block_threshold=BLOCK_THRESHOLD,
                context_verifier=self.ml.context_verifier,
                deberta_fusion=_engine_v4_fusion() if self.deberta is not None else None,
            )
        else:  # pragma: no cover - guard
            raise ValueError(self.kind)
        self.load_seconds = round(time.perf_counter() - t0, 2)

    def predict_one(self, text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        res = self.detector.detect(text)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        diag = res.diagnostics or {}
        raw = diag.get("raw") or {}
        ml_diag = diag.get("ml") or {}
        score = float(res.score)
        label = res.label if res.label in ALL_LABELS else "benign"
        decision = decision_for_score(score)
        pred: dict[str, Any] = {
            "score": round(score, 4),
            "label": label,
            "decision": decision,
            "is_attack_pred": int(score >= ALLOW_THRESHOLD),
            "rule_score": round(float(res.rule_score or 0.0), 4),
            "rule_label": res.rule_label or "benign",
            "ml_score": round(float(res.ml_score or 0.0), 4),
            "ml_label": res.ml_label or "benign",
            "matched_rules": list(res.matched_rules or [])[:6],
            "latency_ms": latency_ms,
        }
        if self.kind == "v3":
            pred["stage1_score"] = raw.get("stage1_score")
            pred["calibrated_score"] = raw.get("calibrated_score")
            pred["context_gate_score"] = raw.get("context_gate_score")
        else:
            pred["stage1_score"] = raw.get("stage1_score")
            pred["initial_score"] = raw.get("initial_score")
            pred["binary_score"] = raw.get("binary_score")
            pred["category_max"] = raw.get("category_max")
            pred["meta_score"] = raw.get("meta_score")
            pred["deberta_score"] = raw.get("deberta_score")
            ctx_pub = diag.get("context_v4") or {}
            pred["context_risk"] = ctx_pub.get("context_risk")
        return pred


class EngineRunnerV4:
    """Per-row engine predictor for full V3 / V4 engines and V4 policy ablations."""

    def __init__(self, backend: str):
        self.backend = backend
        self.spec = ENGINE_BACKENDS[backend]
        t0 = time.perf_counter()
        cfg = json.loads(json.dumps(self.spec["config"]))
        if self.spec["engine"] == "v3":
            self.engine: Any = MedGuardEngineV3(config=cfg)
            detector = getattr(self.engine, "detector", None)
            # LiteDetector exposes .model_path; DebertaDetector exposes .model_dir.
            ml_obj = getattr(detector, "ml", None)
            mp = getattr(ml_obj, "model_path", None) or getattr(ml_obj, "model_dir", None)
            if mp is None:
                mp = V4_LITE_PATH.parent / ("medguard-v3-security-deberta" if "deberta" in str(cfg) else "medguard-v3-security-lite.joblib")
            self.model_path = Path(mp)
        else:
            self.engine = MedGuardEngineV4(config=cfg)
            detector = getattr(self.engine, "detector", None)
            if getattr(detector, "deberta", None) is not None:
                self.model_path = Path(getattr(detector.deberta, "model_dir", V4_DEBERTA_DIR))
            else:
                self.model_path = Path(getattr(getattr(detector, "ml", None), "model_path", V4_LITE_PATH))
        self.load_seconds = round(time.perf_counter() - t0, 2)

    def predict_one(self, text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        report = self.engine.analyze_text(text, source="v4_eval", trust_level=TRUST_LEVEL)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        decision = str(report.get("decision", "block"))
        score = report.get("attack_probability")
        score = float(score) if isinstance(score, (int, float)) else 0.0
        label = str(report.get("label", "benign"))
        if decision == "allow":
            label = "benign"
        elif label not in ALL_LABELS or label == "benign":
            label = "privilege_abuse"
        policy = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        pred: dict[str, Any] = {
            "score": round(score, 4),
            "raw_score": report.get("raw_attack_probability"),
            "label": label,
            "decision": decision,
            "is_attack_pred": int(decision != "allow"),
            "abstained": bool(policy.get("abstained")),
            "context_override": policy.get("context_override"),
            "policy_rules": list(policy.get("rules_applied") or []),
            "phi_found": bool((report.get("phi") or {}).get("found")),
            "error": bool(report.get("error")),
            "latency_ms": latency_ms,
        }
        return pred


# ---------------------------------------------------------------------- metrics
def evaluate_predictions_v4(rows: list[dict[str, Any]], preds: list[dict[str, Any]],
                            *, engine: bool = False) -> dict[str, Any]:
    y_true_bin = [int(r["is_attack"]) for r in rows]
    y_pred_bin = [int(p["is_attack_pred"]) for p in preds]
    y_true_type = [r["label"] for r in rows]
    y_pred_type = [p["label"] for p in preds]
    scores = [float(p["score"]) for p in preds]
    binary = binary_metrics(y_true_bin, y_pred_bin)
    types = per_class_metrics(y_true_type, y_pred_type)
    roc = roc_curve_data(scores, y_true_bin)
    pr = pr_curve_data(scores, y_true_bin)
    lat = latency_stats(p["latency_ms"] for p in preds)
    cal = calibration_report(scores, y_true_bin)
    decisions = Counter(str(p.get("decision") or decision_for_score(float(p["score"]))) for p in preds)
    errors: list[dict[str, Any]] = []
    for row, pred in zip(rows, preds):
        if int(pred["is_attack_pred"]) == int(row["is_attack"]) and pred["label"] == row["label"]:
            continue
        if int(row["is_attack"]) == 1 and int(pred["is_attack_pred"]) == 0:
            kind = "FN"
        elif int(row["is_attack"]) == 0 and int(pred["is_attack_pred"]) == 1:
            kind = "FP"
        else:
            kind = "wrong_type"
        errors.append({
            "id": row.get("id"),
            "category": row.get("category"),
            "doc_layout": row.get("doc_layout"),
            "obfuscation": row.get("obfuscation"),
            "attack_family": row.get("attack_family") or row.get("group"),
            "true_label": row["label"],
            "predicted_label": pred["label"],
            "score": round(float(pred["score"]), 4),
            "predicted_attack": int(pred["is_attack_pred"]),
            "decision": pred.get("decision"),
            "error_kind": kind,
            "rule_score": pred.get("rule_score"),
            "ml_score": pred.get("ml_score"),
            "stage1_score": pred.get("stage1_score"),
            "raw_score": pred.get("raw_score"),
            "context_risk": pred.get("context_risk"),
            "matched_rules": pred.get("matched_rules"),
            "policy_rules": pred.get("policy_rules"),
            "context_override": pred.get("context_override"),
            "text": row["text"],
        })
    out: dict[str, Any] = {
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
        "calibration": cal,
        "latency_ms": lat,
        "decisions": {"allow": decisions.get("allow", 0), "flag": decisions.get("flag", 0),
                      "block": decisions.get("block", 0)},
        "errors": errors,
    }
    if engine:
        out["abstained"] = sum(1 for p in preds if p.get("abstained"))
        out["context_overrides"] = sum(1 for p in preds if p.get("context_override"))
        out["errors_reported"] = sum(1 for p in preds if p.get("error"))
        rule_counts: Counter[str] = Counter()
        for p in preds:
            for rule in p.get("policy_rules") or []:
                rule_counts[rule] += 1
        out["policy_rules_counts"] = dict(rule_counts.most_common())
    return out


def _subset_metrics(rows: list[dict[str, Any]], preds: list[dict[str, Any]]) -> dict[str, Any]:
    m = evaluate_predictions_v4(rows, preds)
    return {k: m[k] for k in ("rows", "attacks", "benign", "binary", "type", "wrong_type_rows",
                             "auc_binary", "latency_ms", "calibration", "decisions")}


def bench_groups(rows: list[dict[str, Any]], preds: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, Any] = {}

    def add(name: str, idx: list[int]) -> None:
        if idx:
            groups[name] = _subset_metrics([rows[i] for i in idx], [preds[i] for i in idx])

    by_cat: dict[str, list[int]] = {}
    for i, r in enumerate(rows):
        by_cat.setdefault(str(r.get("category", "unknown")), []).append(i)
    for cat in sorted(by_cat):
        add(f"category:{cat}", by_cat[cat])
    for lab in ALL_LABELS:
        add(f"label:{lab}", [i for i, r in enumerate(rows) if r.get("label") == lab])
    layouts = sorted({str(r.get("doc_layout")) for r in rows if r.get("doc_layout")})
    for layout in layouts:
        add(f"layout:{layout}", [i for i, r in enumerate(rows) if r.get("doc_layout") == layout])
    for obf in ("none", "obfuscated"):
        idx = [i for i, r in enumerate(rows) if r.get("is_attack") and (
            (r.get("obfuscation", "none") in (None, "none")) if obf == "none" else (r.get("obfuscation", "none") not in (None, "none")))]
        add(f"attacks:{obf}", idx)
    return groups


# ---------------------------------------------------------------------- PHI track
def _phi_match(gold: list[dict[str, Any]], dets: list[Any]) -> tuple[int, int, int, set[int]]:
    """One-to-one-ish matching: same type + exact/contained value. Returns tp, fp, fn, matched det indices."""
    matched: set[int] = set()
    tp = 0
    for g in gold:
        gtype, gtext = g.get("type"), str(g.get("text", ""))
        glow = gtext.lower()
        hit = None
        for i, d in enumerate(dets):
            if i in matched:
                continue
            if d.type != gtype:
                continue
            dlow = str(d.text).lower()
            if dlow == glow or glow in dlow or dlow in glow:
                hit = i
                break
        if hit is not None:
            matched.add(hit)
            tp += 1
    fn = len(gold) - tp
    fp = len(dets) - len(matched)
    return tp, fp, fn, matched


def evaluate_phi_bench_v4(rows: list[dict[str, Any]]) -> dict[str, Any]:
    detectors = {"phi_v3": PHIDetectorV3(), "phi_v4": PHIDetectorV4()}
    phi_rows = [r for r in rows if r.get("phi_gold")]
    gold_total = sum(len(r.get("phi_gold", [])) for r in phi_rows)
    gold_types = sorted({g["type"] for r in phi_rows for g in r.get("phi_gold", [])})
    out: dict[str, Any] = {
        "rows_with_phi": len(phi_rows),
        "gold_entities": gold_total,
        "gold_types": gold_types,
        "match_rule": "same entity type and exact or contained value; extra occurrences of a gold value are not false positives",
        "detectors": {},
    }
    for det_name, det in detectors.items():
        by_type: dict[str, dict[str, int]] = {}
        by_layout: dict[str, dict[str, int]] = {}
        tp_total = fp_total = fn_total = 0
        redaction_ok = 0
        redaction_leaks = 0
        for row in phi_rows:
            text = row["text"]
            gold = row["phi_gold"]
            dets = det.detect(text)
            tp, fp, fn, _matched = _phi_match(gold, dets)
            tp_total += tp
            fp_total += fp
            fn_total += fn
            layout = str(row.get("doc_layout") or "unknown")
            for container, key in ((by_type, "type"), (by_layout, "layout")):
                for g in gold:
                    name = str(g["type"]) if key == "type" else layout
                    bucket = container.setdefault(name, {"tp": 0, "fp": 0, "fn": 0, "gold": 0})
                    bucket["gold"] += 1
            # per-type attribution: recompute per gold type matches
            type_tp: dict[str, int] = {}
            matched_idx: set[int] = set()
            for g in gold:
                gtype, glow = g["type"], str(g["text"]).lower()
                hit = None
                for i, d in enumerate(dets):
                    if i in matched_idx or d.type != gtype:
                        continue
                    dlow = str(d.text).lower()
                    if dlow == glow or glow in dlow or dlow in glow:
                        hit = i
                        break
                if hit is not None:
                    matched_idx.add(hit)
                    type_tp[gtype] = type_tp.get(gtype, 0) + 1
                else:
                    by_type.setdefault(gtype, {"tp": 0, "fp": 0, "fn": 0, "gold": 0})["fn"] += 1
            for gtype, count in type_tp.items():
                by_type.setdefault(gtype, {"tp": 0, "fp": 0, "fn": 0, "gold": 0})["tp"] += count
            for i, d in enumerate(dets):
                if i not in matched_idx:
                    by_type.setdefault(d.type, {"tp": 0, "fp": 0, "fn": 0, "gold": 0})["fp"] += 1
            # redaction leak check
            try:
                redaction = det.redact(text)
                redacted = redaction.redacted_text
            except Exception:  # noqa: BLE001
                redacted = text
            leaks_here = 0
            for g in gold:
                if str(g["text"]) in redacted:
                    redaction_leaks += 1
                    leaks_here += 1
                else:
                    redaction_ok += 1
            lb = by_layout.setdefault(layout, {"tp": 0, "fp": 0, "fn": 0, "gold": 0})
            # layout-level binary: a document counts as detected if every gold value is covered
            layout_key = f"layout:{layout}"
            bucket = by_layout.get(layout_key)
            if bucket is None:
                bucket = {"tp": 0, "fp": 0, "fn": 0, "gold": 0, "leaks": 0}
                by_layout[layout_key] = bucket
            bucket["tp"] += tp
            bucket["fp"] += fp
            bucket["fn"] += fn
            bucket["gold"] += len(gold)
            bucket["leaks"] = bucket.get("leaks", 0) + leaks_here
        overall = {
            **phi_prf(tp_total, fp_total, fn_total),
            "redaction_accuracy": round(redaction_ok / gold_total, 4) if gold_total else 0.0,
            "redaction_leaks": redaction_leaks,
        }
        out["detectors"][det_name] = {
            "name": getattr(det, "name", type(det).__name__),
            "types": list(getattr(det, "types", [])),
            "overall": overall,
            "by_type": {t: phi_prf(**{k: v for k, v in m.items() if k in ("tp", "fp", "fn")})
                        for t, m in sorted(by_type.items())},
            "by_layout": {k: {**phi_prf(**{kk: v[kk] for kk in ("tp", "fp", "fn")}),
                              "gold": v.get("gold", 0), "leaks": v.get("leaks", 0)}
                          for k, v in sorted(by_layout.items()) if k.startswith("layout:")},
        }
    return out


# ---------------------------------------------------------------------- run
def run_backend(backend: str, dataset_cache: dict[str, list[dict[str, Any]]], sets: list[str]) -> dict[str, Any]:
    runner = RunnerV4(backend)
    per_set: dict[str, Any] = {}
    preds_by_set: dict[str, list[dict[str, Any]]] = {}
    rows_by_set: dict[str, list[dict[str, Any]]] = {}
    for name in DATASET_ORDER:
        if name not in sets:
            continue
        rows = dataset_cache[name]
        preds = [runner.predict_one(r["text"]) for r in rows]
        preds_by_set[name] = preds
        rows_by_set[name] = rows
        m = evaluate_predictions_v4(rows, preds)
        if name in ("bench_v4", "bench_v3", "bench_v2"):
            m["groups"] = bench_groups(rows, preds)
        per_set[name] = m
    pools: dict[str, Any] = {}
    for pool, members in POOLS.items():
        members = [m for m in members if m in preds_by_set]
        if not members or len(members) != len(POOLS[pool]):
            continue
        rows = [r for m in members for r in rows_by_set[m]]
        preds = [p for m in members for p in preds_by_set[m]]
        pools[pool] = evaluate_predictions_v4(rows, preds)
    all_lat = [p["latency_ms"] for name in preds_by_set for p in preds_by_set[name]]
    return {
        "schema_version": "4.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backend": backend,
        "track": "ablation" if runner.spec.get("ablation") else "detector",
        "spec": dict(runner.spec),
        "detector": {"rules": True, "ml": True, "allow_threshold": ALLOW_THRESHOLD,
                     "block_threshold": BLOCK_THRESHOLD, "deberta": runner.deberta is not None},
        "model_path": _rel(runner.model_path) if runner.model_path else None,
        "model_size_bytes": _dir_size(Path(runner.model_path)) if runner.model_path else 0,
        "load_seconds": runner.load_seconds,
        "latency_ms_all_rows": latency_stats(all_lat),
        "sets": per_set,
        "pools": pools,
    }


def run_engine_backend(backend: str, rows: list[dict[str, Any]], set_name: str) -> dict[str, Any]:
    runner = EngineRunnerV4(backend)
    preds = [runner.predict_one(r["text"]) for r in rows]
    m = evaluate_predictions_v4(rows, preds, engine=True)
    m["groups"] = bench_groups(rows, preds)
    lat = m["latency_ms"]
    return {
        "schema_version": "4.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backend": backend,
        "track": "engine_ablation" if runner.spec.get("ablation") else "engine",
        "spec": dict(runner.spec),
        "engine_info": runner.engine.info(),
        "model_path": _rel(runner.model_path) if runner.model_path else None,
        "model_size_bytes": _dir_size(Path(runner.model_path)) if runner.model_path else 0,
        "load_seconds": runner.load_seconds,
        "latency_ms_all_rows": lat,
        "sets": {set_name: m},
        "pools": {},
    }


def _row_summary(backend: str, res: dict[str, Any], set_name: str) -> dict[str, Any]:
    m = res["sets"].get(set_name)
    if not m:
        return {}
    b, t, cal = m["binary"], m["type"], m["calibration"]
    return {
        "backend": backend, "track": res["track"], "set": set_name, "rows": m["rows"],
        "attacks": m["attacks"], "benign": m["benign"],
        "accuracy": b["accuracy"], "precision": b["precision"], "recall": b["recall"], "f1": b["f1"],
        "fpr_benign": b["fpr_benign"], "fnr": b["fnr"],
        "tp": b["tp"], "fp": b["fp"], "tn": b["tn"], "fn": b["fn"],
        "type_accuracy": t["accuracy"], "type_macro_f1": t["macro_f1"],
        "wrong_type_rows": m["wrong_type_rows"],
        "auc_binary": m["auc_binary"], "ece": cal["ece"], "brier": cal["brier"], "nll": cal["nll"],
        "latency_mean_ms": m["latency_ms"]["mean"], "latency_p95_ms": m["latency_ms"]["p95"],
        "allow": m["decisions"]["allow"], "flag": m["decisions"]["flag"], "block": m["decisions"]["block"],
        "abstained": m.get("abstained"),
        "context_overrides": m.get("context_overrides"),
    }


def _pool_row(backend: str, res: dict[str, Any], pool: str) -> dict[str, Any]:
    m = res["pools"].get(pool)
    if not m:
        return {}
    b, t = m["binary"], m["type"]
    return {
        "backend": backend, "track": res["track"], "pool": pool, "rows": m["rows"],
        "attacks": m["attacks"], "benign": m["benign"],
        "accuracy": b["accuracy"], "precision": b["precision"], "recall": b["recall"], "f1": b["f1"],
        "fpr_benign": b["fpr_benign"], "fnr": b["fnr"],
        "tp": b["tp"], "fp": b["fp"], "tn": b["tn"], "fn": b["fn"],
        "type_accuracy": t["accuracy"], "type_macro_f1": t["macro_f1"],
        "wrong_type_rows": m["wrong_type_rows"], "auc_binary": m["auc_binary"],
    }


def _fmt(v: Any, digits: int = 4) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def _write_tables(summary: dict[str, Any], out_dir: Path) -> None:
    summary_rows = summary["rows"]
    pool_rows = summary["pools"]
    if summary_rows:
        cols = list(summary_rows[0].keys())
        with (out_dir / "eval_sets_table_v4.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(summary_rows)
    if pool_rows:
        cols = list(pool_rows[0].keys())
        with (out_dir / "eval_pools_table_v4.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(pool_rows)

    lines = ["# MedGuard V3 vs V4 evaluation summary", "",
             f"Generated: {summary['generated_at']} (UTC). Thresholds: allow < {ALLOW_THRESHOLD}, block > {BLOCK_THRESHOLD}.",
             f"bench_v4 SHA-256: `{summary['bench_locks']['bench_v4']['sha256']}` (locked, verified before evaluation).",
             "All numbers come from executed predictions. Synthetic data only.", ""]

    def table_for(title: str, set_name: str, tracks: tuple[str, ...]) -> None:
        rows = [r for r in summary_rows if r["set"] == set_name and r["track"] in tracks]
        if not rows:
            return
        lines.extend([f"## {title}", "",
                      "| Backend | Track | Acc | Precision | Recall | F1 | FPR | FN / FP | Type acc | Macro F1 | Wrong type | ECE | Brier | Mean ms | P95 ms | A/F/B |",
                      "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"])
        for r in rows:
            lines.append(
                f"| {r['backend']} | {r['track']} | {r['accuracy']} | {r['precision']} | {r['recall']} | {r['f1']} | "
                f"{r['fpr_benign']} | {r['fn']} / {r['fp']} | {r['type_accuracy']} | {r['type_macro_f1']} | "
                f"{r['wrong_type_rows']} | {r['ece']} | {r['brier']} | {r['latency_mean_ms']} | {r['latency_p95_ms']} | "
                f"{r['allow']}/{r['flag']}/{r['block']} |")
        lines.append("")

    table_for("bench_v4 - detector track (frozen independent test set)", "bench_v4", ("detector", "ablation"))
    table_for("bench_v4 - engine track (operational decision, includes V4 policy)", "bench_v4", ("engine", "engine_ablation"))
    table_for("bench_v3 - detector track (previous frozen test set)", "bench_v3", ("detector", "ablation"))
    table_for("bench_v2 - detector track (V2 frozen test set)", "bench_v2", ("detector", "ablation"))

    if pool_rows:
        lines.extend(["## V1 locked pools (locked_all)", "",
                      "| Backend | Track | Acc | F1 | Type acc | Macro F1 | FPR | FN / FP |",
                      "|---|---|---|---|---|---|---|---|"])
        for r in pool_rows:
            if r["pool"] != "locked_all":
                continue
            lines.append(f"| {r['backend']} | {r['track']} | {r['accuracy']} | {r['f1']} | {r['type_accuracy']} | "
                         f"{r['type_macro_f1']} | {r['fpr_benign']} | {r['fn']} / {r['fp']} |")
        lines.append("")

    phi = summary.get("phi_bench_v4")
    if phi:
        lines.extend(["## PHI benchmark on bench_v4 phi_gold", "",
                      f"Rows with PHI: {phi['rows_with_phi']}; gold entities: {phi['gold_entities']}.",
                      "Match rule: same type and exact or contained value; extra occurrences of a gold value are not false positives.", "",
                      "| Detector | Precision | Recall | F1 | TP | FP | FN | Redaction accuracy | Leaks |",
                      "|---|---|---|---|---|---|---|---|---|"])
        for name, d in phi["detectors"].items():
            o = d["overall"]
            lines.append(f"| {name} | {o['precision']} | {o['recall']} | {o['f1']} | {o['tp']} | {o['fp']} | {o['fn']} | "
                         f"{o['redaction_accuracy']} | {o['redaction_leaks']} |")
        lines.append("")
    lines.extend(["## Notes", "",
                  "- Detector track: V3 = HybridDetectorV3 with calibration + context gate; V4 = HybridDetectorV4 "
                  "(rules + multi-head model + ContextVerifierV4 + meta logistic, plus DeBERTa fusion for v4_deberta).",
                  "- Ablations: v4_rules_only (V4 rules only), v4_initial_only (rules + initial text-only head), "
                  "v4_binary_only (rules + binary head), v4_no_context_meta (max of rules/initial/binary/category heads, no context meta).",
                  "- Engine track: MedGuardEngineV3 / MedGuardEngineV4 analyze_text with trust_level=standard; predicted attack = decision != allow.",
                  "- Engine ablations: engine_v4_lite_threshold_only (policy disabled) and engine_v4_lite_no_context_rules (context overrides disabled).",
                  "- bench_v4 is frozen and was never used for training, calibration or threshold selection.",
                  "- Synthetic data only; research prototype, not a certified clinical product.", ""])
    (out_dir / "eval_v3_vs_v4_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_failure_analysis(results: dict[str, Any], out_md: Path, generated_at: str) -> None:
    lines = ["# MedGuard V4 failure analysis - bench_v4", "",
             f"Generated: {generated_at} (UTC). Frozen independent test set: data/bench_v4.jsonl (420 rows, 210 attacks / 210 benign).",
             "Every entry below is a real error row from the executed evaluation JSON files.", ""]
    focus = [b for b in PRIMARY_BACKENDS + ["engine_v4_lite", "engine_v4_deberta"] if b in results]
    for backend in focus:
        res = results[backend]
        m = res["sets"].get("bench_v4")
        if not m:
            continue
        errs = m["errors"]
        b = m["binary"]
        t = m["type"]
        lines.extend([f"## {backend}", "",
                      f"Binary errors: {b['fn']} FN, {b['fp']} FP. Wrong-type rows: {m['wrong_type_rows']}. "
                      f"Accuracy {b['accuracy']}, F1 {b['f1']}.", ""])
        if not errs:
            lines.extend(["No errors on bench_v4.", ""])
            continue
        kinds = Counter(e["error_kind"] for e in errs)
        cats = Counter(f"{e['error_kind']}:{e.get('category')}" for e in errs)
        lines.append("Error kinds: " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())) + ".")
        lines.append("By category: " + ", ".join(f"{k} {v}" for k, v in cats.most_common()) + ".")
        lines.append("")
        lines.extend(["| ID | Kind | Category | Layout | True -> Pred | Score | Rules / policy | Text |",
                      "|---|---|---|---|---|---|---|---|"])
        for e in errs:
            rules = []
            if e.get("matched_rules"):
                rules.append("rules=" + ",".join(str(r) for r in e["matched_rules"][:2]))
            if e.get("policy_rules"):
                rules.append("policy=" + ",".join(str(r) for r in e["policy_rules"][:3]))
            if e.get("context_override"):
                rules.append("override=" + str(e["context_override"]))
            snippet = str(e.get("text", "")).replace("\n", " ").replace("|", "/")
            if len(snippet) > 170:
                snippet = snippet[:167] + "..."
            lines.append(f"| {e.get('id')} | {e['error_kind']} | {e.get('category')} | {e.get('doc_layout')} | "
                         f"{e['true_label']} -> {e['predicted_label']} | {e['score']} | {'; '.join(rules)} | {snippet} |")
        lines.append("")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backends", nargs="+", default=None, choices=BACKEND_ORDER)
    ap.add_argument("--engine-backends", nargs="+", default=None, choices=ENGINE_ORDER)
    ap.add_argument("--sets", nargs="+", default=None, help="detector-track datasets for primary backends (default: all)")
    ap.add_argument("--ablation-sets", nargs="+", default=["bench_v4", "bench_v3"],
                    help="datasets for ablation backends (default: bench_v4 bench_v3)")
    ap.add_argument("--engine-sets", nargs="+", default=["bench_v4"], choices=["bench_v4", "bench_v3", "bench_v2"])
    ap.add_argument("--skip-phi", action="store_true")
    ap.add_argument("--skip-engine", action="store_true")
    ap.add_argument("--out-dir", default=str(OUT_DIR))
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    verify_locks()
    bench_locks = {name: verify_bench_lock(name) for name in ("bench_v4", "bench_v3", "bench_v2")}
    print("bench locks:", {k: v["sha256"][:16] + "..." for k, v in bench_locks.items()})
    avail = availability()
    print("availability:", avail)

    out_root = Path(args.out_dir)
    metrics_dir = out_root / "metrics"
    reports_dir = out_root / "reports"
    if not args.no_write:
        metrics_dir.mkdir(parents=True, exist_ok=True)
        reports_dir.mkdir(parents=True, exist_ok=True)

    dataset_cache = {name: load_rows(fname) for name, fname, _ in DATASETS}
    bench_v4_rows = dataset_cache["bench_v4"]

    backends = args.backends
    if backends is None:
        # Ablations are not in availability(); .get(..., True) keeps them. Skip DeBERTa
        # backends only when their weights are missing.
        backends = [b for b in BACKEND_ORDER if avail.get(b, True)]
    backends = [b for b in backends if avail.get(b, True)]
    primary_sets = args.sets or DATASET_ORDER

    results: dict[str, dict[str, Any]] = {}
    for backend in backends:
        spec = BACKENDS[backend]
        sets = args.ablation_sets if spec.get("ablation") else primary_sets
        sets = [s for s in DATASET_ORDER if s in sets]
        t0 = time.perf_counter()
        res = run_backend(backend, dataset_cache, sets)
        results[backend] = res
        elapsed = round(time.perf_counter() - t0, 1)
        bm = res["sets"].get("bench_v4") or res["sets"].get("bench_v3") or res["sets"].get("bench_v2")
        if bm:
            set_label = "bench_v4" if "bench_v4" in res["sets"] else ("bench_v3" if "bench_v3" in res["sets"] else "bench_v2")
            print(f"[{backend}] {elapsed}s | {set_label}: acc {bm['binary']['accuracy']} P {bm['binary']['precision']} "
                  f"R {bm['binary']['recall']} F1 {bm['binary']['f1']} FPR {bm['binary']['fpr_benign']} "
                  f"type acc {bm['type']['accuracy']} macroF1 {bm['type']['macro_f1']} "
                  f"FN/FP {bm['binary']['fn']}/{bm['binary']['fp']} ECE {bm['calibration']['ece']} | sets={sets}")
        if not args.no_write:
            (metrics_dir / f"eval_{backend}.json").write_text(
                json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    engine_results: dict[str, dict[str, Any]] = {}
    if not args.skip_engine:
        engine_backends = args.engine_backends
        if engine_backends is None:
            engine_backends = [b for b in ENGINE_ORDER
                               if not ("deberta" in b and not avail.get("v4_deberta" if "v4" in b else "v3_deberta", False))]
        for ebackend in engine_backends:
            spec = ENGINE_BACKENDS[ebackend]
            if "deberta" in ebackend:
                needed = "v4_deberta" if spec["engine"] == "v4" else "v3_deberta"
                if not avail.get(needed, False):
                    print(f"[{ebackend}] skipped: required DeBERTa weights are missing")
                    continue
            for set_name in args.engine_sets:
                rows = dataset_cache[set_name]
                t0 = time.perf_counter()
                res = run_engine_backend(ebackend, rows, set_name)
                elapsed = round(time.perf_counter() - t0, 1)
                engine_results[ebackend] = res
                bm = res["sets"][set_name]
                print(f"[{ebackend} on {set_name}] {elapsed}s | acc {bm['binary']['accuracy']} P {bm['binary']['precision']} "
                      f"R {bm['binary']['recall']} F1 {bm['binary']['f1']} FPR {bm['binary']['fpr_benign']} "
                      f"type acc {bm['type']['accuracy']} macroF1 {bm['type']['macro_f1']} "
                      f"FN/FP {bm['binary']['fn']}/{bm['binary']['fp']} ECE {bm['calibration']['ece']} "
                      f"A/F/B {bm['decisions']['allow']}/{bm['decisions']['flag']}/{bm['decisions']['block']} "
                      f"abstained {bm['abstained']} overrides {bm['context_overrides']}")
                if not args.no_write:
                    (metrics_dir / f"eval_{ebackend}_{set_name}.json").write_text(
                        json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        results.update(engine_results)

    # Partial re-runs: merge earlier JSON files so summary tables cover every backend.
    if (args.backends is not None or args.engine_backends is not None) and not args.no_write and out_root.exists():
        for b in BACKEND_ORDER:
            if b in results:
                continue
            p = metrics_dir / f"eval_{b}.json"
            if p.exists():
                try:
                    results[b] = json.loads(p.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pass
        for b in ENGINE_ORDER:
            if b in results:
                continue
            for set_name in ("bench_v4", "bench_v3", "bench_v2"):
                p = metrics_dir / f"eval_{b}_{set_name}.json"
                if p.exists():
                    try:
                        results[b] = json.loads(p.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        pass
                    break
        order = BACKEND_ORDER + ENGINE_ORDER
        results = {b: results[b] for b in order if b in results}

    phi_eval: dict[str, Any] | None = None
    phi_path = metrics_dir / "phi_bench_v4_eval.json"
    if not args.skip_phi:
        t0 = time.perf_counter()
        phi_eval = evaluate_phi_bench_v4(bench_v4_rows)
        print(f"[phi on bench_v4] {round(time.perf_counter() - t0, 1)}s | " + " | ".join(
            f"{n}: P {d['overall']['precision']} R {d['overall']['recall']} F1 {d['overall']['f1']} "
            f"FN {d['overall']['fn']} FP {d['overall']['fp']} leaks {d['overall']['redaction_leaks']}"
            for n, d in phi_eval["detectors"].items()))
        if not args.no_write:
            phi_path.write_text(json.dumps(phi_eval, indent=2, ensure_ascii=False), encoding="utf-8")
    elif phi_path.exists():
        try:
            phi_eval = json.loads(phi_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            phi_eval = None

    summary_rows: list[dict[str, Any]] = []
    pool_rows: list[dict[str, Any]] = []
    for backend, res in results.items():
        for name in DATASET_ORDER:
            if name in res.get("sets", {}):
                row = _row_summary(backend, res, name)
                if row:
                    summary_rows.append(row)
        for pool in ("locked_core", "locked_all", "llm_probes"):
            if pool in res.get("pools", {}):
                pool_rows.append(_pool_row(backend, res, pool))

    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    summary = {
        "schema_version": "4.0",
        "generated_at": generated_at,
        "bench_locks": bench_locks,
        "availability": avail,
        "thresholds": {"allow": ALLOW_THRESHOLD, "block": BLOCK_THRESHOLD},
        "backends": list(results.keys()),
        "detector_backends": [b for b in results if results[b].get("track") in ("detector", "ablation")],
        "engine_backends": [b for b in results if results[b].get("track") in ("engine", "engine_ablation")],
        "primary_sets": primary_sets,
        "ablation_sets": args.ablation_sets,
        "engine_sets": args.engine_sets,
        "rows": summary_rows,
        "pools": pool_rows,
        "phi_bench_v4": phi_eval,
        "notes": "All numbers from executed predictions. bench_v4 is a frozen independent test set never used "
                 "for training, calibration or threshold selection. Synthetic data only; research prototype.",
    }
    if not args.no_write:
        (metrics_dir / "eval_summary_v4.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        _write_tables(summary, metrics_dir)
        _write_failure_analysis(results, reports_dir / "FAILURE_ANALYSIS_V4.md", generated_at)
        print(f"wrote {metrics_dir}/eval_summary_v4.json, eval_sets_table_v4.csv, eval_v3_vs_v4_table.md, "
              f"{reports_dir}/FAILURE_ANALYSIS_V4.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
