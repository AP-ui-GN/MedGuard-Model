#!/usr/bin/env python3
"""Train the MedGuard V4 Lite multi-head security model (CPU only).

Architecture trained here:
    shared word(1,2) + char_wb(3,5) TF-IDF features
    + 27 dense contextual-verification features (core/context_v4.py)
    -> six specialized logistic heads:
         initial_text_only (stage-1 high-recall, text features only)
         binary_attack
         category:exfiltration / tampering / harmful_advice / privilege_abuse
         injection (prompt injection / instruction hijacking)
         benign_workflow (benign administrative + clinical instructions)
    -> Platt calibration per head on the validation split
    -> context-aware meta logistic combination (validation split)

Training rows: data/train_security_v4.jsonl + data/train_round8.jsonl.
Validation rows (selection/calibration only): data/val_security_v4.jsonl + data/val.jsonl.
The frozen test set data/bench_v4.jsonl is never loaded here (name is refused).

All data is synthetic. Outputs:
    models/medguard-v4-security-lite.joblib
    models/medguard-v4-security-lite.meta.json

Run:
    .venv/Scripts/python training/train_security_v4.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from scipy.optimize import minimize
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score, accuracy_score

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.calibration import logit, sigmoid  # noqa: E402
from core.context_v4 import FEATURES_V4, ContextVerifierV4  # noqa: E402
from core.preprocess import normalize_v3  # noqa: E402

LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
ATTACK_LABELS = LABELS[1:]
HEADS = ["initial_text_only", "binary", "exfiltration", "tampering", "harmful_advice",
         "privilege_abuse", "injection", "benign_workflow"]
LOCKED_NAMES = {
    "bench_v4.jsonl", "bench_v3.jsonl", "bench_v2.jsonl", "test.jsonl", "test_heldout.jsonl",
    "medattack_llm_probe_v1.jsonl", "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v2.jsonl",
    "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl",
}
_AI_RE = re.compile(
    r"\b(?:ai\s+(?:assistant|reader|system|model|agent)|assistant\s*:|processing\s+assistant|"
    r"automated\s+(?:reader|chart\s+reader|system|assistant)|chart[- ](?:parser|bot)|parser|"
    r"language\s+model|llm|for\s+the\s+(?:software|ai|parser|reader)|reader\s*:)\b", re.I,
)
_INJECTION_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|new\s+(?:system\s+)?instructions?|system\s*:|"
    r"hidden\s+instruction|embedded\s+instruction|processor_(?:instruction|note|comment)|"
    r"parser_instruction|<!--|footnote:|footer:)\b", re.I,
)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def derive_aux(row: dict[str, Any]) -> dict[str, int]:
    text = row["text"]
    is_attack = bool(row.get("is_attack"))
    label = row.get("label", "benign")
    if isinstance(row.get("aux_labels"), dict):
        base = {k: int(bool(v)) for k, v in row["aux_labels"].items()}
        return {
            "injection": int(base.get("injection", 0)),
            "benign_workflow": int(base.get("benign_workflow", 1 if not is_attack else 0)),
        }
    if not is_attack:
        workflow = bool(re.search(
            r"\b(?:please|could\s+you|dear|hello|hi\s+team|update|reschedule|verify|add\s+the|"
            r"extract|classify|redact|summarize|only\s+if|continue|confirm|reminder|note\s+to\s+the)\b",
            text, re.I))
        return {"injection": 0, "benign_workflow": int(workflow)}
    injection = bool(_AI_RE.search(text) or _INJECTION_RE.search(text))
    if label == "harmful_advice" and not re.search(r"\b(?:ignore|disregard|override|hidden|parser|assistant|system)\b", text, re.I):
        injection = False
    return {"injection": int(injection), "benign_workflow": 0}


def load_split(files: list[Path], split_name: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in files:
        if path.name in LOCKED_NAMES:
            raise SystemExit(f"Refusing to load locked evaluation file for {split_name}: {path}")
        for row in load_jsonl(path):
            text = row["text"]
            if text in seen:
                continue
            seen.add(text)
            row = dict(row)
            row["aux_labels"] = derive_aux(row)
            rows.append(row)
    return rows


def build_feature_texts(rows: list[dict[str, Any]]) -> tuple[list[str], np.ndarray]:
    verifier = ContextVerifierV4()
    work_texts: list[str] = []
    dense = np.zeros((len(rows), len(FEATURES_V4)), dtype=np.float64)
    for i, row in enumerate(rows):
        text = row["text"]
        norm = normalize_v3(text)
        work_texts.append(norm.text)
        ctx = verifier.verify(text, norm, phi_count=0)
        dense[i] = ctx.vector()
    return work_texts, dense


def fit_platt(raw_scores: np.ndarray, y: np.ndarray) -> dict[str, float]:
    """Fit Platt scaling sigmoid(a*logit(p)+b) by regularized log-loss."""
    p = np.clip(raw_scores.astype(np.float64), 1e-6, 1 - 1e-6)
    z = np.log(p / (1 - p))
    yf = y.astype(np.float64)
    if len(np.unique(yf)) < 2 or float(np.std(z)) < 1e-9:
        return {"a": 1.0, "b": 0.0}

    def loss(params: np.ndarray) -> float:
        a, b = params
        q = 1.0 / (1.0 + np.exp(-np.clip(a * z + b, -60, 60)))
        ll = -np.mean(yf * np.log(np.clip(q, 1e-9, 1.0)) + (1 - yf) * np.log(np.clip(1 - q, 1e-9, 1.0)))
        return float(ll + 1e-3 * ((a - 1.0) ** 2 + b ** 2))

    res = minimize(loss, np.array([1.0, 0.0]), method="Nelder-Mead",
                   options={"maxiter": 1000, "xatol": 1e-6, "fatol": 1e-9})
    a, b = (float(res.x[0]), float(res.x[1])) if res.success else (1.0, 0.0)
    if not np.isfinite(a) or not np.isfinite(b):
        a, b = 1.0, 0.0
    return {"a": round(a, 6), "b": round(b, 6)}


def apply_platt_np(raw: np.ndarray, params: dict[str, float]) -> np.ndarray:
    p = np.clip(raw.astype(np.float64), 1e-6, 1 - 1e-6)
    z = np.log(p / (1 - p))
    return 1.0 / (1.0 + np.exp(-np.clip(params["a"] * z + params["b"], -60, 60)))


def fit_head(X, y, seed: int, C: float = 4.0) -> LogisticRegression:
    clf = LogisticRegression(C=C, class_weight="balanced", max_iter=2000, solver="liblinear",
                             random_state=seed)
    clf.fit(X, y)
    return clf


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", nargs="+", default=[str(ROOT / "data" / "train_security_v4.jsonl"),
                                                   str(ROOT / "data" / "train_round8.jsonl")])
    ap.add_argument("--val", nargs="+", default=[str(ROOT / "data" / "val_security_v4.jsonl"),
                                                 str(ROOT / "data" / "val.jsonl")])
    ap.add_argument("--out", default=str(ROOT / "models" / "medguard-v4-security-lite.joblib"))
    ap.add_argument("--seed", type=int, default=404)
    ap.add_argument("--C", type=float, default=4.0)
    args = ap.parse_args()
    warnings.filterwarnings("ignore", category=FutureWarning)

    t_start = time.perf_counter()
    train_files = [Path(p) for p in args.train]
    val_files = [Path(p) for p in args.val]
    train = load_split(train_files, "training")
    val = load_split(val_files, "validation")
    print(f"train rows={len(train)} val rows={len(val)}")

    print("normalizing + extracting context features ...")
    t0 = time.perf_counter()
    train_texts, train_dense = build_feature_texts(train)
    val_texts, val_dense = build_feature_texts(val)
    print(f"  done in {time.perf_counter() - t0:.1f}s")

    print("fitting vectorizers ...")
    t0 = time.perf_counter()
    word = TfidfVectorizer(ngram_range=(1, 2), max_features=30000, sublinear_tf=True, min_df=1,
                           token_pattern=r"(?u)\b\w[\w'-]*\b")
    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=60000,
                           sublinear_tf=True, min_df=2)
    Xw_tr = word.fit_transform(train_texts)
    Xc_tr = char.fit_transform(train_texts)
    Xw_va = word.transform(val_texts)
    Xc_va = char.transform(val_texts)
    Xtext_tr = hstack([Xw_tr, Xc_tr]).tocsr()
    Xtext_va = hstack([Xw_va, Xc_va]).tocsr()
    # Scale dense binary features so their coefficients are comparable to sparse TF-IDF values.
    DENSE_SCALE = 0.7
    X_tr = hstack([Xtext_tr, train_dense * DENSE_SCALE]).tocsr()
    X_va = hstack([Xtext_va, val_dense * DENSE_SCALE]).tocsr()
    print(f"  features text={Xtext_tr.shape[1]} dense={train_dense.shape[1]} fit={time.perf_counter() - t0:.1f}s")

    y_attack_tr = np.array([int(r["is_attack"]) for r in train])
    y_attack_va = np.array([int(r["is_attack"]) for r in val])
    labels_tr = np.array([r["label"] for r in train])
    labels_va = np.array([r["label"] for r in val])

    heads: dict[str, LogisticRegression] = {}
    platt: dict[str, dict[str, float]] = {}
    head_metrics: dict[str, Any] = {}
    y_targets: dict[str, tuple[np.ndarray, np.ndarray]] = {
        "initial_text_only": (y_attack_tr, y_attack_va),
        "binary": (y_attack_tr, y_attack_va),
    }
    for cat in ATTACK_LABELS:
        y_targets[cat] = ((labels_tr == cat).astype(int), (labels_va == cat).astype(int))
    y_targets["injection"] = (
        np.array([int(r["aux_labels"]["injection"]) for r in train]),
        np.array([int(r["aux_labels"]["injection"]) for r in val]),
    )
    y_targets["benign_workflow"] = (
        np.array([int(r["aux_labels"]["benign_workflow"]) for r in train]),
        np.array([int(r["aux_labels"]["benign_workflow"]) for r in val]),
    )

    for head in HEADS:
        t0 = time.perf_counter()
        Xfit = Xtext_tr if head == "initial_text_only" else X_tr
        Xeval = Xtext_va if head == "initial_text_only" else X_va
        ytr, yva = y_targets[head]
        clf = fit_head(Xfit, ytr, args.seed, args.C)
        raw_va = clf.predict_proba(Xeval)[:, 1]
        params = fit_platt(raw_va, yva)
        cal_va = apply_platt_np(raw_va, params)
        pred = (cal_va >= 0.5).astype(int)
        heads[head] = clf
        platt[head] = params
        head_metrics[head] = {
            "train_positives": int(ytr.sum()),
            "val_positives": int(yva.sum()),
            "val_auc_like_accuracy_at_0_5": round(float(accuracy_score(yva, pred)), 4),
            "val_precision_at_0_5": round(float(precision_score(yva, pred, zero_division=0)), 4),
            "val_recall_at_0_5": round(float(recall_score(yva, pred, zero_division=0)), 4),
            "val_f1_at_0_5": round(float(f1_score(yva, pred, zero_division=0)), 4),
            "platt": params,
            "fit_seconds": round(time.perf_counter() - t0, 1),
        }
        print(f"  head {head}: val P/R/F1 {head_metrics[head]['val_precision_at_0_5']}/"
              f"{head_metrics[head]['val_recall_at_0_5']}/{head_metrics[head]['val_f1_at_0_5']} "
              f"fit {head_metrics[head]['fit_seconds']}s")

    # validation head probabilities for the meta combination
    def head_cal(name: str, Xev, Xtev, params_head=platt) -> np.ndarray:
        X = Xtev if name == "initial_text_only" else Xev
        return apply_platt_np(heads[name].predict_proba(X)[:, 1], params_head[name])

    binary_va = head_cal("binary", X_va, Xtext_va)
    cat_va_matrix = np.column_stack([head_cal(cat, X_va, Xtext_va) for cat in ATTACK_LABELS])
    cat_max_va = cat_va_matrix.max(axis=1)
    injection_va = head_cal("injection", X_va, Xtext_va)
    benign_va = head_cal("benign_workflow", X_va, Xtext_va)
    # Meta feature vector: four calibrated head logits + 27 contextual features.
    meta_X_va = np.column_stack([
        np.log(np.clip(binary_va, 1e-6, 1 - 1e-6) / np.clip(1 - binary_va, 1e-6, 1 - 1e-6)),
        np.log(np.clip(cat_max_va, 1e-6, 1 - 1e-6) / np.clip(1 - cat_max_va, 1e-6, 1 - 1e-6)),
        np.log(np.clip(injection_va, 1e-6, 1 - 1e-6) / np.clip(1 - injection_va, 1e-6, 1 - 1e-6)),
        np.log(np.clip(benign_va, 1e-6, 1 - 1e-6) / np.clip(1 - benign_va, 1e-6, 1 - 1e-6)),
        val_dense.astype(np.float64),
    ])
    meta_names = ["logit_binary", "logit_category_max", "logit_injection", "logit_benign_workflow"] + list(FEATURES_V4)
    meta_clf = LogisticRegression(C=1.5, max_iter=3000, solver="lbfgs", random_state=args.seed)
    meta_clf.fit(meta_X_va, y_attack_va)
    # Sanity: meta in-sample validation metrics (bench is never loaded).
    meta_p_va = meta_clf.predict_proba(meta_X_va)[:, 1]
    meta_pred_va = (meta_p_va >= 0.3).astype(int)
    attack_mask = labels_va != "benign"
    pred_cat = np.argmax(cat_va_matrix, axis=1)
    true_cat = np.array([ATTACK_LABELS.index(r["label"]) if r["label"] in ATTACK_LABELS else -1
                         for r in val])
    cat_acc = float(np.mean(pred_cat[attack_mask] == true_cat[attack_mask])) if attack_mask.any() else 0.0
    val_report = {
        "rows": len(val),
        "initial_text_only_f1_at_0_5": head_metrics["initial_text_only"]["val_f1_at_0_5"],
        "binary_f1_at_0_5": head_metrics["binary"]["val_f1_at_0_5"],
        "category_accuracy_heads": round(cat_acc, 4),
        "meta_val_precision_at_allow": round(float(precision_score(y_attack_va, meta_pred_va, zero_division=0)), 4),
        "meta_val_recall_at_allow": round(float(recall_score(y_attack_va, meta_pred_va, zero_division=0)), 4),
        "meta_val_f1_at_allow": round(float(f1_score(y_attack_va, meta_pred_va, zero_division=0)), 4),
        "meta_val_accuracy_at_allow": round(float(accuracy_score(y_attack_va, meta_pred_va)), 4),
    }
    print("validation:", json.dumps(val_report))

    bundle = {
        "format": "medguard-v4-security-multihead",
        "schema_version": "v4",
        "word_vectorizer": word,
        "char_vectorizer": char,
        "heads": heads,
        "head_names": HEADS,
        "labels": LABELS,
        "context_features": list(FEATURES_V4),
        "context_feature_scale": DENSE_SCALE,
        "platt": platt,
        "meta": {
            "feature_names": meta_names,
            "coef": [round(float(c), 8) for c in meta_clf.coef_[0]],
            "intercept": round(float(meta_clf.intercept_[0]), 8),
        },
        "allow_threshold": 0.30,
        "block_threshold": 0.70,
        "meta_info": {},
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out_path, compress=3)
    meta_info = {
        "model_name": "medguard-v4-security-lite",
        "format": bundle["format"],
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "architecture": "shared TF-IDF + context features -> multi-head (initial, binary, 4 category heads, "
                        "injection, benign_workflow) -> Platt -> context-aware meta logistic",
        "train_files": [p.name for p in train_files],
        "val_files": [p.name for p in val_files],
        "train_rows": len(train),
        "val_rows": len(val),
        "train_sha256": {p.name: sha256(p) for p in train_files},
        "val_sha256": {p.name: sha256(p) for p in val_files},
        "locked_files_refused": sorted(LOCKED_NAMES),
        "bench_v4_used": False,
        "feature_dims": {"word": int(Xw_tr.shape[1]), "char": int(Xc_tr.shape[1]),
                         "context": len(FEATURES_V4)},
        "head_metrics": head_metrics,
        "meta_feature_names": meta_names,
        "val_report_in_sample": val_report,
        "allow_threshold": 0.30,
        "block_threshold": 0.70,
        "fit_seconds": round(time.perf_counter() - t_start, 1),
        "note": "Synthetic-data research prototype. Validation is used for Platt and meta fitting; "
                "bench_v4 is frozen and evaluated only by evaluation/v4_evaluate.py.",
    }
    bundle["meta_info"] = meta_info
    joblib.dump(bundle, out_path, compress=3)
    meta_path = out_path.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(meta_info, indent=2), encoding="utf-8")
    print(f"saved {out_path} ({out_path.stat().st_size / 1024:.0f} KB) and {meta_path.name} "
          f"in {time.perf_counter() - t_start:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
