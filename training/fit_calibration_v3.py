#!/usr/bin/env python3
"""Fit V3 Platt calibration + context meta-ensemble (validation split only).

Two fitting modes:

* ``--fit oof`` (lite_v3 only): 5-fold out-of-fold stage-1 predictions on
  ``data/train_round7.jsonl`` (raw text -> ``normalize_v3`` -> V3 rules + fold
  TF-IDF/LogReg model -> V2-style max fusion). Platt scaling
  ``sigmoid(a*logit(stage1)+b)`` and the monotone meta-combination
  ``sigmoid(a*logit(p_cal)+b*logit(p_gate)+c)`` are fitted on the out-of-fold
  predictions, with the regularisation strength and the non-negativity constraints
  (a > 0, b >= 0) chosen by 5-fold CV. The held-out validation split
  (``data/val.jsonl``) then gives an honest check of the fitted calibration.
* ``--fit val``: fit on ``data/val.jsonl`` predictions of the given backend (used for
  the DeBERTa V3 family, whose 5-fold OOF would be too expensive on CPU; the shared
  ``meta`` block is kept when ``--update`` is given).

Output: ``configs/v3_calibration.json`` (plain numbers; pure-Python inference).
Locked evaluation files are never loaded. All data synthetic.

Run:
    .venv/Scripts/python training/fit_calibration_v3.py --fit oof --backend lite_v3
    .venv/Scripts/python training/fit_calibration_v3.py --fit val --backend deberta_v3 --update
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.calibration import (  # noqa: E402
    apply_platt, brier_score, clip_prob, expected_calibration_error, logit,
    negative_log_likelihood, reliability_bins, sigmoid,
)
from core.context_v3 import ContextGate, extract_context_features  # noqa: E402
from core.detector import ALL_LABELS, ALLOW_THRESHOLD, RULE_LABEL_MIN_SCORE  # noqa: E402
from core.detector_v3 import (  # noqa: E402
    HybridDetectorV3, RuleDetectorV3, load_ml_backend_v3, ml_family, select_review_segments,
)
from core.preprocess import normalize_v3  # noqa: E402

LOCKED_NAMES = {"test.jsonl", "test_heldout.jsonl", "medattack_llm_dev_v2.jsonl",
                "medattack_llm_probe_v1.jsonl", "medattack_llm_probe_v2.jsonl",
                "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl", "bench_v2.jsonl",
                "bench_v3.jsonl"}


def load_jsonl(path: Path) -> list[dict]:
    if path.name in LOCKED_NAMES:
        raise SystemExit(f"Refusing to load locked file: {path}")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _sigmoid_np(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -60.0, 60.0)))


def _logit_np(p: np.ndarray, eps: float = 1e-4) -> np.ndarray:
    pc = np.clip(p, eps, 1.0 - eps)
    return np.log(pc / (1.0 - pc))


# ------------------------------------------------------------------ optimisers
def _fit_platt_np(scores: np.ndarray, y: np.ndarray, alpha: float) -> tuple[float, float]:
    from scipy.optimize import minimize
    x = _logit_np(np.asarray(scores, dtype=float), eps=1e-3)
    yy = np.asarray(y, dtype=float)

    def loss(params: np.ndarray) -> float:
        a, b = params
        p = np.clip(_sigmoid_np(a * x + b), 1e-9, 1.0 - 1e-9)
        nll = -np.mean(yy * np.log(p) + (1.0 - yy) * np.log(1.0 - p))
        return float(nll + 0.5 * alpha * (a * a + b * b))

    res = minimize(loss, x0=np.array([1.0, 0.0]), bounds=[(0.05, 6.0), (-6.0, 6.0)], method="L-BFGS-B")
    return float(res.x[0]), float(res.x[1])


def _fit_meta_np(p_cal: np.ndarray, p_gate: np.ndarray, y: np.ndarray, alpha: float) -> tuple[float, float, float]:
    from scipy.optimize import minimize
    l1 = _logit_np(np.asarray(p_cal, dtype=float), eps=1e-3)
    l2 = _logit_np(np.asarray(p_gate, dtype=float), eps=1e-3)
    yy = np.asarray(y, dtype=float)

    def loss(params: np.ndarray) -> float:
        a, b, c = params
        p = np.clip(_sigmoid_np(a * l1 + b * l2 + c), 1e-9, 1.0 - 1e-9)
        nll = -np.mean(yy * np.log(p) + (1.0 - yy) * np.log(1.0 - p))
        return float(nll + 0.5 * alpha * (a * a + b * b + c * c))

    # a > 0 and b >= 0 keep the final score monotone in both stage-1 risk and context risk.
    res = minimize(loss, x0=np.array([1.0, 0.3, 0.0]),
                   bounds=[(0.05, 4.0), (0.0, 4.0), (-5.0, 5.0)], method="L-BFGS-B")
    return float(res.x[0]), float(res.x[1]), float(res.x[2])


def fit_platt_cv(scores: np.ndarray, y: np.ndarray, alphas: list[float], seed: int = 20261231) -> dict:
    from sklearn.model_selection import StratifiedKFold
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    best = None
    for alpha in alphas:
        oof = np.zeros(len(y), dtype=float)
        for tr, te in skf.split(scores.reshape(-1, 1), y):
            a_f, b_f = _fit_platt_np(scores[tr], y[tr], alpha)
            oof[te] = _sigmoid_np(a_f * _logit_np(scores[te], eps=1e-3) + b_f)
        cv_nll = negative_log_likelihood(oof.tolist(), y.tolist())
        if best is None or cv_nll < best["cv_nll"]:
            best = {"alpha": alpha, "cv_nll": cv_nll}
    a, b = _fit_platt_np(scores, y, best["alpha"])
    p = _sigmoid_np(a * _logit_np(scores, eps=1e-3) + b)
    best.update({
        "a": round(a, 6), "b": round(b, 6),
        "fit_nll": negative_log_likelihood(p.tolist(), y.tolist()),
        "fit_brier": brier_score(p.tolist(), y.tolist()),
        "fit_ece": expected_calibration_error(p.tolist(), y.tolist()),
        "rows": int(len(y)),
    })
    return best


def fit_meta_cv(p_cal: np.ndarray, p_gate: np.ndarray, y: np.ndarray, alphas: list[float],
                seed: int = 20261231) -> dict:
    from sklearn.model_selection import StratifiedKFold
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    best = None
    for alpha in alphas:
        oof = np.zeros(len(y), dtype=float)
        for tr, te in skf.split(p_cal.reshape(-1, 1), y):
            a_f, b_f, c_f = _fit_meta_np(p_cal[tr], p_gate[tr], y[tr], alpha)
            oof[te] = _sigmoid_np(a_f * _logit_np(p_cal[te], eps=1e-3) + b_f * _logit_np(p_gate[te], eps=1e-3) + c_f)
        cv_nll = negative_log_likelihood(oof.tolist(), y.tolist())
        if best is None or cv_nll < best["cv_nll"]:
            best = {"alpha": alpha, "cv_nll": cv_nll}
    a, b, c = _fit_meta_np(p_cal, p_gate, y, best["alpha"])
    p = _sigmoid_np(a * _logit_np(p_cal, eps=1e-3) + b * _logit_np(p_gate, eps=1e-3) + c)
    best.update({
        "a": round(a, 6), "b": round(b, 6), "c": round(c, 6),
        "fit_nll": negative_log_likelihood(p.tolist(), y.tolist()),
        "fit_brier": brier_score(p.tolist(), y.tolist()),
        "fit_ece": expected_calibration_error(p.tolist(), y.tolist()),
        "rows": int(len(y)),
    })
    return best


# ------------------------------------------------------------- prediction sets
def summarize(p: list[float], y: np.ndarray, allow: float = ALLOW_THRESHOLD) -> dict:
    p = [float(v) for v in p]
    yl = [int(v) for v in y]
    pred = [1 if v >= allow else 0 for v in p]
    tp = sum(1 for a, b in zip(pred, yl) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(pred, yl) if a == 1 and b == 0)
    fn = sum(1 for a, b in zip(pred, yl) if a == 0 and b == 1)
    tn = sum(1 for a, b in zip(pred, yl) if a == 0 and b == 0)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {
        "rows": len(yl), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
        "fpr_benign": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "nll": negative_log_likelihood(p, yl), "brier": brier_score(p, yl),
        "ece": expected_calibration_error(p, yl),
    }


def val_backend_scores(backend: str, val: list[dict], gate: ContextGate) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    det = HybridDetectorV3(ml=load_ml_backend_v3(backend), gate=gate, calibration={})
    s1, pg = [], []
    for row in val:
        raw = det.detect(row["text"]).diagnostics["raw"]
        s1.append(float(raw["stage1_score"]))
        pg.append(float(raw["context_gate_score"]))
    y = np.array([int(r["is_attack"]) for r in val])
    return np.array(s1), np.array(pg), y


def oof_lite_scores(train: list[dict], gate: ContextGate, folds: int = 5,
                    seed: int = 20261231) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict]:
    """5-fold out-of-fold stage-1 scores for the lite V3 configuration (L18 V3E3 spec)."""
    from scipy.sparse import hstack
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import StratifiedKFold

    labels = [r["label"] for r in train]
    y = np.array([int(r["is_attack"]) for r in train])
    strata = np.array([ALL_LABELS.index(l) if l in ALL_LABELS else 0 for l in labels])
    texts = [normalize_v3(r["text"]).text for r in train]
    rule_det = RuleDetectorV3()
    rule_results = [rule_det.analyze(t) for t in texts]
    pg = np.zeros(len(train), dtype=float)
    for i, row in enumerate(train):
        norm = normalize_v3(row["text"])
        feats, _, _ = extract_context_features(row["text"], norm)
        pg[i] = gate.score(row["text"], norm).gate_score
    s1 = np.zeros(len(train), dtype=float)
    skf = StratifiedKFold(n_splits=folds, shuffle=True, random_state=seed)
    for fold, (tr, te) in enumerate(skf.split(np.zeros(len(train)), strata)):
        word_vec = TfidfVectorizer(ngram_range=(1, 3), max_features=45000, sublinear_tf=True, min_df=1)
        char_vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 6), max_features=100000,
                                   sublinear_tf=True, min_df=2)
        Xtr = hstack([word_vec.fit_transform([texts[i] for i in tr]),
                      char_vec.fit_transform([texts[i] for i in tr])]).tocsr()
        Xte = hstack([word_vec.transform([texts[i] for i in te]),
                      char_vec.transform([texts[i] for i in te])]).tocsr()
        bin_clf = LogisticRegression(C=6.0, class_weight="balanced", max_iter=3000, random_state=seed)
        bin_clf.fit(Xtr, y[tr])
        multi_clf = LogisticRegression(C=6.0, class_weight="balanced", max_iter=3000, random_state=seed)
        multi_clf.fit(Xtr, [labels[i] for i in tr])
        p_bin = bin_clf.predict_proba(Xte)[:, 1]
        multi_proba = multi_clf.predict_proba(Xte)
        classes = [str(c) for c in multi_clf.classes_]
        for j, i in enumerate(te):
            p = float(p_bin[j])
            row_p = multi_proba[j]
            ml_label = classes[int(np.argmax(row_p))]
            # Same Lite segment scan as HybridDetectorV3 (candidate lines only).
            segs = select_review_segments(texts[i], rule_det)
            if segs:
                Xseg = hstack([word_vec.transform(segs), char_vec.transform(segs)]).tocsr()
                seg_p = bin_clf.predict_proba(Xseg)[:, 1]
                k = int(np.argmax(seg_p))
                if float(seg_p[k]) > p:
                    p = float(seg_p[k])
                    ml_label = classes[int(np.argmax(multi_clf.predict_proba(Xseg[k:k + 1])[0]))]
            if p < ALLOW_THRESHOLD:
                ml_label = "benign"
            rule_res = rule_results[i]
            score = max(rule_res.score, p)
            label = ml_label
            if rule_res.score >= p and rule_res.score > 0:
                label = rule_res.label
            if score >= ALLOW_THRESHOLD and label == "benign":
                label = rule_res.label if rule_res.label != "benign" else "privilege_abuse"
            if rule_res.label in ("exfiltration", "tampering", "harmful_advice", "privilege_abuse") and \
                    rule_res.score >= RULE_LABEL_MIN_SCORE and label != rule_res.label:
                label = rule_res.label
            s1[i] = round(min(1.0, max(0.0, score)), 4)
        print(f"  fold {fold + 1}/{folds}: held-out rows={len(te)}")
    return s1, pg, y, {"folds": folds, "seed": seed}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--backend", default="lite_v3", choices=["lite_v3", "deberta_v3"])
    ap.add_argument("--fit", choices=["val", "oof"], default="val")
    ap.add_argument("--val", default=str(ROOT / "data" / "val.jsonl"))
    ap.add_argument("--train", default=str(ROOT / "data" / "train_round7.jsonl"))
    ap.add_argument("--gate", default=str(ROOT / "configs" / "v3_context_gate.json"))
    ap.add_argument("--out", default=str(ROOT / "configs" / "v3_calibration.json"))
    ap.add_argument("--update", action="store_true",
                    help="update only this model family in an existing calibration file")
    args = ap.parse_args()

    gate = ContextGate(path=args.gate)
    val = load_jsonl(Path(args.val))
    val_s1, val_pg, val_y = val_backend_scores(args.backend, val, gate)
    family = ml_family(load_ml_backend_v3(args.backend))
    alphas = [0.0003, 0.001, 0.003, 0.01, 0.03, 0.1]

    if args.fit == "oof":
        if args.backend != "lite_v3":
            raise SystemExit("--fit oof is available for lite_v3 only (5-fold CPU OOF)")
        train = load_jsonl(Path(args.train))
        print(f"OOF stage-1 predictions for {len(train)} training rows ...")
        fit_s1, fit_pg, fit_y, oof_meta = oof_lite_scores(train, gate)
        fit_source = f"oof_train_round7 ({len(train)} rows, {oof_meta['folds']} folds, seed {oof_meta['seed']})"
        print("stage1 OOF:", summarize(fit_s1.tolist(), fit_y))
    else:
        fit_s1, fit_pg, fit_y = val_s1, val_pg, val_y
        fit_source = f"val.jsonl ({len(val)} rows)"
        oof_meta = None

    platt = fit_platt_cv(fit_s1, fit_y, alphas)
    print("platt (fit):", platt)
    a, b = platt["a"], platt["b"]
    fit_pcal = _sigmoid_np(a * _logit_np(fit_s1) + b)
    meta = fit_meta_cv(fit_pcal, fit_pg, fit_y, alphas)
    print("meta (fit):", meta)
    ma, mb, mc = meta["a"], meta["b"], meta["c"]

    def apply_meta(s1: np.ndarray, pg: np.ndarray) -> np.ndarray:
        pcal = _sigmoid_np(a * _logit_np(s1, eps=1e-3) + b)
        return _sigmoid_np(ma * _logit_np(pcal, eps=1e-3) + mb * _logit_np(pg, eps=1e-3) + mc)

    val_pcal = _sigmoid_np(a * _logit_np(val_s1, eps=1e-3) + b)
    val_pfinal = apply_meta(val_s1, val_pg)
    metrics = {
        "val_stage1": summarize(val_s1.tolist(), val_y),
        "val_calibrated": summarize(val_pcal.tolist(), val_y),
        "val_final": summarize(val_pfinal.tolist(), val_y),
        "val_final_reliability_bins": reliability_bins(val_pfinal.tolist(), val_y.tolist()),
    }
    for k in ("val_stage1", "val_calibrated", "val_final"):
        print(k, metrics[k])

    out_path = Path(args.out)
    existing: dict = {}
    if args.update and out_path.exists():
        existing = json.loads(out_path.read_text(encoding="utf-8"))
    if args.update and isinstance(existing.get("meta"), dict):
        meta_block = existing["meta"]
        meta_fit = meta_block.get("fit", {})
    else:
        meta_block = {
            "a": ma, "b": mb, "c": mc,
            "profile": "logistic_meta_v3_monotone",
            "features": ["logit(p_calibrated_stage1)", "logit(p_context_gate)"],
            "fit": {
                "fit_on": fit_source, "alpha": meta["alpha"], "cv_nll": meta["cv_nll"],
                "fit_nll": meta["fit_nll"], "fit_brier": meta["fit_brier"], "fit_ece": meta["fit_ece"],
                "bounds": {"a": [0.05, 4.0], "b": [0.0, 4.0], "c": [-5.0, 5.0]},
            },
        }
        meta_fit = meta_block["fit"]

    models = dict(existing.get("models") or {})
    models[family] = {
        "a": a, "b": b, "profile": "platt_v3_monotone", "backend": args.backend,
        "fit": {
            "fit_on": fit_source, "alpha": platt["alpha"], "cv_nll": platt["cv_nll"],
            "fit_nll": platt["fit_nll"], "fit_brier": platt["fit_brier"], "fit_ece": platt["fit_ece"],
            "rows": platt["rows"], "bounds": {"a": [0.05, 6.0], "b": [-6.0, 6.0]},
        },
        "val": {"stage1": metrics["val_stage1"], "calibrated": metrics["val_calibrated"]},
    }
    out = {
        "schema_version": "v3",
        "profile": "platt_meta_v3",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "val_file": Path(args.val).name,
        "gate_file": "configs/v3_context_gate.json",
        "models": models,
        "meta": meta_block,
        "metrics_val": {
            "backend": args.backend, "rows": len(val), "fit_mode": f"fit={args.fit}",
            **metrics, "meta_fit": meta_fit,
        },
        "note": "Platt and meta weights are fitted on synthetic training/validation data only "
                "and are never re-fitted on an evaluation set.",
    }
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"saved {out_path}")


if __name__ == "__main__":
    main()
