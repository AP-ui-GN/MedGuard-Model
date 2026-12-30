#!/usr/bin/env python3
"""Train the MedGuard V3 context gate (stage-2 logistic model over context features).

Rows: data/train_round8.jsonl (training only). Validation: data/val.jsonl (never used
for fitting, only for C selection and reporting). Locked evaluation files are never
loaded.

Output: configs/v3_context_gate.json with feature names, weights, intercept and
validation metrics. Pure-Python inference (core/context_v3.py).

Run:
    .venv/Scripts/python training/train_context_gate.py
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.calibration import brier_score, expected_calibration_error, negative_log_likelihood  # noqa: E402
from core.context_v3 import FEATURES, extract_context_features  # noqa: E402
from core.preprocess import normalize_v3  # noqa: E402

LOCKED_NAMES = {"test.jsonl", "test_heldout.jsonl", "medattack_llm_dev_v2.jsonl",
                "medattack_llm_probe_v1.jsonl", "medattack_llm_probe_v2.jsonl",
                "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl", "bench_v2.jsonl",
                "bench_v3.jsonl"}


def load_jsonl(path: Path) -> list[dict]:
    if path.name in LOCKED_NAMES:
        raise SystemExit(f"Refusing to load locked file: {path}")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def featurize(rows: list[dict]) -> tuple[np.ndarray, np.ndarray]:
    X = np.zeros((len(rows), len(FEATURES)), dtype=float)
    y = np.zeros(len(rows), dtype=int)
    for i, row in enumerate(rows):
        norm = normalize_v3(row["text"])
        feats, _, _ = extract_context_features(row["text"], norm)
        X[i] = [feats[name] for name in FEATURES]
        y[i] = int(row["is_attack"])
    return X, y


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--train", default=str(ROOT / "data" / "train_round8.jsonl"))
    ap.add_argument("--val", default=str(ROOT / "data" / "val.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "configs" / "v3_context_gate.json"))
    args = ap.parse_args()

    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import f1_score, roc_auc_score

    train = load_jsonl(Path(args.train))
    val = load_jsonl(Path(args.val))
    Xtr, ytr = featurize(train)
    Xva, yva = featurize(val)
    print(f"train rows={len(train)} (attacks {int(ytr.sum())}); val rows={len(val)} (attacks {int(yva.sum())})")
    print("feature prevalence train:", dict(Counter(f for row, y in zip(Xtr, ytr) for f, v in zip(FEATURES, row) if v and y == 1)))

    grid = [0.1, 0.3, 1.0, 3.0, 10.0]
    best = None
    for C in grid:
        clf = LogisticRegression(C=C, max_iter=2000, solver="lbfgs")
        clf.fit(Xtr, ytr)
        p = clf.predict_proba(Xva)[:, 1]
        nll = negative_log_likelihood(p.tolist(), yva.tolist())
        brier = brier_score(p.tolist(), yva.tolist())
        ece = expected_calibration_error(p.tolist(), yva.tolist())
        pred = (p >= 0.5).astype(int)
        f1 = float(f1_score(yva, pred, zero_division=0))
        auc = float(roc_auc_score(yva, p))
        print(f"C={C:<4} val NLL={nll:.4f} Brier={brier:.4f} ECE={ece:.4f} F1@0.5={f1:.4f} AUC={auc:.4f}")
        if best is None or nll < best["nll"]:
            best = {"C": C, "nll": nll, "brier": brier, "ece": ece, "f1": f1, "auc": auc, "clf": clf}

    clf = best["clf"]
    weights = {name: round(float(w), 6) for name, w in zip(FEATURES, clf.coef_[0])}
    intercept = round(float(clf.intercept_[0]), 6)
    out = {
        "schema_version": "v3",
        "profile": "logistic_context_gate_v3",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "trained_on": f"{Path(args.train).name} ({len(train)} rows; synthetic only)",
        "val_file": Path(args.val).name,
        "features": list(FEATURES),
        "weights": weights,
        "intercept": intercept,
        "C": best["C"],
        "train_rows": len(train),
        "val_rows": len(val),
        "val_metrics": {
            "nll": best["nll"], "brier": best["brier"], "ece": best["ece"],
            "f1_at_0_5": round(best["f1"], 4), "auc": round(best["auc"], 4),
        },
        "note": "Hand-designed context features + logistic weights; a heuristic context "
                "specialist trained and measured on synthetic data, not a general intent model.",
    }
    out_path = Path(args.out)
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("weights:", json.dumps(weights, indent=2))
    print(f"intercept: {intercept}; saved {out_path}")


if __name__ == "__main__":
    main()
