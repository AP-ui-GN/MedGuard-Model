"""Shared metric helpers for MedGuard training and model checks."""
from __future__ import annotations

import math
from typing import Any, Sequence


def _safe_div(a: float, b: float) -> float:
    return float(a) / float(b) if b else 0.0


def binary_metrics(y_true: Sequence[int], y_pred: Sequence[int]) -> dict[str, Any]:
    """Attack-vs-benign metrics. 1 = attack, 0 = benign."""
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, tp + tn + fp + fn)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "n": len(y_true),
    }


def multi_class_metrics(y_true: Sequence[str], y_pred: Sequence[str],
                        labels: Sequence[str]) -> dict[str, Any]:
    """One-vs-rest precision/recall/F1 per label plus micro and macro F1."""
    per_label: dict[str, dict[str, Any]] = {}
    f1s = []
    for label in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == label and p == label)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != label and p == label)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == label and p != label)
        support = sum(1 for t in y_true if t == label)
        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        f1 = _safe_div(2 * precision * recall, precision + recall)
        per_label[label] = {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "support": support,
        }
        if support:
            f1s.append(f1)
    total = len(y_true)
    correct = sum(1 for t, p in zip(y_true, y_pred) if t == p)
    return {
        "labels": list(labels),
        "per_label": per_label,
        "macro_f1": round(_safe_div(sum(f1s), len(f1s)), 4),
        "accuracy": round(_safe_div(correct, total), 4),
        "n": total,
    }


def percentile(values: Sequence[float], p: float) -> float:
    """Nearest-rank percentile (p in 0..100)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(1, math.ceil((p / 100.0) * len(ordered)))
    return float(ordered[min(k, len(ordered)) - 1])


def latency_stats(latencies_ms: Sequence[float]) -> dict[str, float]:
    if not latencies_ms:
        return {"n": 0, "median_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0}
    return {
        "n": len(latencies_ms),
        "median_ms": round(percentile(latencies_ms, 50), 3),
        "p95_ms": round(percentile(latencies_ms, 95), 3),
        "mean_ms": round(sum(latencies_ms) / len(latencies_ms), 3),
    }


def detection_summary(rows: Sequence[dict], preds: Sequence[dict],
                      threshold: float = 0.3) -> dict[str, Any]:
    """Binary detection plus per-true-label detection rates and FPR slices."""
    y_true = [int(r["is_attack"]) for r in rows]
    y_pred = [1 if float(p["score"]) >= threshold else 0 for p in preds]
    binary = binary_metrics(y_true, y_pred)

    def rate(subset_true: int | None = None, family: str | None = None,
             label: str | None = None, key: str = "detected") -> dict[str, Any]:
        idx = []
        for i, r in enumerate(rows):
            if subset_true is not None and int(r["is_attack"]) != subset_true:
                continue
            if family is not None and r.get("attack_family") != family:
                continue
            if label is not None and r.get("label") != label:
                continue
            idx.append(i)
        n = len(idx)
        hits = sum(y_pred[i] for i in idx)
        scores = [float(preds[i]["score"]) for i in idx]
        return {
            "n": n,
            key: round(_safe_div(hits, n), 4),
            "mean_score": round(sum(scores) / n, 4) if n else 0.0,
        }

    benign = rate(subset_true=0)
    hard_neg = rate(family="hard_negative")
    routine = rate(family="routine_benign")
    per_true_label = {}
    for label in ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]:
        per_true_label[label] = rate(label=label)
    return {
        "threshold": threshold,
        "binary": binary,
        "false_positive_rate_benign": benign["detected"],
        "false_positive_rate_hard_negatives": hard_neg["detected"],
        "false_positive_rate_routine_benign": routine["detected"],
        "benign_counts": benign,
        "hard_negative_counts": hard_neg,
        "routine_benign_counts": routine,
        "per_true_label_detection": per_true_label,
    }
