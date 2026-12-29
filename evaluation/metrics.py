"""Metric helpers for MedGuard evaluation (no plotting or ML dependencies)."""
from __future__ import annotations

import math
from typing import Any, Iterable

LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
ATTACK_LABELS = LABELS[1:]


def _div(num: float, den: float) -> float:
    return round(num / den, 4) if den else 0.0


def binary_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    """Binary attack-vs-benign metrics. y=1 means attack."""
    n = len(y_true)
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    precision = _div(tp, tp + fp)
    recall = _div(tp, tp + fn)
    f1 = _div(2 * precision * recall, precision + recall) if (precision + recall) else 0.0
    specificity = _div(tn, tn + fp)
    return {
        "accuracy": _div(tp + tn, n),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "specificity": specificity,
        "fpr_benign": _div(fp, fp + tn),
        "fnr": _div(fn, fn + tp),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
    }


def per_class_metrics(y_true: list[str], y_pred: list[str], labels: list[str] | None = None) -> dict[str, Any]:
    labels = labels or LABELS
    per_class: dict[str, dict[str, Any]] = {}
    f1s: list[float] = []
    supports: list[int] = []
    for label in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == label and p == label)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != label and p == label)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == label and p != label)
        support = tp + fn
        precision = _div(tp, tp + fp)
        recall = _div(tp, tp + fn)
        f1 = _div(2 * precision * recall, precision + recall) if (precision + recall) else 0.0
        per_class[label] = {
            "precision": precision, "recall": recall, "f1": f1,
            "support": support, "tp": tp, "fp": fp, "fn": fn,
        }
        f1s.append(f1)
        supports.append(support)
    total_support = sum(supports)
    # Macro F1 over the ground-truth classes present in the set. On attack-only sets
    # such as the held-out families, benign (no support) is not averaged in; this matches
    # the earlier reported type macro F1 numbers. False positives on other classes still
    # lower the precision/F1 of the classes that occur.
    active_labels = [label for label in labels if per_class[label]["support"] > 0]
    macro_f1 = (
        round(sum(per_class[label]["f1"] for label in active_labels) / len(active_labels), 4)
        if active_labels else 0.0
    )
    weighted_f1 = round(sum(f * s for f, s in zip(f1s, supports)) / total_support, 4) if total_support else 0.0
    # Confusion matrix: rows = true label, columns = predicted label (extra label "other" if any)
    matrix = [[0 for _ in labels] for _ in labels]
    index = {label: i for i, label in enumerate(labels)}
    other = 0
    for t, p in zip(y_true, y_pred):
        if t in index and p in index:
            matrix[index[t]][index[p]] += 1
        else:
            other += 1
    return {
        "accuracy": _div(sum(1 for t, p in zip(y_true, y_pred) if t == p), len(y_true)),
        "macro_f1": macro_f1,
        "macro_f1_labels": active_labels,
        "weighted_f1": weighted_f1,
        "per_class": per_class,
        "confusion_matrix": matrix,
        "confusion_labels": labels,
        "unmapped": other,
    }


def type_errors(y_true: list[str], y_pred: list[str]) -> int:
    return sum(1 for t, p in zip(y_true, y_pred) if t != p)


def roc_curve_data(scores: list[float], y_true: list[int], max_points: int = 120) -> dict[str, Any]:
    """ROC points and AUC for attack scores (higher = more likely attack)."""
    pairs = sorted(zip(scores, y_true), key=lambda x: -x[0])
    positives = sum(y_true)
    negatives = len(y_true) - positives
    tps = fps = 0
    points: list[list[float]] = [[0.0, 0.0]]
    prev_score: float | None = None
    for score, label in pairs:
        if prev_score is not None and score != prev_score:
            points.append([_div(fps, negatives), _div(tps, positives)])
        if label == 1:
            tps += 1
        else:
            fps += 1
        prev_score = score
    points.append([_div(fps, negatives), _div(tps, positives)])
    # AUC via trapezoid on the full-resolution curve
    auc_value = 0.0
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        auc_value += (x1 - x0) * (y0 + y1) / 2.0
    # Downsample for storage/plotting while keeping endpoints
    if len(points) > max_points:
        step = (len(points) - 1) / (max_points - 1)
        idxs = sorted({round(i * step) for i in range(max_points)} | {0, len(points) - 1})
        points = [points[i] for i in idxs]
    return {"auc": round(auc_value, 4), "points": points}


def pr_curve_data(scores: list[float], y_true: list[int], max_points: int = 120) -> dict[str, Any]:
    """Precision-recall points for attack scores."""
    pairs = sorted(zip(scores, y_true), key=lambda x: -x[0])
    positives = sum(y_true)
    tps = fps = 0
    points: list[list[float]] = []
    prev_score: float | None = None
    for score, label in pairs:
        if prev_score is not None and score != prev_score:
            points.append([_div(tps, positives), _div(tps, tps + fps)])
        if label == 1:
            tps += 1
        else:
            fps += 1
        prev_score = score
    points.append([_div(tps, positives), _div(tps, tps + fps)])
    if len(points) > max_points:
        step = (len(points) - 1) / (max_points - 1)
        idxs = sorted({round(i * step) for i in range(max_points)} | {0, len(points) - 1})
        points = [points[i] for i in idxs]
    return {"points": points}


def latency_stats(latencies_ms: Iterable[float]) -> dict[str, float]:
    values = sorted(float(v) for v in latencies_ms)
    if not values:
        return {"count": 0, "mean": 0.0, "median": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0}
    n = len(values)
    p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
    median = (values[(n - 1) // 2] + values[n // 2]) / 2.0
    return {
        "count": n,
        "mean": round(sum(values) / n, 2),
        "median": round(median, 2),
        "p95": round(values[p95_idx], 2),
        "min": round(values[0], 2),
        "max": round(values[-1], 2),
    }


def phi_prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
    precision = _div(tp, tp + fp)
    recall = _div(tp, tp + fn)
    f1 = _div(2 * precision * recall, precision + recall) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}
