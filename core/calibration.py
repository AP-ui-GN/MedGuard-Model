"""Confidence calibration helpers for MedGuard V3 (pure Python, no ML dependency).

The V3 engine separates:

* the raw detection score (max of rules and ML, as in V1/V2);
* a Platt calibration ``sigmoid(a * logit(p) + b)`` fitted on validation data for each
  base model (labels: is_attack);
* a two-input meta combination of the calibrated base score and the context gate score
  (``sigmoid(a * logit(p_base) + b * logit(p_gate) + c)``), fitted on validation data.

Calibration parameters live in ``configs/v3_calibration.json`` and are plain numbers, so
inference needs no scikit-learn. This module also provides calibration metrics: expected
calibration error (ECE, equal-width bins), Brier score, negative log-likelihood and
reliability-bin data for graphs.

All numbers are measured on synthetic data only.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CALIBRATION_PATH = ROOT / "configs" / "v3_calibration.json"


def clip_prob(p: float, eps: float = 1e-6) -> float:
    return min(1.0 - eps, max(eps, float(p)))


def sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-min(x, 700.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -700.0))
    return z / (1.0 + z)


def logit(p: float) -> float:
    p = clip_prob(p)
    return math.log(p / (1.0 - p))


def apply_platt(score: float | None, a: float, b: float) -> float:
    """Map a raw score to a calibrated probability. None -> 0.0 (failure reports)."""
    if score is None:
        return 0.0
    return round(sigmoid(a * logit(score) + b), 6)


def expected_calibration_error(probs: Iterable[float], labels: Iterable[int], n_bins: int = 10) -> float:
    """Equal-width ECE over [0, 1]."""
    pairs = list(zip((float(p) for p in probs), (int(y) for y in labels)))
    n = len(pairs)
    if n == 0:
        return 0.0
    bins: list[list[tuple[float, int]]] = [[] for _ in range(n_bins)]
    for p, y in pairs:
        idx = min(n_bins - 1, max(0, int(p * n_bins)))
        bins[idx].append((p, y))
    ece = 0.0
    for bucket in bins:
        if not bucket:
            continue
        conf = sum(p for p, _ in bucket) / len(bucket)
        acc = sum(y for _, y in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(acc - conf)
    return round(ece, 4)


def brier_score(probs: Iterable[float], labels: Iterable[int]) -> float:
    pairs = list(zip((float(p) for p in probs), (int(y) for y in labels)))
    if not pairs:
        return 0.0
    return round(sum((p - y) ** 2 for p, y in pairs) / len(pairs), 4)


def negative_log_likelihood(probs: Iterable[float], labels: Iterable[int]) -> float:
    pairs = list(zip((clip_prob(p) for p in probs), (int(y) for y in labels)))
    if not pairs:
        return 0.0
    total = sum(-(math.log(p) if y else math.log(1.0 - p)) for p, y in pairs)
    return round(total / len(pairs), 4)


def reliability_bins(probs: Iterable[float], labels: Iterable[int], n_bins: int = 10) -> list[dict[str, Any]]:
    """Per-bin confidence, accuracy, count (for reliability diagrams)."""
    pairs = list(zip((float(p) for p in probs), (int(y) for y in labels)))
    out: list[dict[str, Any]] = []
    for i in range(n_bins):
        lo, hi = i / n_bins, (i + 1) / n_bins
        bucket = [(p, y) for p, y in pairs if (lo <= p < hi) or (i == n_bins - 1 and p >= lo)]
        if not bucket:
            out.append({"bin": i, "lo": round(lo, 2), "hi": round(hi, 2), "count": 0,
                        "mean_confidence": None, "accuracy": None})
            continue
        out.append({
            "bin": i, "lo": round(lo, 2), "hi": round(hi, 2), "count": len(bucket),
            "mean_confidence": round(sum(p for p, _ in bucket) / len(bucket), 4),
            "accuracy": round(sum(y for _, y in bucket) / len(bucket), 4),
        })
    return out


def calibration_report(probs: Iterable[float], labels: Iterable[int], n_bins: int = 10) -> dict[str, Any]:
    probs = list(probs)
    labels = list(labels)
    return {
        "rows": len(labels),
        "ece": expected_calibration_error(probs, labels, n_bins),
        "brier": brier_score(probs, labels),
        "nll": negative_log_likelihood(probs, labels),
        "bins": reliability_bins(probs, labels, n_bins),
    }


def load_calibration(path: str | Path | None = None) -> dict[str, Any]:
    """Load the V3 calibration JSON (returns an empty dict when the file is absent)."""
    p = Path(path) if path is not None else DEFAULT_CALIBRATION_PATH
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def meta_combine(p_base: float | None, p_gate: float | None, meta: dict[str, Any] | None,
                 base_weight: float = 1.0, gate_weight: float = 0.0) -> tuple[float, str]:
    """Combine calibrated base score and context gate score.

    With no fitted meta parameters, the base score is passed through unchanged
    (gate_weight = 0). With fitted parameters (``a``, ``b`` on logits and intercept
    ``c``), the result is ``sigmoid(a*logit(p_base) + b*logit(p_gate) + c)``.
    """
    if p_base is None:
        return 0.0, "failure"
    if not meta:
        return round(float(p_base), 6), "base_only"
    a = float(meta.get("a", 1.0))
    b = float(meta.get("b", 0.0))
    c = float(meta.get("c", 0.0))
    pg = 0.5 if p_gate is None else clip_prob(float(p_gate))
    value = a * logit(clip_prob(float(p_base))) + b * logit(pg) + c
    return round(sigmoid(value), 6), "meta_logit_ensemble"
