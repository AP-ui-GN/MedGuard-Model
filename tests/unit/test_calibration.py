"""Unit tests: V3 calibration helpers (Platt scaling, meta ensemble, ECE/Brier/NLL/reliability)."""
from __future__ import annotations

import math

import pytest

from core.calibration import (apply_platt, brier_score, calibration_report, expected_calibration_error,
                              load_calibration, logit, meta_combine, negative_log_likelihood,
                              reliability_bins, sigmoid)


def test_sigmoid_and_logit_round_trip():
    assert sigmoid(0.0) == pytest.approx(0.5)
    for p in (0.01, 0.2, 0.5, 0.8, 0.99):
        assert sigmoid(logit(p)) == pytest.approx(p, abs=1e-9)
    assert sigmoid(100.0) == pytest.approx(1.0, abs=1e-9)
    assert sigmoid(-100.0) == pytest.approx(0.0, abs=1e-9)


def test_apply_platt_monotone_and_bounds():
    a, b = 2.5, -1.2
    scores = [0.0, 0.1, 0.3, 0.5, 0.7, 0.9, 1.0]
    probs = [apply_platt(s, a, b) for s in scores]
    assert all(0.0 <= p <= 1.0 for p in probs)
    assert probs == sorted(probs)
    assert apply_platt(None, a, b) == 0.0
    # identity parameters leave the score unchanged
    assert apply_platt(0.42, 1.0, 0.0) == pytest.approx(0.42, abs=1e-6)


def test_calibration_metrics_known_values():
    probs, labels = [0.9, 0.9], [1, 0]
    assert brier_score(probs, labels) == pytest.approx(0.41)
    assert expected_calibration_error(probs, labels) == pytest.approx(0.4)
    nll = negative_log_likelihood(probs, labels)
    assert nll == pytest.approx((-math.log(0.9) - math.log(0.1)) / 2, abs=1e-3)
    perfect_p, perfect_y = [1.0, 0.0], [1, 0]
    assert expected_calibration_error(perfect_p, perfect_y) == 0.0
    assert brier_score(perfect_p, perfect_y) == 0.0


def test_reliability_bins_and_report_shape():
    probs = [0.05, 0.12, 0.55, 0.92, 0.98]
    labels = [0, 0, 1, 1, 0]
    bins = reliability_bins(probs, labels, n_bins=10)
    assert len(bins) == 10
    assert sum(b["count"] for b in bins) == len(probs)
    for b in bins:
        if b["count"]:
            assert 0.0 <= b["mean_confidence"] <= 1.0
            assert 0.0 <= b["accuracy"] <= 1.0
    report = calibration_report(probs, labels)
    assert set(report) == {"rows", "ece", "brier", "nll", "bins"}
    assert report["rows"] == 5
    empty = calibration_report([], [])
    assert empty["rows"] == 0 and empty["ece"] == 0.0


def test_shipped_calibration_config_shape():
    cal = load_calibration()
    assert cal.get("profile") == "platt_meta_v3"
    models = cal.get("models") or {}
    assert "lite" in models
    a, b = models["lite"]["a"], models["lite"]["b"]
    assert 0 < a <= 6.0 and -6.0 <= b <= 6.0
    meta = cal.get("meta")
    assert isinstance(meta, dict) and all(k in meta for k in ("a", "b", "c"))
    assert isinstance(meta["a"], (int, float)) and isinstance(meta["b"], (int, float))


def test_meta_combine_behaviour():
    assert meta_combine(None, 0.9, {"a": 1, "b": 1, "c": 0}) == (0.0, "failure")
    p, strategy = meta_combine(0.4, 0.9, None)
    assert strategy == "base_only" and p == pytest.approx(0.4)
    meta = {"a": 1.0, "b": 0.0, "c": 0.0}
    p, strategy = meta_combine(0.42, 0.1, meta)
    assert strategy == "meta_logit_ensemble"
    assert p == pytest.approx(0.42, abs=1e-5)
    # a positive gate weight must raise the final probability when the gate is high
    meta = {"a": 1.0, "b": 1.5, "c": 0.0}
    low, _ = meta_combine(0.5, 0.1, meta)
    high, _ = meta_combine(0.5, 0.9, meta)
    assert high > low
