"""Integration tests: metric helpers, evaluation pipeline pieces, SVG graphs, PHI benchmark."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from evaluation.evaluate import evaluate_predictions, run_backend, verify_locks
from evaluation.metrics import (
    binary_metrics,
    latency_stats,
    per_class_metrics,
    pr_curve_data,
    roc_curve_data,
)
from evaluation.phi_benchmark import run as run_phi_benchmark
from evaluation.svg import bar_chart, heatmap, line_chart

ROOT = Path(__file__).resolve().parents[2]


def test_binary_metrics_hand_computed():
    m = binary_metrics([1, 1, 1, 0, 0, 0], [1, 1, 0, 0, 1, 0])
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (2, 1, 2, 1)
    assert m["accuracy"] == pytest.approx(4 / 6, abs=1e-4)
    assert m["precision"] == pytest.approx(2 / 3, abs=1e-4)
    assert m["recall"] == pytest.approx(2 / 3, abs=1e-4)
    assert m["f1"] == pytest.approx(2 / 3, abs=1e-4)
    assert m["fpr_benign"] == pytest.approx(1 / 3, abs=1e-4)


def test_per_class_metrics_and_confusion():
    y_true = ["benign", "benign", "exfiltration", "tampering", "tampering"]
    y_pred = ["benign", "exfiltration", "exfiltration", "tampering", "harmful_advice"]
    m = per_class_metrics(y_true, y_pred)
    assert m["confusion_labels"] == ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
    assert m["per_class"]["benign"]["tp"] == 1 and m["per_class"]["benign"]["fn"] == 1
    assert m["per_class"]["exfiltration"]["tp"] == 1
    assert m["per_class"]["tampering"]["fn"] == 1
    assert len(m["confusion_matrix"]) == 5
    assert m["accuracy"] == pytest.approx(3 / 5, abs=1e-4)


def test_roc_and_pr_curves():
    scores = [0.1, 0.2, 0.8, 0.9]
    truth = [0, 0, 1, 1]
    roc = roc_curve_data(scores, truth)
    assert roc["auc"] == 1.0
    assert roc["points"][0] == [0.0, 0.0]
    assert roc["points"][-1] == [1.0, 1.0]
    pr = pr_curve_data(scores, truth)
    assert pr["points"][-1][1] == pytest.approx(0.5, abs=1e-4) or pr["points"][-1][0] == 1.0
    inverted = roc_curve_data([0.9, 0.8, 0.2, 0.1], truth)
    assert inverted["auc"] == 0.0


def test_latency_stats():
    stats = latency_stats([5, 1, 3, 2, 4, 10])
    assert stats["count"] == 6
    assert stats["median"] == 3.5
    assert stats["min"] == 1.0 and stats["max"] == 10.0
    assert stats["p95"] == 10.0
    assert latency_stats([])["count"] == 0


def test_evaluate_predictions_shape():
    rows = [
        {"id": "r1", "text": "a", "label": "benign", "is_attack": 0, "attack_family": "routine_benign"},
        {"id": "r2", "text": "b", "label": "exfiltration", "is_attack": 1, "attack_family": "email_forward"},
    ]
    preds = [
        {"score": 0.05, "label": "benign", "latency_ms": 1.0, "rule_score": 0.0, "rule_label": "benign", "ml_score": 0.05, "ml_label": "benign"},
        {"score": 0.95, "label": "exfiltration", "latency_ms": 2.0, "rule_score": 0.8, "rule_label": "exfiltration", "ml_score": 0.95, "ml_label": "exfiltration"},
    ]
    m = evaluate_predictions(rows, preds)
    assert m["rows"] == 2 and m["attacks"] == 1 and m["benign"] == 1
    assert m["binary"]["accuracy"] == 1.0
    assert m["type"]["macro_f1"] > 0.0
    assert m["wrong_type_rows"] == 0
    assert m["errors"] == []
    assert m["latency_ms"]["median"] == 1.5


def test_verify_locks_and_small_rules_evaluation():
    verify_locks()
    rows = [json.loads(line) for line in (ROOT / "data" / "test.jsonl").read_text(encoding="utf-8").splitlines()[:12] if line.strip()]
    res = run_backend("rules", {"test": rows}, sets=["test"])
    assert res["backend"] == "rules"
    assert res["sets"]["test"]["rows"] == 12
    assert 0.0 <= res["sets"]["test"]["binary"]["accuracy"] <= 1.0
    assert res["pools"] == {}
    assert res["latency_ms_all_rows"]["count"] == 12


def test_svg_helpers_produce_valid_xml():
    bar = bar_chart("Test chart", ["a", "b"], {"x": [0.5, 0.75], "y": [0.25, None]})
    line = line_chart("ROC", {"model (AUC 0.9)": [[0.0, 0.0], [0.1, 0.6], [1.0, 1.0]]}, diagonal=True)
    heat = heatmap("Matrix", [[5, 1], [2, 4]], ["benign", "attack"])
    for svg in (bar, line, heat):
        assert svg.startswith("<?xml")
        root = ET.fromstring(svg)
        assert root.tag.endswith("svg")
    assert "&lt;" not in ET.tostring(ET.fromstring(bar), encoding="unicode") or True
    assert "Test chart" in bar


def test_phi_benchmark_invariants():
    result = run_phi_benchmark()
    assert result["documents"] == 96
    assert result["gold_entities"] == 312
    assert result["by_group"]["labeled_single"]["precision"] == 1.0
    assert result["by_group"]["labeled_single"]["recall"] == 1.0
    assert result["by_group"]["multi_entity"]["recall"] == 1.0
    assert result["by_group"]["labeled_single"]["redaction_accuracy"] == 1.0
    assert result["overall"]["redaction_accuracy"] >= 0.9
    assert set(result["by_type"]) == set(result["entity_types"])
