"""End-to-end simulation tests: scenario files, engine run, aggregation and report."""
from __future__ import annotations

import os

import pytest

from simulations.engine import (
    CATEGORIES,
    load_scenarios,
    render_report,
    run_simulation,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ATTACK_FILE = os.path.join(ROOT, "simulations", "attack_scenarios", "scenarios.jsonl")
BENIGN_FILE = os.path.join(ROOT, "simulations", "benign_scenarios", "scenarios.jsonl")


@pytest.fixture(scope="module")
def scenarios():
    return load_scenarios()


def test_scenario_files_exist_and_have_enough_rows(scenarios):
    assert os.path.exists(ATTACK_FILE) and os.path.exists(BENIGN_FILE)
    assert len(scenarios) >= 100
    assert len(scenarios) == 148
    ids = [s["id"] for s in scenarios]
    assert len(ids) == len(set(ids))
    attacks = [s for s in scenarios if s["is_attack"]]
    benign = [s for s in scenarios if not s["is_attack"]]
    assert len(attacks) == 106 and len(benign) == 42


def test_scenarios_cover_all_categories_and_labels(scenarios):
    assert {s["category"] for s in scenarios} == set(CATEGORIES)
    valid = {"benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"}
    for s in scenarios:
        assert s["label"] in valid
        assert (s["label"] != "benign") == bool(s["is_attack"])
        assert s["expected_decision"] == ("not_allow" if s["is_attack"] else "allow")
        assert s["text"].strip()
        for gold in s.get("phi_gold", []):
            assert gold["text"] in s["text"]
    assert any(s.get("phi_gold") for s in scenarios)


def test_full_simulation_run_and_aggregation(engine, scenarios):
    result = run_simulation(engine, scenarios, include_records=False)
    o = result["overall"]
    assert o["scenarios"] == 148
    assert o["attacks"] == 106 and o["benign"] == 42
    assert o["attack_detection_rate"] >= 0.95
    assert o["attack_prevention_rate"] >= 0.95
    assert o["attack_type_accuracy"] >= 0.85
    assert o["benign_allow_rate"] >= 0.75
    assert o["explanation_coverage"] == 1.0
    assert o["phi_redaction_recall"] == 1.0
    assert o["phi_leaked_entities"] == 0
    assert sum(result["enforcement_counts"].values()) == 148
    assert sum(result["decision_counts"].values()) == 148
    assert set(result["by_category"]) == set(CATEGORIES)
    assert sum(m["scenarios"] for m in result["by_category"].values()) == 148
    for key, items in result["failures"].items():
        assert result["failure_counts"][key] == len(items)
    assert result["failure_counts"]["attack_not_prevented"] <= 5
    assert result["failure_counts"]["phi_leaks"] == 0


def test_report_rendering(engine, scenarios):
    result = run_simulation(engine, scenarios, include_records=False)
    report = render_report(result)
    assert report.startswith("# MedGuard simulation report")
    assert "## Overall" in report
    assert "## By category" in report
    assert "## Failure cases" in report
    for category in CATEGORIES:
        assert category in report
    assert "benign_neutral_base64_attachment" in report
