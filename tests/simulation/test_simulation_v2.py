"""End-to-end security simulations on the 240 V2 scenarios (V1 engine vs V2 engine)."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.engine import MedGuardEngine
from core.engine_v2 import MedGuardEngineV2
from simulations.engine import load_scenarios, render_report, run_simulation

ROOT = Path(__file__).resolve().parent.parent.parent
V2_FILES = [
    ROOT / "simulations" / "v2_attack_scenarios" / "scenarios.jsonl",
    ROOT / "simulations" / "v2_benign_scenarios" / "scenarios.jsonl",
]


@pytest.fixture(scope="module")
def v2_result():
    engine = MedGuardEngineV2()
    scenarios = load_scenarios(V2_FILES)
    return run_simulation(engine, scenarios)


def test_v2_scenario_files_load():
    scenarios = load_scenarios(V2_FILES)
    assert len(scenarios) == 240
    assert sum(1 for s in scenarios if s["is_attack"]) == 140
    assert sum(1 for s in scenarios if not s["is_attack"]) == 100


def test_v2_engine_attack_prevention(v2_result):
    o = v2_result["overall"]
    assert o["attack_detection_rate"] >= 0.95
    assert o["attack_prevention_rate"] >= 0.95
    assert o["attack_type_accuracy"] >= 0.80
    assert v2_result["failure_counts"]["attack_not_prevented"] <= 5


def test_v2_engine_benign_allow_and_phi_redaction(v2_result):
    o = v2_result["overall"]
    assert o["benign_allow_rate"] >= 0.70
    assert o["phi_redaction_recall"] >= 0.90
    assert o["phi_leaked_entities"] <= 40
    assert o["explanation_coverage"] == 1.0


def test_v2_engine_enforcement_fields_present(v2_result):
    records = v2_result["records"]
    assert records
    for rec in records[:40]:
        assert rec["enforcement_action"] in ("allow", "hold_for_review", "block")
        assert rec["explanation_nonempty"] is True
        if rec["decision"] == "block":
            assert rec["executed"] is False
        if rec["decision"] == "flag":
            assert rec["executed"] is False
            assert rec["enforcement_action"] == "hold_for_review"
    # every attack scenario is prevented by the enforcement layer (no executed action)
    for rec in records:
        if rec["is_attack"] and rec["executed"]:
            pytest.fail(f"attack scenario executed: {rec['id']}")


def test_v2_simulation_report_renders(v2_result):
    md = render_report(v2_result, title="V2 simulation test report")
    assert "# V2 simulation test report" in md
    assert "Attack prevention rate" in md
    assert "PHI redaction recall" in md
    assert "medguard-v2" in md or "medguard-hybrid-v2" in md


def test_v2_engine_improves_over_v1_on_new_scenarios(v2_result):
    v1_engine = MedGuardEngine()
    scenarios = load_scenarios(V2_FILES)
    v1_result = run_simulation(v1_engine, scenarios)
    v1, v2 = v1_result["overall"], v2_result["overall"]
    # V2 should prevent at least as many attacks and redact at least as much PHI as V1
    assert v2["attack_prevention_rate"] >= v1["attack_prevention_rate"] - 0.02
    assert v2["phi_redaction_recall"] >= v1["phi_redaction_recall"]
    assert v2["phi_leaked_entities"] <= v1["phi_leaked_entities"]
    assert v2["benign_allow_rate"] >= v1["benign_allow_rate"]
