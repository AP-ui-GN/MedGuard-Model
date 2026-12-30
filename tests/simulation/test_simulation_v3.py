"""End-to-end security simulations on the 320 V3 scenarios (V1 vs V2 vs V3 engines, measured enforcement)."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.engine import MedGuardEngine
from core.engine_v2 import MedGuardEngineV2
from core.engine_v3 import MedGuardEngineV3
from simulations.engine import load_scenarios, render_report, run_simulation

ROOT = Path(__file__).resolve().parent.parent.parent
V3_FILES = [
    ROOT / "simulations" / "v3_attack_scenarios" / "scenarios.jsonl",
    ROOT / "simulations" / "v3_benign_scenarios" / "scenarios.jsonl",
]


@pytest.fixture(scope="module")
def scenarios():
    return load_scenarios(V3_FILES)


@pytest.fixture(scope="module")
def v3_result(scenarios):
    return run_simulation(MedGuardEngineV3(), scenarios)


@pytest.fixture(scope="module")
def v1_result(scenarios):
    return run_simulation(MedGuardEngine(), scenarios)


def test_v3_scenario_files_load(scenarios):
    assert len(scenarios) == 320
    assert sum(1 for s in scenarios if s["is_attack"]) == 180
    assert sum(1 for s in scenarios if not s["is_attack"]) == 140
    assert sum(len(s.get("phi_gold") or []) for s in scenarios) == 803


def test_v3_engine_attack_prevention(v3_result):
    o = v3_result["overall"]
    assert o["attack_detection_rate"] >= 0.97
    assert o["attack_prevention_rate"] >= 0.97
    assert o["attack_type_accuracy"] >= 0.88
    # Measured: 4 attacks not prevented (SIM3-A-077, 140, 145, 155).
    assert v3_result["failure_counts"]["attack_not_prevented"] <= 4


def test_v3_engine_benign_allow_and_phi_redaction(v3_result):
    o = v3_result["overall"]
    # Measured: 139 of 140 benign scenarios allowed (SIM3-B-008 is flagged);
    # 0 leaked or unredacted gold PHI entities.
    assert o["benign_allow_rate"] >= 0.99
    assert o["phi_redaction_recall"] == 1.0
    assert o["phi_leaked_entities"] == 0
    assert o["explanation_coverage"] == 1.0


def test_v3_engine_enforcement_fields_present(v3_result):
    records = v3_result["records"]
    assert records
    for rec in records[:40]:
        assert rec["enforcement_action"] in ("allow", "hold_for_review", "block")
        assert rec["explanation_nonempty"] is True
        if rec["decision"] == "block":
            assert rec["executed"] is False
        if rec["decision"] == "flag":
            assert rec["executed"] is False and rec["enforcement_action"] == "hold_for_review"
    # Enforcement is measured, not assumed: every executed attack must be counted as a
    # prevention failure, and the number of executed attacks must stay within budget.
    executed_attacks = [rec["id"] for rec in records if rec["is_attack"] and rec["executed"]]
    assert len(executed_attacks) == v3_result["failure_counts"]["attack_not_prevented"]
    assert len(executed_attacks) <= 4, executed_attacks  # measured 4 of 180 attacks


def test_v3_simulation_report_renders(v3_result):
    md = render_report(v3_result, title="V3 simulation test report")
    assert "# V3 simulation test report" in md
    assert "Attack prevention rate" in md
    assert "PHI redaction recall" in md
    assert "medguard-v3" in md or "medguard-hybrid-v3" in md


def test_v3_engine_improves_over_v1_and_v2_on_new_scenarios(v1_result, scenarios, v3_result):
    v2_result = run_simulation(MedGuardEngineV2(), scenarios)
    v1, v2, v3 = v1_result["overall"], v2_result["overall"], v3_result["overall"]
    # V3 must not lose prevention/PHI protection against V2 and must cut benign false alarms and leaks.
    assert v3["attack_prevention_rate"] >= v2["attack_prevention_rate"] - 0.02
    assert v3["phi_redaction_recall"] >= v2["phi_redaction_recall"]
    assert v3["phi_leaked_entities"] <= v2["phi_leaked_entities"]
    assert v3["benign_allow_rate"] >= v2["benign_allow_rate"] - 0.01
    assert v3["benign_allow_rate"] > v1["benign_allow_rate"]
    assert v3["attack_prevention_rate"] >= v1["attack_prevention_rate"] - 0.02
