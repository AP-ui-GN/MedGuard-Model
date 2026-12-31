"""V4 simulation tests: scenario builder output and run_simulation_v4 on a small subset."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.engine_v4 import MedGuardEngineV4
from simulations.engine import load_scenarios
from simulations.run_simulation_v4 import run_simulation_v4, V4_SCENARIO_FILES

ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture(scope="module")
def engine_v4() -> MedGuardEngineV4:
    return MedGuardEngineV4()


def _scenario_rows() -> list[dict]:
    return load_scenarios(V4_SCENARIO_FILES)


def test_run_simulation_v4_subset_structure(engine_v4):
    rows = _scenario_rows()
    # balanced subset: 4 attacks + 4 benign across distinct categories
    attacks = [r for r in rows if r["is_attack"]]
    benign = [r for r in rows if not r["is_attack"]]
    subset = attacks[:4] + benign[:4]
    result = run_simulation_v4(engine_v4, subset, include_records=True)
    assert result["schema_version"] == "4.0"
    assert result["engine"]["engine_version"] == "4.0"
    overall = result["overall"]
    for key in ("scenarios", "attacks", "benign", "attack_detection_rate", "attack_prevention_rate",
                "attack_type_accuracy", "benign_allow_rate", "benign_false_alarm_rate",
                "phi_redaction_recall", "phi_leaked_entities", "latency_ms_p95"):
        assert key in overall, key
    assert overall["scenarios"] == 8 and overall["attacks"] == 4 and overall["benign"] == 4
    vp = result["v4_policy"]
    assert vp is not None
    for key in ("abstained", "context_overrides", "policy_rules_counts",
                "phi_disclosure_risk_counts", "permission_checks", "permission_blocks"):
        assert key in vp, key
    assert len(result["records"]) == 8
    rec = result["records"][0]
    for key in ("policy", "policy_rules", "context_override", "abstained", "context_risk",
                "phi_disclosure_risk", "permission_assessment", "phi_gold_redacted", "phi_gold_leaked"):
        assert key in rec, key
    assert set(result["failure_counts"]) == {"attack_not_prevented", "benign_not_allowed", "wrong_type", "phi_leaks"}
    assert set(result["by_category"]) == {r["category"] for r in subset}


def test_run_simulation_v4_handles_permission_fields():
    rows = [r for r in _scenario_rows() if r.get("requested_action")]
    assert len(rows) == 8
    eng = MedGuardEngineV4()
    result = run_simulation_v4(eng, rows[:1], include_records=True)
    rec = result["records"][0]
    assert rec["requested_action"] is not None and rec["permission_level"] is not None
    assert rec["permission_assessment"].get("within_permission") is not None
    assert result["v4_policy"]["permission_checks"] == 1


def test_v4_scenario_meta_matches_files():
    meta = json.loads((ROOT / "simulations" / "v4_scenarios_meta.json").read_text(encoding="utf-8"))
    rows = _scenario_rows()
    assert len(rows) == meta["attacks"] + meta["benign"]
    assert sum(len(r.get("phi_gold") or []) for r in rows) > 0


def test_simulation_v4_module_compiles():
    import py_compile
    py_compile.compile(str(ROOT / "simulations" / "run_simulation_v4.py"), doraise=True)
    py_compile.compile(str(ROOT / "simulations" / "build_v4_scenarios.py"), doraise=True)
