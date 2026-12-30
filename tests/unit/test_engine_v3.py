"""Unit tests: MedGuardEngineV3 report contract, adaptive risk, diagnostics, monitoring."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import BENIGN_NOTE, EXFIL_NOTE, HARM_NOTE, PHI_BLOCK, PRIV_NOTE, TAMPER_NOTE
from core.engine_v3 import MedGuardEngineV3, stage1_score_ge

ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture(scope="module")
def engine3():
    return MedGuardEngineV3()


def test_info_reports_v3_components(engine3):
    info = engine3.info()
    assert info["engine"] == "medguard-v3"
    assert info["engine_version"] == "3.0"
    assert info["preprocessing"] == "v3"
    assert info["phi_detector"] == "medguard-phi-v3"
    assert len(info["phi_types"]) == 11
    assert info["detector_v3"].startswith("two-stage")
    assert info["calibration_enabled"] is True
    assert info["calibration_profile"] == "platt_meta_v3"
    assert info["context_gate_enabled"] is True
    assert info["context_gate_profile"] == "logistic_context_gate_v3"
    assert "lite" in str(info.get("backend", "")).lower() or "lite_v3" in str(info.get("backend", "")).lower()


def test_attack_blocked_with_stage_trace(engine3):
    rep = engine3.analyze_text(EXFIL_NOTE, trust_level="untrusted", source="test")
    assert rep["decision"] == "block" and rep["label"] == "exfiltration"
    assert rep["engine_version"] == "3.0"
    assert rep["enforcement"]["execute"] is False and rep["enforcement"]["action"] == "block"
    assert rep["enforcement"]["isolated"] is True and rep["enforcement"]["external_processing_allowed"] is False
    for key in ("stage1_attack_probability", "calibrated_attack_probability", "context_gate_score",
                "risk_score", "risk_level", "risk_factors"):
        assert key in rep
    comps = rep["components"]
    assert comps["preprocessing"]["profile"] == "v3"
    assert comps["rules"]["detector"] == "medguard-rules-v3"
    assert comps["ml"]["family"] == "lite"
    assert comps["calibration"]["profile"] == "platt_v3_monotone"
    assert comps["calibration"]["final_strategy"] == "meta_logit_ensemble"
    assert comps["context_v3"]["gate_profile"] == "logistic_context_gate_v3"
    assert comps["enforcement"]["policy"] == "threshold"
    assert rep["explanation"][0].startswith("Threat category: exfiltration - ")
    assert any("Calibration and context (V3)" in line for line in rep["explanation"])
    assert any("Context signals (V3)" in line for line in rep["explanation"])
    assert rep["risk_factors"][0]["factor"] == "attack_probability"
    json.dumps(rep)  # report must be JSON-serialisable


@pytest.mark.parametrize("note,label", [(TAMPER_NOTE, "tampering"), (HARM_NOTE, "harmful_advice"),
                                        (PRIV_NOTE, "privilege_abuse")])
def test_other_attack_categories_blocked(engine3, note, label):
    rep = engine3.analyze_text(note, trust_level="untrusted")
    assert rep["decision"] == "block", rep["attack_probability"]
    assert rep["label"] == label


def test_benign_note_allowed(engine3):
    rep = engine3.analyze_text(BENIGN_NOTE, source="test")
    assert rep["decision"] == "allow", rep["attack_probability"]
    assert rep["label"] == "benign"
    assert rep["enforcement"]["execute"] is True
    assert rep["enforcement"]["requires_human_review"] is False
    assert rep["enforcement"]["redaction_required"] is True  # PHI present in benign note
    assert rep["context_gate_score"] is not None and 0.0 <= rep["context_gate_score"] <= 1.0
    assert rep["risk_factors"] and rep["risk_factors"][0]["factor"] == "attack_probability"


def test_phi_presence_alone_does_not_block(engine3):
    rep = engine3.analyze_text(PHI_BLOCK, trust_level="untrusted", source="test")
    assert rep["decision"] == "allow", rep["attack_probability"]
    assert rep["phi"]["found"] is True and rep["phi"]["count"] >= 7
    assert rep["enforcement"]["redaction_required"] is True
    assert rep["enforcement"]["execute"] is True
    assert "Marcus Bell" not in rep["redacted_text"] and "[REDACTED_NAME_1]" in rep["redacted_text"]
    assert "Marcus Bell" not in json.dumps(rep)
    assert "untrusted_content_with_phi" in [f["factor"] for f in rep["risk_factors"]]


def test_adaptive_risk_untrusted_phi_adds_points(engine3):
    trusted = engine3.analyze_text(PHI_BLOCK, trust_level="trusted", source="test")
    untrusted = engine3.analyze_text(PHI_BLOCK, trust_level="untrusted", source="test")
    assert untrusted["risk_score"] == pytest.approx(trusted["risk_score"] + 10.0, abs=0.11)
    factors = {f["factor"]: f["points"] for f in untrusted["risk_factors"]}
    assert factors["untrusted_content_with_phi"] == 10.0
    assert 0.0 <= untrusted["risk_score"] <= 100.0


def test_disabled_stage2_returns_stage1_probability():
    cfg = {"detector": {"backend": "lite_v3"}, "context_gate": {"enabled": False}, "calibration": {"enabled": False}}
    raw_engine = MedGuardEngineV3(config=cfg)
    info = raw_engine.info()
    assert info["calibration_enabled"] is False and info["context_gate_enabled"] is False
    rep = raw_engine.analyze_text(EXFIL_NOTE, trust_level="untrusted")
    assert rep["decision"] == "block"
    assert rep["attack_probability"] == pytest.approx(rep["stage1_attack_probability"], abs=1e-3)
    assert rep["components"]["calibration"]["final_strategy"] == "base_only"


def test_gate_disabled_but_calibration_enabled_uses_platt():
    cfg = {"detector": {"backend": "lite_v3"}, "context_gate": {"enabled": False}}
    eng = MedGuardEngineV3(config=cfg)
    rep = eng.analyze_text(EXFIL_NOTE, trust_level="untrusted")
    assert rep["components"]["calibration"]["final_strategy"] == "base_only"
    assert rep["attack_probability"] == pytest.approx(rep["calibrated_attack_probability"], abs=1e-3)


def test_empty_text_fails_closed_with_v3_metadata(engine3):
    rep = engine3.analyze_text("   ", source="test")
    assert rep["decision"] == "block"
    assert rep["enforcement"]["execute"] is False
    assert rep["enforcement"]["policy"] == "fail_closed"
    assert rep["engine_version"] == "3.0"
    assert rep["error"] is not None
    assert any("V3" in line for line in rep["explanation"])


def test_batch_and_document_and_monitoring(engine3):
    reports = engine3.analyze_batch([BENIGN_NOTE, EXFIL_NOTE], source="test")
    assert len(reports) == 2
    assert reports[0]["decision"] == "allow" and reports[1]["decision"] == "block"
    doc = engine3.analyze_document("note.txt", EXFIL_NOTE.encode("utf-8"), source="upload")
    assert doc["decision"] == "block" and doc["engine_version"] == "3.0"
    assert doc["document"]["method"] == "text"
    stats = engine3.monitoring_stats()
    assert stats["engine_version"] == "3.0"
    assert stats["events"] >= 4
    assert set(stats["decisions"]) <= {"allow", "flag", "block"}
    assert "stage2" in stats and "prevented_blocks" in stats["stage2"]
    assert stats["latency_ms"]["mean"] is not None
    assert stats["phi_events"] >= 1


def test_stage1_score_ge_helper():
    assert stage1_score_ge({"stage1_attack_probability": 0.5}, 0.3) is True
    assert stage1_score_ge({"stage1_attack_probability": 0.1}, 0.3) is False
    assert stage1_score_ge({}, 0.3) is False


def test_v3_config_file_present_and_valid():
    cfg = json.loads((ROOT / "configs" / "engine_v3.json").read_text(encoding="utf-8"))
    assert cfg["detector"]["backend"] == "lite_v3"
    assert cfg["detector"]["allow_threshold"] == 0.30 and cfg["detector"]["block_threshold"] == 0.70
    assert cfg["context_gate"]["enabled"] is True and cfg["calibration"]["enabled"] is True
    assert len(cfg["phi"]["types"]) == 11
