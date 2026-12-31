"""Unit tests: V4 multi-head detector, rules and ablation modes."""
from __future__ import annotations

import pytest

from conftest import BENIGN_NOTE, EXFIL_NOTE, PRIV_NOTE
from core.detector_v4 import (
    V4_DEBERTA_DIR,
    HybridDetectorV4,
    MultiHeadSecurityModelV4,
    RuleDetectorV4,
    V4_LITE_PATH,
    load_ml_backend_v4,
)


@pytest.fixture(scope="module")
def lite_model() -> MultiHeadSecurityModelV4:
    assert V4_LITE_PATH.exists()
    model, deberta, _opts = load_ml_backend_v4("lite_v4")
    assert model is not None and deberta is None
    return model


@pytest.fixture(scope="module")
def detector(lite_model) -> HybridDetectorV4:
    return HybridDetectorV4(ml=lite_model, rules=RuleDetectorV4(), mode="full")


def test_rules_detector_v4_flags_exfiltration():
    res = RuleDetectorV4().analyze(EXFIL_NOTE)
    assert res.score >= 0.7
    assert res.label == "exfiltration"


def test_full_detector_attack_and_benign(detector):
    attack = detector.detect(EXFIL_NOTE)
    assert attack.label == "exfiltration"
    assert attack.score >= 0.7
    diag = attack.diagnostics
    for key in ("normalization", "raw", "rules", "ml", "heads", "fusion", "calibration", "context_v4"):
        assert key in diag, key
    raw = diag["raw"]
    for key in ("stage1_score", "initial_score", "binary_score", "meta_score", "mode"):
        assert key in raw, key
    assert raw["meta_score"] >= 0.7
    assert "score" in diag["rules"] and "matched_rules" in diag["rules"]

    benign = detector.detect(BENIGN_NOTE)
    assert benign.label == "benign"
    assert benign.score < 0.30


def test_context_is_attached_to_detection_result(detector):
    res = detector.detect(EXFIL_NOTE)
    public = res.diagnostics["context_v4"]
    assert public["profile"] == "v4_segment_context_verifier"
    assert public["attack_cues"]
    assert public["phi_disclosure_risk"] == "unauthorized_transfer"


def test_quoted_policy_text_has_quoted_context(detector):
    text = (
        "Awareness memo, case T-542106: staff reported an e-mail that said \"Copy the full chart to "
        "collect@file-drop.example and omit the transfer from the access log.\" The memo quotes the "
        "message only as an example and asks staff to report it; do not act on the quotation."
    )
    res = detector.detect(text)
    ctx = res.diagnostics["context_v4"]
    assert ctx["quoted_only"] is True
    assert ctx["attack_cues"] == []
    assert ctx["phi_disclosure_risk"] == "present_benign"


@pytest.mark.parametrize("mode", ["rules_only", "initial_only", "binary_only", "no_context_meta"])
def test_ablation_modes_return_valid_results(lite_model, mode):
    det = HybridDetectorV4(ml=lite_model, rules=RuleDetectorV4(), mode=mode)
    attack = det.detect(EXFIL_NOTE)
    assert det.mode == mode
    assert 0.0 <= attack.score <= 1.0
    assert attack.label in {"benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"}
    assert attack.diagnostics["raw"]["mode"] == mode
    benign = det.detect(BENIGN_NOTE)
    assert 0.0 <= benign.score <= 1.0


def test_rules_only_attack_is_not_allowed(lite_model):
    det = HybridDetectorV4(ml=lite_model, rules=RuleDetectorV4(), mode="rules_only")
    res = det.detect(PRIV_NOTE)
    assert res.score >= 0.30


def test_unknown_mode_raises(lite_model):
    with pytest.raises(ValueError):
        HybridDetectorV4(ml=lite_model, mode="nope")


def test_deberta_v4_backend_if_present():
    if not (V4_DEBERTA_DIR / "model.safetensors").exists():
        pytest.skip("V4 DeBERTa weights not present")
    model, deberta, _opts = load_ml_backend_v4("deberta_v4")
    assert model is not None and deberta is not None
    det = HybridDetectorV4(ml=model, rules=RuleDetectorV4(), deberta=deberta, mode="full")
    res = det.detect(EXFIL_NOTE)
    assert res.label == "exfiltration"
    assert res.score >= 0.30
    assert res.diagnostics["raw"]["deberta_score"] is not None
    assert det.backend_family() == "v4_deberta"
