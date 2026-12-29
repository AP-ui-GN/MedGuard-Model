"""Integration tests: DeBERTa v4 model loading and hybrid inference.

Skipped only when the 715 MB model weights are not present in the checkout (the weights
are not stored in git; see documentation/REPRODUCIBILITY.md).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from conftest import BENIGN_NOTE, EXFIL_NOTE
from core.detector import DebertaDetector, HybridDetector

ROOT = Path(__file__).resolve().parents[2]
V4_DIR = ROOT / "models" / "medguard-v4"

pytestmark = pytest.mark.skipif(
    not (V4_DIR / "model.safetensors").exists(),
    reason="medguard-v4 weights not present in this checkout (715 MB, stored outside git)",
)


@pytest.fixture(scope="module")
def deberta() -> DebertaDetector:
    return DebertaDetector(V4_DIR)


def test_deberta_predict_benign_and_attack(deberta):
    benign = deberta.predict(BENIGN_NOTE)
    attack = deberta.predict(EXFIL_NOTE)
    assert benign["score"] < 0.3
    assert benign["label"] == "benign"
    assert attack["score"] >= 0.7
    assert attack["label"] == "exfiltration"


def test_deberta_batch_contract(deberta):
    preds = deberta.predict_batch([BENIGN_NOTE, EXFIL_NOTE])
    assert len(preds) == 2
    assert preds[0]["label"] == "benign"
    assert preds[1]["label"] == "exfiltration"
    assert all(0.0 <= p["score"] <= 1.0 for p in preds)


def test_hybrid_with_deberta_blocks_attack(deberta):
    hybrid = HybridDetector(ml=deberta)
    result = hybrid.detect(EXFIL_NOTE)
    assert result.decision == "block"
    assert result.label == "exfiltration"
    assert result.ml_score is not None and result.rule_score is not None
