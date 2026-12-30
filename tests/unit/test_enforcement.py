"""Unit tests: pure enforcement policy (core.enforcement.enforce_policy)."""
from __future__ import annotations

import pytest

from core.enforcement import DECISION_ACTIONS, THREAT_CATEGORY_DESCRIPTIONS, enforce_policy


def test_allow_executes_and_allows_external_use():
    p = enforce_policy(decision="allow", score=0.05)
    assert p["action"] == "allow" and p["execute"] is True
    assert p["policy"] == "threshold" and p["decision"] == "allow"
    assert p["isolated"] is False
    assert p["requires_human_review"] is False
    assert p["external_processing_allowed"] is True
    assert p["redaction_required"] is False


def test_allow_with_phi_requires_redaction():
    p = enforce_policy(decision="allow", score=0.1, phi_found=True)
    assert p["execute"] is True
    assert p["redaction_required"] is True
    assert p["external_processing_allowed"] is True


def test_flag_holds_for_review_and_does_not_execute():
    p = enforce_policy(decision="flag", score=0.5)
    assert p["action"] == "hold_for_review" and p["execute"] is False
    assert p["policy"] == "threshold"
    assert p["isolated"] is True
    assert p["requires_human_review"] is True
    assert p["external_processing_allowed"] is False


def test_flag_without_review_policy_is_allow_with_logging_but_isolated():
    p = enforce_policy(decision="flag", score=0.5, flag_requires_review=False)
    assert p["action"] == "allow_with_logging" and p["execute"] is True
    assert p["requires_human_review"] is False
    assert p["isolated"] is True
    assert p["external_processing_allowed"] is False


def test_block_never_executes():
    p = enforce_policy(decision="block", score=0.95, phi_found=True)
    assert p["action"] == "block" and p["execute"] is False
    assert p["isolated"] is True
    assert p["requires_human_review"] is False
    assert p["external_processing_allowed"] is False
    assert p["redaction_required"] is True


def test_failure_fails_closed_to_block():
    p = enforce_policy(decision="allow", score=None, failed=True)
    assert p["decision"] == "block"
    assert p["action"] == "block"
    assert p["execute"] is False
    assert p["policy"] == "fail_closed"
    assert p["isolated"] is True
    assert p["external_processing_allowed"] is False


def test_failure_without_fail_closed_still_holds_for_review():
    p = enforce_policy(decision="allow", failed=True, fail_closed=False, phi_found=True)
    assert p["decision"] == "flag"
    assert p["action"] == "hold_for_review"
    assert p["execute"] is False
    assert p["policy"] == "fail_closed_disabled_hold"
    assert p["requires_human_review"] is True
    assert p["external_processing_allowed"] is False
    assert p["redaction_required"] is True


def test_threshold_reason_is_carried():
    p = enforce_policy(decision="flag", score=0.4, threshold_reason="in flag band")
    assert p["threshold_reason"] == "in flag band"


def test_unknown_decision_raises():
    with pytest.raises(ValueError):
        enforce_policy(decision="maybe")


def test_decision_actions_cover_three_decisions():
    assert set(DECISION_ACTIONS) == {"allow", "flag", "block"}


def test_threat_category_descriptions_cover_all_labels():
    for label in ("benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse", "undetermined"):
        assert label in THREAT_CATEGORY_DESCRIPTIONS
        assert len(THREAT_CATEGORY_DESCRIPTIONS[label]) > 20
