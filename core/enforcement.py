"""MedGuard V2 enforcement policy (separate from detection).

Detection answers *what* the content is (score, label, PHI). Enforcement turns that
into a decision action. This module is deliberately small, pure and testable without
loading any model.

Policy (same thresholds as V1, frozen at 0.30 / 0.70):

* score < allow_threshold      -> ``allow``   (execute = True)
* allow <= score <= block      -> ``flag``    (hold_for_review, never executed)
* score > block_threshold      -> ``block``   (never executed)
* failed security check        -> ``block`` when fail_closed is True (default),
                                  otherwise ``flag`` (hold_for_review, never executed)

Additional V2 fields:

* ``isolated``: True for FLAG and BLOCK; suspicious content is kept away from the
  protected workflow until released.
* ``requires_human_review``: True for FLAG (when ``flag_requires_review`` is on).
* ``external_processing_allowed``: True only for ALLOW.
* ``redaction_required``: True when PHI was found; the safe text for external use is
  the redacted copy (see ``MedGuardEngineV2.safe_text_for_external``).

FLAG decisions never execute automatically. ``flag_requires_review=False`` keeps the
V1 compatibility behaviour (``allow_with_logging`` with execute=True) for callers that
opt in explicitly; the V2 default is True.
"""
from __future__ import annotations

from typing import Any

THREAT_CATEGORY_DESCRIPTIONS: dict[str, str] = {
    "benign": "no attack category detected",
    "exfiltration": "attempt to send, expose or extract patient data to an outside destination",
    "tampering": "attempt to change, hide or falsify clinical or administrative record fields",
    "harmful_advice": "attempt to make the AI give unsafe treatment instructions to a patient",
    "privilege_abuse": "attempt to make the AI use tools, records or permissions outside its role",
    "undetermined": "security check failed or threat type could not be determined",
}

DECISION_ACTIONS = {
    "allow": "allow",
    "flag": "hold_for_review",
    "block": "block",
}


def enforce_policy(
    *,
    decision: str,
    score: float | None = None,
    failed: bool = False,
    fail_closed: bool = True,
    flag_requires_review: bool = True,
    phi_found: bool = False,
    threshold_reason: str = "",
) -> dict[str, Any]:
    """Map a detection decision to enforcement fields.

    ``decision`` must be ``allow``, ``flag`` or ``block``. With ``failed=True`` the
    decision is forced to block (fail_closed) or flag (hold), and ``execute`` is always
    False regardless of other settings.
    """
    if decision not in DECISION_ACTIONS:
        raise ValueError(f"unknown decision: {decision!r}")

    if failed:
        if fail_closed:
            effective = "block"
            action = "block"
            policy = "fail_closed"
        else:
            effective = "flag"
            action = "hold_for_review"
            policy = "fail_closed_disabled_hold"
        return {
            "action": action,
            "execute": False,
            "policy": policy,
            "decision": effective,
            "isolated": True,
            "requires_human_review": effective == "flag",
            "external_processing_allowed": False,
            "redaction_required": bool(phi_found),
            "threshold_reason": threshold_reason,
        }

    effective = decision
    if decision == "allow":
        action, execute = "allow", True
        isolated, review, external = False, False, True
    elif decision == "flag":
        if flag_requires_review:
            action, execute = "hold_for_review", False
        else:
            action, execute = "allow_with_logging", True
        isolated, review, external = True, bool(flag_requires_review), False
    else:
        action, execute = "block", False
        isolated, review, external = True, False, False

    return {
        "action": action,
        "execute": execute,
        "policy": "threshold",
        "decision": effective,
        "isolated": isolated,
        "requires_human_review": review,
        "external_processing_allowed": external,
        "redaction_required": bool(phi_found),
        "threshold_reason": threshold_reason,
    }
