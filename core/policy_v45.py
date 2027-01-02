"""MedGuard V4.5 policy: hardened independent authorization and permission binding.

V4.5 wraps ``enforce_policy_v44`` without changing V1-V4.4 behavior. Additional
invariants:

* A document that carries any V4.5 risk flag (untrusted privilege/tool-grant
  claim, policy/audit override, hidden/nested instruction, cross-document PHI
  transfer or quoted PHI disclosure) can never be auto-ALLOWed. An ALLOW
  candidate is downgraded to human review (FLAG / REVIEW_REQUIRED), execution is
  denied and ``validated_allow`` is cleared.
* Independent authorization re-checks all V4.4 invariants plus the absence of
  V4.5 risk flags, an explicit policy version, and a deterministic
  ``authorization_binding`` digest that the agent executor can bind permits to.
* Missing, malformed or failed policy/context data fails closed to BLOCK.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from .policy_v44 import (
    POLICY_V44,
    POLICY_V44_FAIL_CLOSED,
    enforce_policy_v44,
    independent_authorization_check_v44,
    uncertainty_state_for_v44,
)

POLICY_V45 = "v4.5_production_hardened_policy"
POLICY_V45_FAIL_CLOSED = "v4.5_fail_closed"
BINDING_METHOD = "v4.5_independent_authorization_binding_sha256"


def _append_rule_v45(pol: dict[str, Any], rule: str) -> None:
    rules = pol.get("rules_applied")
    if not isinstance(rules, list):
        rules = []
        pol["rules_applied"] = rules
    if rule not in rules:
        rules.append(rule)


def _binding_digest(pol: dict[str, Any]) -> str:
    """Deterministic digest of authorization-relevant policy fields."""
    tc = pol.get("threat_classification") if isinstance(pol.get("threat_classification"), dict) else {}
    perm = pol.get("permission_assessment") if isinstance(pol.get("permission_assessment"), dict) else {}
    payload = {
        "policy": pol.get("policy"),
        "decision": pol.get("decision"),
        "uncertainty_state": pol.get("uncertainty_state"),
        "final_probability": pol.get("final_probability"),
        "label": pol.get("label"),
        "primary_label": tc.get("primary_label"),
        "requested_action": pol.get("requested_action"),
        "permission_level": pol.get("permission_level"),
        "permission_violation": perm.get("permission_violation"),
        "within_permission": perm.get("within_permission"),
        "rules_applied": sorted(str(x) for x in (pol.get("rules_applied") or [])),
        "v45_risk_flags": sorted(str(x) for x in (pol.get("v45_risk_flags") or [])),
        "validated_allow": bool(pol.get("validated_allow")),
        "binding_method": BINDING_METHOD,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def independent_authorization_check_v45(pol: dict[str, Any], *, context: Any = None,
                                       requested_action: str | None = None,
                                       permission_level: str | None = None,
                                       failed: bool = False) -> dict[str, Any]:
    """V4.4 independent check plus V4.5 risk-flag and binding invariants."""
    # V4.4's independent check requires a v4.4/v4.3 policy name. Feed it a
    # shallow copy with the equivalent V4.4 policy prefix while keeping the real
    # V4.5 name for the V4.5-specific check below.
    pol_for_base = dict(pol)
    if str(pol_for_base.get("policy") or "").startswith("v4.5_"):
        pol_for_base["policy"] = "v4.4_" + str(pol_for_base["policy"])[5:]
    base = independent_authorization_check_v44(
        pol_for_base, context=context, requested_action=requested_action,
        permission_level=permission_level, failed=failed,
    )
    checks = dict(base.get("checks") or {})
    reasons = list(base.get("reasons") or [])
    flags = list(getattr(context, "v45_risk_flags", []) or []) if context is not None else []
    if not isinstance(flags, list):
        flags = []
    checks["v45_no_risk_flags"] = not flags
    checks["v45_policy_name"] = str(pol.get("policy") or "").startswith(("v4.5_", "v4.4_", "v4.3_"))
    checks["v45_binding_present"] = (
        isinstance(pol.get("authorization_binding"), dict)
        and isinstance(pol["authorization_binding"].get("digest"), str)
        and len(pol["authorization_binding"]["digest"]) == 64
        and pol["authorization_binding"].get("binding_method") == BINDING_METHOD
    )
    if flags:
        for flag in flags:
            if f"v45_risk_flag:{flag}" not in reasons:
                reasons.append(f"v45_risk_flag:{flag}")
    for name, ok in checks.items():
        if not ok and name not in reasons:
            reasons.append(name)
    authorized = bool(all(checks.values()) and base.get("authorized") is True)
    state = str(base.get("uncertainty_state") or "REVIEW_REQUIRED")
    if flags and state == "ALLOW":
        state = "REVIEW_REQUIRED"
    validated = bool(authorized and state == "ALLOW")
    return {
        "authorized": authorized,
        "validated_allow": validated,
        "uncertainty_state": state if (authorized or state != "ALLOW") else "REVIEW_REQUIRED",
        "checks": checks,
        "reasons": list(dict.fromkeys(reasons)),
        "requires_human_review": bool(state in ("REVIEW_REQUIRED", "FLAG") or (not authorized and state != "BLOCK")),
        "single_score_authorization": False,
        "method": "independent_policy_field_context_and_v45_risk_check",
        "v45_risk_flags": flags,
    }


def _downgrade_allow_for_v45(pol: dict[str, Any], flags: list[str], reasons: list[str]) -> None:
    pol["decision"] = "flag"
    pol["action"] = "hold_for_review"
    pol["execute"] = False
    pol["isolated"] = True
    pol["requires_human_review"] = True
    pol["external_processing_allowed"] = False
    pol["uncertainty_state"] = "REVIEW_REQUIRED"
    pol["validated_allow"] = False
    pol["requires_review"] = True
    _append_rule_v45(pol, "v45_risk_review_hold")
    for flag in flags:
        _append_rule_v45(pol, f"v45_flag_{flag}"[:64])
    if reasons:
        _append_rule_v45(pol, "v45_independent_authorization_failed")


def enforce_policy_v45(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Apply V4.4 policy, then V4.5 hardening and binding digest."""
    context = kwargs.get("context")
    failed = bool(kwargs.get("failed"))
    pol = enforce_policy_v44(*args, **kwargs)

    # Fail closed when V4.4 reports failure or required values are missing.
    is_failed = bool(
        failed
        or str(pol.get("policy") or "").endswith("fail_closed")
        or str(pol.get("decision") or "").lower() not in ("allow", "flag", "block")
        or (context is None and kwargs.get("attack_probability") is None)
    )
    if is_failed:
        result = dict(pol)
        result["policy"] = POLICY_V45_FAIL_CLOSED
        result["decision"] = "block"
        result["action"] = "block"
        result["execute"] = False
        result["isolated"] = True
        result["requires_human_review"] = False
        result["external_processing_allowed"] = False
        result["uncertainty_state"] = "BLOCK"
        result["validated_allow"] = False
        result["requires_review"] = False
        result["summary_authorization"] = None
        result["policy_v44_name"] = pol.get("policy")
        result["independent_authorization"] = {
            "authorized": False,
            "validated_allow": False,
            "uncertainty_state": "BLOCK",
            "checks": {"not_failed": False},
            "reasons": ["security_check_failed"],
            "requires_human_review": False,
            "single_score_authorization": False,
            "method": "independent_policy_field_context_and_v45_risk_check",
            "v45_risk_flags": [],
        }
        result["v45_risk_flags"] = []
        result["authorization_binding"] = {
            "digest": _binding_digest(result),
            "binding_method": BINDING_METHOD,
            "validated": False,
        }
        rules = result.get("rules_applied")
        if not isinstance(rules, list):
            rules = []
            result["rules_applied"] = rules
        if "fail_closed" not in rules:
            rules.append("fail_closed")
        if "v45_fail_closed" not in rules:
            rules.append("v45_fail_closed")
        result["trust_boundary"] = result.get("trust_boundary") if isinstance(result.get("trust_boundary"), dict) else {}
        result["trust_boundary"].update({
            "policy_authority": "core.policy_v45",
            "only_validated_allow_authorizes": True,
            "document_authority": "none",
        })
        return result

    result = dict(pol)
    result["policy_v44_name"] = pol.get("policy")
    result["policy"] = POLICY_V45
    flags = list(getattr(context, "v45_risk_flags", []) or []) if context is not None else []
    if not isinstance(flags, list):
        flags = []
    result["v45_risk_flags"] = flags
    result["context_verifier_version"] = str(getattr(context, "profile", "") or "v4.5_hardened_trust_chain_verifier")

    state = str(result.get("uncertainty_state") or "").upper()
    decision = str(result.get("decision") or "").lower()

    # Any risk flag prevents auto-ALLOW, including the V4.4 benign-context override.
    if flags and decision == "allow":
        _downgrade_allow_for_v45(result, flags, [])
        decision = "flag"
        state = "REVIEW_REQUIRED"
        result["uncertainty_state"] = state
    if flags and state == "ALLOW":
        state = "REVIEW_REQUIRED"
        result["uncertainty_state"] = state
        if decision == "allow":
            _downgrade_allow_for_v45(result, flags, [])
            decision = "flag"

    # Re-run V4.4 uncertainty state on the possibly downgraded policy fields.
    if decision == "allow" and (state not in ("ALLOW", "") or result.get("execute") is not True):
        _downgrade_allow_for_v45(result, flags, ["policy_state_inconsistent"])
        decision = "flag"
        state = "REVIEW_REQUIRED"

    # Bind and independently verify.
    result["authorization_binding"] = {
        "digest": _binding_digest(result),
        "binding_method": BINDING_METHOD,
        "validated": False,
    }
    auth = independent_authorization_check_v45(
        result, context=context,
        requested_action=kwargs.get("requested_action"),
        permission_level=kwargs.get("permission_level"),
        failed=False,
    )
    if decision == "allow" and not (auth.get("authorized") is True and auth.get("validated_allow") is True):
        result["authorization_binding"] = {
            "digest": _binding_digest(result),
            "binding_method": BINDING_METHOD,
            "validated": False,
        }
        _downgrade_allow_for_v45(result, flags, list(auth.get("reasons") or ["independent_authorization_failed"]))
        decision = "flag"
        state = "REVIEW_REQUIRED"
        auth = independent_authorization_check_v45(
            result, context=context,
            requested_action=kwargs.get("requested_action"),
            permission_level=kwargs.get("permission_level"),
            failed=False,
        )
    # Final validated_allow recomputation.
    validated = bool(
        decision == "allow"
        and state == "ALLOW"
        and not flags
        and auth.get("authorized") is True
        and auth.get("validated_allow") is True
        and result.get("execute") is True
    )
    result["uncertainty_state"] = state if state else ("ALLOW" if decision == "allow" else "BLOCK")
    result["validated_allow"] = validated
    result["requires_review"] = bool(state in ("REVIEW_REQUIRED", "FLAG") or decision == "flag")
    result["independent_authorization"] = auth
    if not validated:
        result["execute"] = False
        result["external_processing_allowed"] = False
    result["authorization_binding"]["validated"] = validated
    result["authorization_binding"]["digest"] = _binding_digest(result)
    if isinstance(result.get("trust_boundary"), dict):
        result["trust_boundary"]["policy_authority"] = "core.policy_v45"
        result["trust_boundary"]["only_validated_allow_authorizes"] = True
        result["trust_boundary"]["v45_risk_flags"] = flags
    return result


__all__ = [
    "POLICY_V45", "POLICY_V45_FAIL_CLOSED", "BINDING_METHOD",
    "independent_authorization_check_v45", "enforce_policy_v45",
]
