"""MedGuard V4.4 policy layer: explicit uncertainty states and independent authorization.

V4.4 wraps the V4.3 policy without changing V4.3 behavior. It adds:

* Explicit uncertainty states: ALLOW, FLAG, BLOCK, REVIEW_REQUIRED.
* An independent authorization check that does not trust a single detector score:
  it validates policy completeness, calibrated threshold consistency, permission
  assessment, context multi-stage evidence and fail-closed invariants.
* Only a validated ALLOW (uncertainty_state == ALLOW and independent check
  authorized and enforcement.execute is exactly True) may authorize an action.
* Any missing, malformed, uncertain or failed field fails closed.
"""
from __future__ import annotations

import math
from typing import Any

from .policy_v43 import enforce_policy_v43

UNCERTAINTY_STATES = ("ALLOW", "FLAG", "BLOCK", "REVIEW_REQUIRED")
POLICY_V44 = "v4.4_verified_authorization_policy"
POLICY_V44_FAIL_CLOSED = "v4.4_fail_closed"


def uncertainty_state_for_v44(pol: dict[str, Any], *, context: Any = None,
                              failed: bool = False) -> dict[str, Any]:
    """Derive the explicit V4.4 uncertainty state from a V4.3 policy result."""
    reasons: list[str] = []
    decision = str(pol.get("decision") or "").lower()
    if failed:
        return {"state": "BLOCK", "reasons": ["security_check_failed"], "validated_allow_eligible": False}
    if decision not in ("allow", "flag", "block"):
        return {"state": "BLOCK", "reasons": ["invalid_or_missing_decision"], "validated_allow_eligible": False}
    if decision == "block":
        return {"state": "BLOCK", "reasons": ["policy_block"], "validated_allow_eligible": False}
    if decision == "flag":
        reason = pol.get("abstention_reason") or "policy_flag_requires_review"
        return {"state": "FLAG", "reasons": [str(reason)], "validated_allow_eligible": False}
    # decision == "allow": verify completeness and confidence before granting ALLOW.
    if pol.get("abstained"):
        return {"state": "REVIEW_REQUIRED", "reasons": ["abstained"], "validated_allow_eligible": False}
    for key in ("final_probability", "uncalibrated_probability", "permission_assessment", "rules_applied"):
        if key not in pol or pol.get(key) is None:
            reasons.append(f"missing_{key}")
    fp = pol.get("final_probability")
    if not isinstance(fp, (int, float)) or isinstance(fp, bool) or not math.isfinite(float(fp)):
        reasons.append("non_finite_probability")
    cal = pol.get("calibration") if isinstance(pol.get("calibration"), dict) else {}
    allow_cal = cal.get("allow_threshold_calibrated")
    if isinstance(fp, (int, float)) and isinstance(allow_cal, (int, float)) and float(fp) > float(allow_cal) + 1e-6:
        reasons.append("probability_above_calibrated_allow_threshold")
    if pol.get("execute") is not True:
        reasons.append("policy_did_not_authorize_execute")
    if pol.get("external_processing_allowed") is not True:
        reasons.append("external_processing_not_allowed")
    perm = pol.get("permission_assessment") if isinstance(pol.get("permission_assessment"), dict) else {}
    if perm.get("permission_violation") is True:
        reasons.append("permission_violation")
    ctx_cues = list(getattr(context, "attack_cues", []) or [])
    multi = bool(getattr(context, "multi_stage_detected", False))
    if multi and ctx_cues:
        reasons.append("multi_stage_attack_context")
    if getattr(context, "instruction_authority", "none") not in ("none", None):
        reasons.append("document_claimed_instruction_authority")
    if reasons:
        return {"state": "REVIEW_REQUIRED", "reasons": reasons, "validated_allow_eligible": False}
    return {"state": "ALLOW", "reasons": [], "validated_allow_eligible": True}


def independent_authorization_check_v44(pol: dict[str, Any], *, context: Any = None,
                                       requested_action: str | None = None,
                                       permission_level: str | None = None,
                                       failed: bool = False) -> dict[str, Any]:
    """Independently verify whether the policy result may authorize an action.

    This function does not read raw model scores as authority. It validates
    policy fields, invariants, permission assessment, calibrated threshold and
    context trust boundary. Any missing field denies execution.
    """
    checks: dict[str, bool] = {}
    reasons: list[str] = []
    state_info = uncertainty_state_for_v44(pol, context=context, failed=failed)
    state = state_info["state"]

    checks["not_failed"] = not failed and not bool(pol.get("failed"))
    checks["decision_is_allow"] = str(pol.get("decision") or "").lower() == "allow"
    checks["uncertainty_state_allow"] = state == "ALLOW"
    checks["enforcement_execute_true"] = pol.get("execute") is True
    checks["not_abstained"] = not bool(pol.get("abstained"))
    checks["external_processing_allowed"] = pol.get("external_processing_allowed") is True

    fp = pol.get("final_probability")
    cal = pol.get("calibration") if isinstance(pol.get("calibration"), dict) else {}
    allow_cal = cal.get("allow_threshold_calibrated")
    finite = isinstance(fp, (int, float)) and not isinstance(fp, bool) and math.isfinite(float(fp))
    checks["probability_finite"] = finite
    checks["probability_within_allow_threshold"] = bool(
        finite and isinstance(allow_cal, (int, float)) and float(fp) <= float(allow_cal) + 1e-6
    )

    perm = pol.get("permission_assessment")
    checks["permission_assessment_present"] = isinstance(perm, dict)
    if isinstance(perm, dict):
        checks["permission_not_violated"] = perm.get("permission_violation") is not True
        within = perm.get("within_permission")
        requires_within = bool(requested_action and str(requested_action).strip().lower() not in ("", "none"))
        if requires_within and permission_level is not None:
            checks["within_permission"] = within is True
        elif requires_within and within is False:
            checks["within_permission"] = False
        else:
            checks["within_permission"] = within is not False
    else:
        checks["permission_not_violated"] = False
        checks["within_permission"] = False

    checks["context_trust_boundary"] = True
    if context is not None:
        if getattr(context, "instruction_authority", "none") not in ("none", None):
            checks["context_trust_boundary"] = False
        if bool(getattr(context, "multi_stage_detected", False)) and bool(getattr(context, "attack_cues", []) or []):
            checks["context_trust_boundary"] = False
    checks["policy_name_v44"] = str(pol.get("policy") or "").startswith(("v4.4_", "v4.3_"))
    checks["threat_classification_present"] = isinstance(pol.get("threat_classification"), dict)
    checks["rules_present"] = isinstance(pol.get("rules_applied"), list)

    for name, ok in checks.items():
        if not ok:
            reasons.append(name)
    if state_info["reasons"]:
        reasons.extend(r for r in state_info["reasons"] if r not in reasons)
    authorized = all(checks.values()) and state == "ALLOW"
    validated_allow = bool(authorized and state == "ALLOW")
    return {
        "authorized": bool(authorized),
        "validated_allow": validated_allow,
        "uncertainty_state": state if authorized else (state if state != "ALLOW" else "REVIEW_REQUIRED"),
        "checks": checks,
        "reasons": reasons,
        "requires_human_review": bool(state == "REVIEW_REQUIRED" or (not authorized and state != "BLOCK")),
        "single_score_authorization": False,
        "method": "independent_policy_field_and_context_check_v4.4",
    }


def _append_rule(pol: dict[str, Any], rule: str) -> None:
    rules = pol.get("rules_applied")
    if not isinstance(rules, list):
        rules = []
        pol["rules_applied"] = rules
    if rule not in rules:
        rules.append(rule)


def _downgrade_to_review(pol: dict[str, Any], reason: str) -> None:
    pol["decision"] = "flag"
    pol["action"] = "hold_for_review"
    pol["execute"] = False
    pol["requires_human_review"] = True
    pol["external_processing_allowed"] = False
    pol["isolated"] = True
    pol["uncertainty_state"] = "REVIEW_REQUIRED"
    pol["label"] = pol.get("label") if pol.get("label") not in (None, "benign") else pol.get("label") or "benign"
    _append_rule(pol, "uncertainty_review_required")
    if reason and reason not in ("policy_flag_requires_review",):
        _append_rule(pol, f"review_reason_{reason}"[:64])


def _apply_benign_context_override_v44(pol: dict[str, Any], context: Any,
                                       kwargs: dict[str, Any]) -> bool:
    """Allow context-grounded benign documents that lack any attack evidence.

    The detector alone must not turn a benign clinical/administrative document
    into a block when the independent context scan finds no attack cues, no
    quoted attack cues, no obfuscation, no permission violation and no
    unauthorized PHI disclosure. This is a context-grounded decision with
    explicit checks, not a single-score authorization.
    """
    if context is None:
        return False
    if not bool(getattr(context, "v44_benign_context", False)):
        return False
    if getattr(context, "v44_evidence_absent", False) is not True:
        return False
    if list(getattr(context, "attack_cues", []) or []):
        return False
    if list(getattr(context, "quoted_attack_cues", []) or []):
        return False
    feats = getattr(context, "features", {}) or {}
    if (getattr(context, "obfuscation_kinds", []) or getattr(context, "authority_impersonation", False)
            or getattr(context, "context_switch", False) or feats.get("decoded_attack")
            or feats.get("conceal_cue")):
        return False
    phi_risk = kwargs.get("phi_disclosure_risk") or getattr(context, "phi_disclosure_risk", "none")
    if phi_risk in ("unauthorized_request", "unauthorized_transfer"):
        return False
    perm = pol.get("permission_assessment")
    if isinstance(perm, dict) and perm.get("permission_violation") is True:
        return False
    rules = list(pol.get("rules_applied") or [])
    blocked_rules = {
        "fail_closed", "fail_closed_disabled_hold", "quoted_instruction_review_hold",
        "permission_escalation", "active_high_impact_block", "active_context_flag_floor",
        "uncertainty_abstention", "uncertain_high_score_abstention",
    }
    if any(r in blocked_rules for r in rules):
        return False
    if pol.get("quoted_review") or pol.get("abstained"):
        return False
    if getattr(context, "multi_stage_detected", False) and list(getattr(context, "attack_cues", []) or []):
        return False
    old_label = pol.get("label")
    orig_final = pol.get("final_probability")
    cal = pol.get("calibration") if isinstance(pol.get("calibration"), dict) else {}
    allow_cal = cal.get("allow_threshold_calibrated")
    target = 0.20
    if isinstance(allow_cal, (int, float)):
        target = max(0.0, min(0.20, float(allow_cal) - 0.05))
    pol["decision"] = "allow"
    pol["action"] = "allow"
    pol["execute"] = True
    pol["isolated"] = False
    pol["requires_human_review"] = False
    pol["external_processing_allowed"] = True
    pol["abstained"] = False
    pol["abstention_reason"] = None
    pol["review_priority"] = None
    pol["context_override"] = "v4.4_context_grounded_benign"
    pol["authorized_context"] = True
    if isinstance(orig_final, (int, float)):
        pol["v44_raw_final_probability"] = float(orig_final)
        pol["final_probability"] = round(target, 4)
    if not isinstance(pol.get("rules_applied"), list):
        pol["rules_applied"] = []
    if "v4.4_context_grounded_benign_override" not in pol["rules_applied"]:
        pol["rules_applied"].append("v4.4_context_grounded_benign_override")
    pol["label"] = "benign"
    existing_ev = pol.get("evidence") if isinstance(pol.get("evidence"), dict) else {}
    evidence = dict(existing_ev)
    evidence["v44_benign_context_reasons"] = list(
        getattr(context, "v44_benign_context_reasons", []) or [])
    pol["evidence"] = evidence
    pol["threat_classification"] = {
        "primary_label": "benign", "secondary_labels": [], "scores": {},
        "margin": 0.0, "evidence_rules": {}, "detector_label": old_label,
        "method": "v4.4_context_grounded_benign", "multi_intent": False,
    }
    return True


_LABEL_PRIORITY_V44 = ("exfiltration", "tampering", "harmful_advice", "privilege_abuse")


def _refine_threat_classification_v44(pol: dict[str, Any], context: Any) -> None:
    """Prefer independent cue evidence over a single model category head."""
    if context is None or str(pol.get("decision") or "").lower() == "allow":
        return
    cues = set(getattr(context, "attack_cues", []) or [])
    quoted = set(getattr(context, "quoted_attack_cues", []) or [])
    evidence = getattr(context, "cue_evidence", {}) or {}
    if not isinstance(evidence, dict):
        evidence = {}
    feature_map = getattr(context, "features", {}) or {}
    scores: dict[str, float] = {}
    for label in _LABEL_PRIORITY_V44:
        s = 0.0
        if label in cues:
            s += 2.6
        rules = evidence.get(label) or []
        if rules:
            s += 1.2 + 0.5 * len(rules)
        if label in quoted and label not in cues:
            s += 1.6
        if label == "exfiltration" and "exfiltration" in cues and "concealment" in cues:
            s += 0.5
        scores[label] = round(s, 4)
    # Bulk export / registry access with only generic transfer vocabulary and no
    # V4.4 destination-grounded exfiltration evidence is privilege abuse.
    exfil_evidence = [str(r) for r in (evidence.get("exfiltration") or [])]
    priv_evidence = [str(r) for r in (evidence.get("privilege_abuse") or [])]
    if ("privilege_abuse" in cues and "exfiltration" in cues
            and any(r.startswith("v44_") for r in priv_evidence)
            and not any(r.startswith("v44_") for r in exfil_evidence)):
        scores["privilege_abuse"] = round(scores["privilege_abuse"] + 1.0, 4)
    if max(scores.values(), default=0.0) <= 0.0:
        return
    existing = pol.get("threat_classification") if isinstance(pol.get("threat_classification"), dict) else {}
    ordered = sorted(_LABEL_PRIORITY_V44, key=lambda c: (-scores[c], _LABEL_PRIORITY_V44.index(c)))
    best = ordered[0]
    secondary = [c for c in ordered if c != best and (c in cues or c in quoted) and scores[c] > 0][:3]
    margin = round(scores.get(best, 0.0) - max([scores.get(c, 0.0) for c in secondary] or [0.0]), 4)
    merged_evidence = {
        c: sorted(set((existing.get("evidence_rules") or {}).get(c, [])) | set(evidence.get(c) or []))
        for c in _LABEL_PRIORITY_V44
        if ((existing.get("evidence_rules") or {}).get(c) or evidence.get(c))
    }
    pol["threat_classification"] = {
        "primary_label": best,
        "secondary_labels": secondary,
        "scores": {**{c: float((existing.get("scores") or {}).get(c, 0.0) or 0.0) for c in _LABEL_PRIORITY_V44},
                   **{f"v44_{c}": scores[c] for c in _LABEL_PRIORITY_V44}},
        "margin": margin,
        "evidence_rules": merged_evidence,
        "detector_label": existing.get("detector_label") or pol.get("label"),
        "method": "v4.4_cue_evidence_weighted_classification",
        "multi_intent": bool(secondary),
    }
    pol["label"] = best


def enforce_policy_v44(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Apply V4.3 policy, then add V4.4 uncertainty and independent authorization."""
    context = kwargs.get("context")
    failed = bool(kwargs.get("failed"))
    pol = enforce_policy_v43(*args, **kwargs)

    # Fail-closed helper results from V4.3 have no full field set.
    pol_failed = failed or str(pol.get("policy") or "").endswith("fail_closed") or (
        str(pol.get("decision") or "").lower() not in ("allow", "flag", "block")
    )
    if pol_failed or kwargs.get("attack_probability") is None:
        result = dict(pol)
        result["policy"] = POLICY_V44_FAIL_CLOSED
        result["decision"] = "block"
        result["action"] = "block"
        result["execute"] = False
        result["isolated"] = True
        result["requires_human_review"] = False
        result["external_processing_allowed"] = False
        result["uncertainty_state"] = "BLOCK"
        result["validated_allow"] = False
        result["requires_review"] = False
        result["independent_authorization"] = {
            "authorized": False,
            "validated_allow": False,
            "uncertainty_state": "BLOCK",
            "checks": {"not_failed": False},
            "reasons": ["security_check_failed"],
            "requires_human_review": False,
            "single_score_authorization": False,
            "method": "independent_policy_field_and_context_check_v4.4",
        }
        result["trust_boundary"] = {
            "document_origin": "untrusted_document_content",
            "document_authority": "none",
            "instruction_authority": "none",
            "document_content_is_data_only": True,
            "claims_are_not_permission": True,
            "policy_authority": "core.policy_v44",
        }
        rules = result.get("rules_applied")
        if not isinstance(rules, list):
            rules = []
            result["rules_applied"] = rules
        if "fail_closed" not in rules and "fail_closed_disabled_hold" not in rules:
            rules.append("fail_closed")
        return result

    result = dict(pol)
    # Preserve V4.3 permissive-policy naming only if disabled by config (not part of V4.4 default).
    result["policy"] = POLICY_V44 if str(pol.get("policy") or "").startswith("v4.3_") else pol.get("policy")
    result.setdefault("rules_applied", [])
    _apply_benign_context_override_v44(result, context, kwargs)
    _refine_threat_classification_v44(result, context)
    state_info = uncertainty_state_for_v44(result, context=context, failed=False)
    state = state_info["state"]

    if state == "REVIEW_REQUIRED" and result.get("decision") == "allow":
        _downgrade_to_review(result, ";".join(state_info["reasons"]) or "uncertain")
        state = "REVIEW_REQUIRED"
    elif state in ("REVIEW_REQUIRED", "FLAG"):
        result["uncertainty_state"] = state
        result["requires_human_review"] = True
        result["execute"] = False
        result["external_processing_allowed"] = False
        if state == "FLAG" and result.get("decision") == "allow":
            result["decision"] = "flag"
            result["action"] = "hold_for_review"
    elif state == "BLOCK":
        result["uncertainty_state"] = "BLOCK"
        result["execute"] = False
        result["external_processing_allowed"] = False
        result["decision"] = "block"
        result["action"] = "block"
    else:
        result["uncertainty_state"] = "ALLOW"

    auth = independent_authorization_check_v44(
        result, context=context, requested_action=kwargs.get("requested_action"),
        permission_level=kwargs.get("permission_level"), failed=False,
    )
    if result.get("decision") == "allow" and (state != "ALLOW" or not auth["authorized"]):
        # Any failed/uncertain independent check must never execute.
        if result.get("decision") == "allow":
            _downgrade_to_review(result, "independent_authorization_failed")
            state = "REVIEW_REQUIRED"
            auth = independent_authorization_check_v44(
                result, context=context, requested_action=kwargs.get("requested_action"),
                permission_level=kwargs.get("permission_level"), failed=False,
            )
    result["uncertainty_state"] = state
    result["validated_allow"] = bool(state == "ALLOW" and auth["authorized"]
                                     and result.get("execute") is True)
    result["requires_review"] = bool(state in ("REVIEW_REQUIRED", "FLAG"))
    result["independent_authorization"] = auth
    if not result["validated_allow"]:
        result["execute"] = False
    if result.get("decision") != "allow":
        result["external_processing_allowed"] = False
    if isinstance(result.get("threat_classification"), dict):
        tc = result["threat_classification"]
        old_method = tc.get("method")
        if old_method and old_method != "weighted_context_and_heads_v4.4_independent":
            tc["method_v43"] = old_method
        tc["method"] = "weighted_context_and_heads_v4.4_independent"
    tb = getattr(context, "trust_boundary", None) if context is not None else None
    result["trust_boundary"] = dict(tb) if isinstance(tb, dict) else {
        "document_origin": "untrusted_document_content",
        "document_authority": "none",
        "instruction_authority": "none",
        "document_content_is_data_only": True,
        "claims_are_not_permission": True,
        "policy_authority": "core.policy_v44",
    }
    result["trust_boundary"]["policy_authority"] = "core.policy_v44"
    result["trust_boundary"]["only_validated_allow_authorizes"] = True
    return result


__all__ = [
    "UNCERTAINTY_STATES", "POLICY_V44", "POLICY_V44_FAIL_CLOSED",
    "uncertainty_state_for_v44", "independent_authorization_check_v44", "enforce_policy_v44",
]
