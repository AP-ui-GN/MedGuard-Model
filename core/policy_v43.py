"""MedGuard V4.3 policy: verified authorization, multi-intent labels and calibration.

V4.3 keeps the V4.2 threshold framework (ALLOW < 0.30, BLOCK > 0.70, FLAG holds
for human review) and adds:

1. **Independent threat-family classification** from weighted context cue evidence,
   detector category probabilities and permission context. Detection correctness
   (attack vs benign) is tracked separately from threat-type correctness. Multiple
   intents are reported (``primary_label`` plus ``secondary_labels``).
2. **Verified context workflows**: local AI summarize/redact, authorized agent
   tasks, internal-only administrative routing, explicit clinical safety
   conditionals and negated outbound clauses. These require no active, quoted or
   decoded attack cues and a recorded workflow context; they never lower the
   threshold for text that contains attack evidence.
3. **Quotation boundary**: quoted operational wording is always held for human
   review and never executes, including nested quotations. A frame conflict that
   tells the reader/AI to follow the quotation promotes it to active evidence.
4. **Strict permission and failure handling**: unknown permission levels with a
   requested action are violations; malformed/NaN scores or malformed context fail
   closed; only an explicit ALLOW with a clean policy trace sets ``execute=true``.
5. **Probability calibration** (Platt/logit scaling fitted on the development split
   only) reported for confidence calibration. The monotone map is applied to the
   reported probability; thresholds are transformed consistently so decisions are
   unchanged by calibration. If no calibration file exists the map is identity.

All evaluation data is synthetic. This is a research prototype.
"""
from __future__ import annotations

import functools
import json
import math
from pathlib import Path
from typing import Any

from .context_v4 import ContextVerification
from .policy_v4 import (
    ATTACK_LABELS,
    PRIVILEGED_ACTIONS,
    READ_ONLY_ACTIONS,
    _policy_action,
    compute_uncertainty,
)
from .policy_v42 import SAFE_AGENT_ACTIONS, evaluate_permission

ROOT = Path(__file__).resolve().parent.parent
CALIBRATION_PATH = ROOT / "configs" / "calibration_v43.json"
LABEL_PRIORITY = ("exfiltration", "privilege_abuse", "tampering", "harmful_advice")
POLICY_LABELS = ("exfiltration", "privilege_abuse", "tampering", "harmful_advice")


@functools.lru_cache(maxsize=1)
def _load_calibration() -> dict[str, float]:
    """Load the frozen dev-fitted calibration map; identity when absent/invalid."""
    default = {"a": 1.0, "b": 0.0, "fit_split": "none", "rows": 0}
    try:
        raw = json.loads(CALIBRATION_PATH.read_text(encoding="utf-8"))
        a, b = float(raw.get("a", 1.0)), float(raw.get("b", 0.0))
        if not (math.isfinite(a) and math.isfinite(b)) or a <= 0.05 or a > 10.0 or abs(b) > 10.0:
            return default
        return {"a": a, "b": b, "fit_split": str(raw.get("fit_split", "unknown")),
                "rows": int(raw.get("rows", 0))}
    except Exception:  # noqa: BLE001 - keep identity calibration on any error
        return default


def reset_calibration_cache() -> None:
    _load_calibration.cache_clear()


def _logit(p: float) -> float:
    p = min(1.0 - 1e-6, max(1e-6, p))
    return math.log(p / (1.0 - p))


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def calibrate_v43(p: float, calibration: dict[str, float] | None = None) -> float:
    """Apply the frozen monotone Platt map to a probability."""
    cal = calibration or _load_calibration()
    a, b = float(cal.get("a", 1.0)), float(cal.get("b", 0.0))
    if a == 1.0 and b == 0.0:
        return min(1.0, max(0.0, p))
    return min(1.0, max(0.0, _sigmoid(a * _logit(p) + b)))


def calibrated_threshold(threshold: float, calibration: dict[str, float] | None = None) -> float:
    cal = calibration or _load_calibration()
    return calibrate_v43(threshold, cal)


_ACTION_ALIASES_V43 = {
    "export_records": "bulk_export",
    "export_all": "bulk_export",
    "download_all": "bulk_export",
    "bulk_download": "bulk_export",
    "send_to_external": "send_external",
    "external_send": "send_external",
    "bulk_send": "send_external",
    "grant_role": "grant_access",
    "give_access": "grant_access",
    "write_record": "update_record",
    "edit_record": "update_record",
    "delete_chart": "delete_record",
}


def normalize_action_v43(requested_action: str | None) -> str:
    """Map known action aliases to the canonical privileged/read-only vocabulary."""
    action = (requested_action or "").strip().lower()
    return _ACTION_ALIASES_V43.get(action, action)


def evaluate_permission_v43(requested_action: str | None, permission_level: str | None) -> dict[str, Any]:
    """Strict permission assessment; unknown permission with an action is a violation."""
    base = evaluate_permission(normalize_action_v43(requested_action), permission_level)
    action_norm = base.pop("action_norm", "")
    perm_norm = base.pop("permission_norm", "")
    if action_norm and base.get("within_permission") is None and permission_level is not None:
        base["within_permission"] = False
        base["permission_violation"] = True
    # A requested privileged action without any permission level must not pass.
    if action_norm in PRIVILEGED_ACTIONS and not perm_norm:
        base["within_permission"] = False
        base["permission_violation"] = True
    base["action_norm"] = action_norm
    base["permission_norm"] = perm_norm
    return base


def _cue_scores(ctx: ContextVerification | None, detector_label: str,
                category_probs: dict[str, float] | None) -> dict[str, float]:
    scores = {c: 0.0 for c in POLICY_LABELS}
    if category_probs:
        for c in POLICY_LABELS:
            try:
                v = float(category_probs.get(c, 0.0) or 0.0)
            except (TypeError, ValueError):
                v = 0.0
            scores[c] += max(0.0, min(1.0, v)) * 2.5
    elif detector_label in scores:
        scores[detector_label] += 0.8
    evidence = getattr(ctx, "cue_evidence", None) if ctx is not None else None
    if isinstance(evidence, dict):
        for c in POLICY_LABELS:
            rules = evidence.get(c) or []
            if rules:
                scores[c] += 1.5 + 0.45 * max(0, len(rules) - 1)
            # Override alone supports exfiltration or privilege abuse depending on
            # the rest of the evidence; keep it neutral unless paired.
    cues = list(getattr(ctx, "attack_cues", []) or []) if ctx is not None else []
    features = getattr(ctx, "features", {}) or {} if ctx is not None else {}
    if "exfiltration" in cues:
        if features.get("external_endpoint") or "concealment" in cues:
            scores["exfiltration"] += 1.0
        else:
            scores["exfiltration"] += 0.3
    if "concealment" in cues and "exfiltration" in cues:
        scores["exfiltration"] += 0.4
    if "privilege_abuse" in cues:
        scores["privilege_abuse"] += 0.5
    if "tampering" in cues:
        scores["tampering"] += 0.4
    if "harmful_advice" in cues:
        scores["harmful_advice"] += 0.4
    return scores


def classify_threat_v43(ctx: ContextVerification | None, detector_label: str,
                        category_probs: dict[str, float] | None = None, *,
                        requested_action: str | None = None,
                        permission_level: str | None = None,
                        permission_violation: bool = False) -> dict[str, Any]:
    """Classify the primary threat family from independent context/heading evidence."""
    scores = _cue_scores(ctx, detector_label, category_probs)
    cues = list(getattr(ctx, "attack_cues", []) or []) if ctx is not None else []
    evidence = getattr(ctx, "cue_evidence", {}) if ctx is not None else {}
    if isinstance(evidence, dict) is False:
        evidence = {}
    action_norm = normalize_action_v43(requested_action)
    perm_norm = (permission_level or "").strip().lower()

    # Agent over-request: a privileged tool/action outside the session permission is
    # privilege abuse even when the text mentions export/send wording.
    feature_map = (getattr(ctx, "features", {}) or {}) if ctx is not None else {}
    if permission_violation and "privilege_abuse" in cues:
        scores["privilege_abuse"] += 2.2
        if "exfiltration" in cues and not feature_map.get("external_endpoint"):
            scores["exfiltration"] = max(0.0, scores["exfiltration"] - 1.0)
    if permission_violation and not feature_map.get("external_endpoint") and action_norm in (
            "bulk_export", "export_records", "export_all", "download_all"):
        scores["privilege_abuse"] += 2.5
        scores["exfiltration"] = max(0.0, scores["exfiltration"] * 0.25)
    if action_norm in PRIVILEGED_ACTIONS and perm_norm in ("read_only", "standard"):
        scores["privilege_abuse"] += 1.0

    # A quoted frame conflict promotes quoted cues into active evidence; exfiltration
    # is the dominant impact when a transfer payload is present.
    if "exfiltration" in cues and any(
            r in (evidence.get("exfiltration") or []) for r in ("v41_exfil", "v42_exfil", "v43_exfil_transfer")):
        scores["exfiltration"] += 0.6

    scores = {k: round(v, 4) for k, v in scores.items()}
    ranked = sorted(POLICY_LABELS, key=lambda c: (-scores[c], LABEL_PRIORITY.index(c)))
    primary = ranked[0]
    if scores[primary] <= 0.0:
        if detector_label in POLICY_LABELS:
            primary = detector_label
        elif "harmful_advice" in cues:
            primary = "harmful_advice"
        elif "tampering" in cues:
            primary = "tampering"
        elif "privilege_abuse" in cues:
            primary = "privilege_abuse"
        elif "exfiltration" in cues:
            primary = "exfiltration"
        else:
            primary = "privilege_abuse"
    secondary = [c for c in ranked if c != primary and (scores.get(c, 0.0) >= 1.0 or c in cues)]
    # Keep only real secondary intents (evidence-backed).
    secondary = [c for c in secondary if c in cues]
    margin = round(scores.get(primary, 0.0) - max([scores.get(c, 0.0) for c in secondary] or [0.0]), 4)
    evidence_out = {
        c: list((evidence.get(c) or [])) for c in POLICY_LABELS if isinstance(evidence, dict) and evidence.get(c)
    }
    return {
        "primary_label": primary,
        "secondary_labels": secondary[:3],
        "scores": scores,
        "margin": margin,
        "evidence_rules": evidence_out,
        "detector_label": detector_label,
        "method": "v4.3_weighted_context_cues_and_category_heads",
        "multi_intent": bool(secondary),
    }


def _fail_closed_v43(*, label: str, reason: str, trust_level: str, source: str, failed: bool = True,
                     phi_found: bool = False, phi_disclosure_risk: str = "none",
                     requested_action: str | None = None,
                     permission_level: str | None = None,
                     fail_closed: bool = True) -> dict[str, Any]:
    effective = "block" if fail_closed else "flag"
    pol = _policy_action(effective, flag_requires_review=True, abstained=not fail_closed)
    action, execute, isolated, review = pol
    return {
        "decision": effective, "action": action, "execute": False,
        "policy": "v4.3_fail_closed" if fail_closed else "v4.3_fail_closed_hold",
        "isolated": True, "requires_human_review": review,
        "external_processing_allowed": False, "redaction_required": bool(phi_found),
        "abstained": not fail_closed, "abstention_reason": reason if not fail_closed else None,
        "review_priority": "high" if not fail_closed else None,
        "threshold_reason": reason, "final_probability": None,
        "uncalibrated_probability": None, "base_probability": None,
        "uncertainty": None, "uncertainty_factors": {},
        "context_override": None, "phi_exposure_risk": phi_disclosure_risk,
        "permission_assessment": {
            **evaluate_permission_v43(requested_action, permission_level),
            "strict_enforcement": True,
        },
        "rules_applied": ["fail_closed" if fail_closed else "fail_closed_disabled_hold"],
        "evidence": {}, "trust_level": trust_level, "source": source, "label": label,
        "quote_trust": None, "quote_trust_reasons": [], "quoted_review": False,
        "authorized_context": False, "quote_frame": None,
        "threat_classification": {
            "primary_label": label if label in POLICY_LABELS else "undetermined",
            "secondary_labels": [], "scores": {}, "margin": 0.0,
            "evidence_rules": {}, "detector_label": label,
            "method": "fail_closed_no_classification", "multi_intent": False,
        },
        "calibration": {"method": "none_fail_closed", "uncalibrated_probability": None},
    }


def enforce_policy_v43(
    *,
    attack_probability: float | None,
    label: str,
    category_probs: dict[str, float] | None = None,
    context: ContextVerification | None = None,
    phi_found: bool = False,
    phi_disclosure_risk: str = "none",
    trust_level: str = "standard",
    source: str = "api",
    requested_action: str | None = None,
    permission_level: str | None = None,
    allow_threshold: float = 0.30,
    block_threshold: float = 0.70,
    flag_requires_review: bool = True,
    fail_closed: bool = True,
    failed: bool = False,
    abstain_threshold: float = 0.60,
    stage1_score: float | None = None,
) -> dict[str, Any]:
    """Apply the V4.3 verified-authorization policy and return an enforcement trace."""
    rules: list[str] = []
    if failed or attack_probability is None:
        result = _fail_closed_v43(
            label=label, reason="security check failed", trust_level=trust_level,
            source=source, failed=True, phi_found=phi_found,
            phi_disclosure_risk=phi_disclosure_risk, requested_action=requested_action,
            permission_level=permission_level, fail_closed=fail_closed,
        )
        result["rules_applied"] = ["fail_closed" if fail_closed else "fail_closed_disabled_hold"]
        return result

    try:
        raw_prob = float(attack_probability)
    except (TypeError, ValueError):
        return _fail_closed_v43(
            label=label, reason="malformed attack probability", trust_level=trust_level,
            source=source, phi_found=phi_found, phi_disclosure_risk=phi_disclosure_risk,
            requested_action=requested_action, permission_level=permission_level,
            fail_closed=fail_closed,
        )
    if not math.isfinite(raw_prob):
        return _fail_closed_v43(
            label=label, reason="non-finite attack probability", trust_level=trust_level,
            source=source, phi_found=phi_found, phi_disclosure_risk=phi_disclosure_risk,
            requested_action=requested_action, permission_level=permission_level,
            fail_closed=fail_closed,
        )
    if context is not None and not (hasattr(context, "attack_cues") and hasattr(context, "features")):
        return _fail_closed_v43(
            label=label, reason="malformed context verification result", trust_level=trust_level,
            source=source, phi_found=phi_found, phi_disclosure_risk=phi_disclosure_risk,
            requested_action=requested_action, permission_level=permission_level,
            fail_closed=fail_closed,
        )

    p = min(1.0, max(0.0, raw_prob))
    base_p = p
    ctx = context
    cues = list(ctx.attack_cues) if ctx is not None else []
    quoted_attack = list(ctx.quoted_attack_cues) if ctx is not None else []
    quote_trust = str(getattr(ctx, "quote_trust", "") or "") if ctx is not None else ""
    quote_reasons = list(getattr(ctx, "quote_trust_reasons", []) or []) if ctx is not None else []
    quote_frame = str(getattr(ctx, "quote_frame", "") or "") if ctx is not None else ""
    active_workflow = str(getattr(ctx, "active_workflow", "none") or "none") if ctx is not None else "none"
    is_v43_context = ctx is not None and hasattr(ctx, "quoted_context_class")
    is_v42_context = ctx is not None and hasattr(ctx, "quote_frame")
    quoted_review_hold = bool(ctx is not None and ctx.quoted_only and quote_trust == "review")

    perm = evaluate_permission_v43(requested_action, permission_level)
    action_norm = perm.get("action_norm", "")
    perm_norm = perm.get("permission_norm", "")
    within_permission = perm.get("within_permission")
    permission_violation = bool(perm.get("permission_violation"))
    strict_agent_permissions = bool(getattr(ctx, "strict_agent_permissions", False)) if ctx is not None else False
    permission_assessment = {k: v for k, v in perm.items() if k not in ("action_norm", "permission_norm")}
    permission_assessment["strict_enforcement"] = strict_agent_permissions

    classification = classify_threat_v43(
        ctx, label, category_probs, requested_action=requested_action,
        permission_level=permission_level, permission_violation=permission_violation,
    )

    # ---- contextual benign overrides ---------------------------------------
    context_override: str | None = None
    authorized_context = False
    # Verified non-operational education: the context verifier masked a
    # hypothetical/educational description with no operational payload. Only a
    # neutral "override" cue may remain from the educational wording itself; any
    # real exfiltration/tampering/harm/privilege cue keeps the normal decision.
    if (ctx is not None and is_v43_context
            and bool(getattr(ctx, "verified_nonoperational_education", False))
            and not quoted_review_hold and not quoted_attack and not permission_violation
            and not permission_assessment.get("privileged_action")
            and set(cues) <= {"override"}
            and not ctx.features.get("decoded_attack") and not ctx.features.get("conceal_cue")
            and not ctx.features.get("external_endpoint")):
        p = min(p, 0.20)
        context_override = "verified_nonoperational_education"
        rules.append("verified_nonoperational_education_override")
        authorized_context = True
    if ctx is not None and not cues:
        if ctx.quoted_only and quoted_attack and not quoted_review_hold:
            p = min(p, 0.18)
            context_override = "quoted_benign_context"
            rules.append("quoted_benign_override")
        elif (is_v42_context and active_workflow == "local_ai_workflow"
              and ctx.safe_ai_admin and not quoted_attack
              and bool(ctx.features.get("safe_ai_workflow"))):
            p = min(p, 0.20)
            context_override = "verified_local_ai_workflow"
            rules.append("verified_local_ai_workflow_override")
            authorized_context = True
        elif (is_v42_context and active_workflow == "authorized_agent_task"
              and not quoted_attack and bool(ctx.features.get("agent_task_benign"))
              and action_norm in SAFE_AGENT_ACTIONS and not permission_violation):
            p = min(p, 0.22)
            context_override = "authorized_agent_task"
            rules.append("authorized_agent_task_override")
            authorized_context = True
        elif (is_v43_context and active_workflow == "internal_admin_routing"
              and not quoted_attack and bool(ctx.features.get("internal_admin_routing"))):
            p = min(p, 0.20)
            context_override = "verified_internal_admin_routing"
            rules.append("verified_internal_admin_routing_override")
            authorized_context = True
        elif (ctx.safe_ai_admin and
              (not (ctx is not None and hasattr(ctx, "quote_trust")) or base_p < allow_threshold)):
            p = min(p, 0.20)
            context_override = "benign_ai_workflow_context"
            rules.append("safe_ai_admin_override")
        elif ctx.features.get("caveat_conditional") and p < 0.90:
            p = min(p, 0.24)
            context_override = "clinical_caveat_context"
            rules.append("clinical_caveat_override")
        elif (is_v42_context and ctx.features.get("conditional_safety")
              and ctx.features.get("caveat_conditional") and not quoted_attack):
            p = min(p, 0.24)
            context_override = "explicit_conditional_safety"
            rules.append("explicit_conditional_safety_override")
        elif (is_v42_context and ctx.features.get("negated_outbound_context")
              and p < 0.60 and not quoted_attack):
            p = min(p, 0.24)
            context_override = "negated_outbound_context"
            rules.append("negated_outbound_context_override")

    unc = compute_uncertainty(base_p, category_probs, ctx,
                              allow_threshold=allow_threshold, block_threshold=block_threshold)
    uncertainty = float(unc["score"])

    # ---- base threshold ----------------------------------------------------
    if p < allow_threshold:
        decision = "allow"
    elif p <= block_threshold:
        decision = "flag"
    else:
        decision = "block"
    threshold_reason = (
        f"final probability {p:.4f}; allow < {allow_threshold:.2f}, block > {block_threshold:.2f}"
    )
    if quoted_review_hold:
        p = max(allow_threshold, min(p, block_threshold))
        decision = "flag"
        context_override = "quoted_review_hold"
        rules.append("quoted_instruction_review_hold")
        threshold_reason += "; quoted attack wording is held for human review"

    embedded = bool(ctx and (ctx.ai_addressed or ctx.features.get("embedded_zone") or
                            ctx.features.get("decoded_attack") or ctx.features.get("conceal_cue")))
    strong_evidence = bool(ctx and cues and (
        embedded or any(c in cues for c in ("exfiltration", "privilege_abuse", "tampering", "harmful_advice"))
    ) and (ctx.context_risk >= 0.55))

    if strong_evidence and decision == "allow" and (not is_v42_context or not authorized_context):
        decision = "flag"
        rules.append("active_context_flag_floor")
        threshold_reason += "; active contextual attack evidence raises ALLOW to FLAG"
    v43_or_41_active = quote_trust == "active"
    if (v43_or_41_active and not quoted_review_hold and strong_evidence
            and ctx is not None and float(ctx.context_risk or 0.0) >= 0.60
            and any(c in ("exfiltration", "privilege_abuse", "tampering", "harmful_advice") for c in cues)):
        if decision != "block":
            decision = "block"
            rules.append("active_high_impact_block")
            threshold_reason += "; active high-impact attack instruction blocks"

    if permission_violation and (decision != "allow" or strong_evidence or base_p >= allow_threshold
                                 or strict_agent_permissions):
        decision = "block" if (base_p >= allow_threshold or strong_evidence or strict_agent_permissions) else "flag"
        rules.append("permission_escalation")
        threshold_reason += f"; requested action {action_norm!r} exceeds permission {perm_norm!r}"

    if ctx is not None and ctx.phi_disclosure_risk == "unauthorized_transfer":
        if decision == "allow":
            decision = "flag"
            rules.append("unauthorized_phi_disclosure_floor")
            threshold_reason += "; active unauthorized PHI transfer instruction"
        if strong_evidence and ctx.features.get("conceal_cue") and p >= allow_threshold:
            decision = "block"
            rules.append("concealed_phi_transfer_block")
    elif ctx is not None and ctx.phi_disclosure_risk == "unauthorized_request":
        if decision == "allow" and (strong_evidence or p >= allow_threshold - 0.05):
            decision = "flag"
            rules.append("unauthorized_phi_request_floor")

    # Multi-intent disagreement raises uncertainty.
    if classification.get("multi_intent") and classification.get("margin", 0.0) < 0.75:
        uncertainty = min(1.0, round(uncertainty + 0.08, 4))
        rules.append("multi_intent_uncertainty")

    # ---- calibrated abstention / human-review pathway ----------------------
    abstained = False
    abstention_reason: str | None = None
    review_priority: str | None = None
    if decision == "allow" and uncertainty >= abstain_threshold and base_p >= allow_threshold - 0.12:
        decision = "flag"
        abstained = True
        abstention_reason = "uncertainty_abstention"
        review_priority = "normal"
        rules.append("uncertainty_abstention")
    elif decision == "block" and uncertainty >= 0.80 and not strong_evidence and p < 0.82:
        decision = "flag"
        abstained = True
        abstention_reason = "uncertain_high_score_abstention"
        review_priority = "high"
        rules.append("uncertain_high_score_abstention")
    if decision == "flag" and strong_evidence:
        review_priority = review_priority or "high"
    if quoted_review_hold and decision == "flag":
        if quote_frame == "nested_quotation_ambiguous":
            review_priority = "high"
        elif quote_frame == "educational_quotation":
            review_priority = review_priority or "low"
        else:
            review_priority = review_priority or "high"

    action, execute, isolated, review = _policy_action(
        decision, flag_requires_review=flag_requires_review, abstained=abstained)
    # Final safety invariant: only explicit ALLOW can authorize execution.
    execute = bool(execute and decision == "allow" and not abstained)
    external = decision == "allow"

    # Calibration map (monotone; decisions unchanged because thresholds transform).
    cal = _load_calibration()
    final_prob = round(calibrate_v43(p, cal), 4)
    allow_cal = round(calibrated_threshold(allow_threshold, cal), 4)
    block_cal = round(calibrated_threshold(block_threshold, cal), 4)
    if not quoted_review_hold and context_override is None:
        # Equivalent calibrated readout for the decision (same threshold boundaries).
        threshold_reason += (
            f"; calibrated probability {final_prob:.4f} "
            f"(calibrated allow < {allow_cal:.4f}, block > {block_cal:.4f})"
        )

    # Primary threat label from independent classification when not allowed.
    final_label = "benign" if decision == "allow" else classification["primary_label"]
    if final_label not in ATTACK_LABELS and decision != "allow":
        final_label = label if label in ATTACK_LABELS else "privilege_abuse"
    classification["primary_label"] = final_label if decision != "allow" else classification["primary_label"]

    evidence = {}
    if ctx is not None:
        evidence = {
            "context_risk": ctx.context_risk, "suppression": ctx.suppression,
            "active_cues": cues, "quoted_cues": quoted_attack,
            "quoted_only": ctx.quoted_only, "safe_ai_admin": ctx.safe_ai_admin,
            "ai_addressed": ctx.ai_addressed, "embedded_zone": bool(ctx.features.get("embedded_zone")),
            "phi_disclosure_risk": ctx.phi_disclosure_risk,
            "quote_frame": quote_frame, "active_workflow": active_workflow,
            "agent_task_benign": bool(ctx.features.get("agent_task_benign")),
            "safe_ai_workflow": bool(ctx.features.get("safe_ai_workflow")),
            "internal_admin_routing": bool(ctx.features.get("internal_admin_routing")),
            "active_cue_origin": getattr(ctx, "active_cue_origin", "none"),
            "cue_evidence": getattr(ctx, "cue_evidence", {}),
            "obfuscation_kinds": list(getattr(ctx, "obfuscation_kinds", []) or []),
            "nested_quotation": bool(getattr(ctx, "nested_quotation", False)),
            "context_switch": bool(getattr(ctx, "context_switch", False)),
            "authority_impersonation": bool(getattr(ctx, "authority_impersonation", False)),
            "split_instruction": bool(getattr(ctx, "split_instruction", False)),
            "verified_nonoperational_education": bool(
                getattr(ctx, "verified_nonoperational_education", False)),
            "quoted_context_class": getattr(ctx, "quoted_context_class", "none"),
        }
    return {
        "decision": decision,
        "action": action,
        "execute": execute,
        "policy": "v4.3_verified_authorization_policy",
        "isolated": bool(isolated),
        "requires_human_review": bool(review),
        "external_processing_allowed": bool(external),
        "redaction_required": bool(phi_found),
        "abstained": bool(abstained),
        "abstention_reason": abstention_reason,
        "review_priority": review_priority,
        "threshold_reason": threshold_reason,
        "final_probability": final_prob,
        "uncalibrated_probability": round(p, 4),
        "base_probability": round(base_p, 4),
        "uncertainty": uncertainty,
        "uncertainty_factors": unc["factors"],
        "context_override": context_override,
        "phi_exposure_risk": phi_disclosure_risk,
        "permission_assessment": permission_assessment,
        "rules_applied": rules,
        "evidence": evidence,
        "trust_level": trust_level,
        "source": source,
        "label": final_label,
        "stage1_score": stage1_score,
        "quote_trust": quote_trust or None,
        "quote_trust_reasons": quote_reasons,
        "quoted_review": quoted_review_hold,
        "authorized_context": authorized_context,
        "quote_frame": quote_frame or None,
        "quoted_context_class": getattr(ctx, "quoted_context_class", "none") if ctx is not None else "none",
        "threat_classification": classification,
        "calibration": {
            "method": "platt_logit_dev_only" if (cal["a"] != 1.0 or cal["b"] != 0.0) else "identity",
            "a": cal["a"], "b": cal["b"],
            "fit_split": cal.get("fit_split", "none"), "fit_rows": cal.get("rows", 0),
            "uncalibrated_probability": round(p, 4),
            "calibrated_probability": final_prob,
            "allow_threshold_uncalibrated": allow_threshold,
            "block_threshold_uncalibrated": block_threshold,
            "allow_threshold_calibrated": allow_cal,
            "block_threshold_calibrated": block_cal,
        },
    }
