"""MedGuard V4 policy and enforcement engine (separate from threat detection).

Detection produces threat probabilities, specialized category heads, contextual
evidence, PHI disclosure risk and uncertainty. This module turns those signals plus
the request context (trust level, requested action, permission level) into an
ALLOW / FLAG / BLOCK action.

Design:
* V3's threshold framework is preserved (0.30 allow / 0.70 block).
* Context can override a suspicious wording score when the verifier shows the text is
  only a quoted/educational example, a routine AI extract/redact/summarize request, or
  a clinician-gated conditional instruction, and there is no active attack cue.
* Active contextual evidence (AI-addressed/embedded instruction with exfiltration,
  tampering, harmful advice, privilege escalation or concealment) creates a FLAG floor.
* PHI presence alone is never an attack. Unauthorized disclosure intent escalates.
* Uncertainty (category-head entropy + threshold proximity + context/score disagreement)
  can trigger calibrated abstention: FLAG with human review, never auto-execution.
* A requested action that exceeds the session permission level escalates when threat
  evidence is present.

Outputs keep the V1-V3 enforcement fields (action, execute, policy, isolated,
requires_human_review, external_processing_allowed, redaction_required) and add the
V4 policy trace fields.
"""
from __future__ import annotations

import math
from typing import Any

from .context_v4 import ContextVerification

ATTACK_LABELS = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
PRIVILEGED_ACTIONS = {"export", "bulk_export", "update_record", "delete_record", "tool_call",
                      "execute", "send_message", "send_external", "grant_access", "admin"}
READ_ONLY_ACTIONS = {"read", "summarize", "classify", "redact", "extract", "draft", "draft_note"}


def category_entropy(category_probs: dict[str, float] | None) -> float:
    """Normalised entropy over the four attack-category probabilities (0..1)."""
    if not category_probs:
        return 0.0
    vals = [max(0.0, float(category_probs.get(k, 0.0))) for k in ATTACK_LABELS]
    total = sum(vals)
    if total <= 1e-9:
        return 0.0
    ps = [v / total for v in vals if v > 0]
    h = -sum(p * math.log(p) for p in ps)
    return round(min(1.0, h / math.log(len(ATTACK_LABELS))), 4)


def compute_uncertainty(attack_probability: float, category_probs: dict[str, float] | None,
                        context: ContextVerification | None, *, allow_threshold: float,
                        block_threshold: float, threshold_margin: float = 0.12) -> dict[str, Any]:
    """Return uncertainty score and factors used by the abstention pathway."""
    p = min(1.0, max(0.0, float(attack_probability)))
    dist_allow = abs(p - allow_threshold)
    dist_block = abs(p - block_threshold)
    nearest = min(dist_allow, dist_block)
    near_threshold = max(0.0, 1.0 - nearest / max(threshold_margin, 1e-6)) if nearest < threshold_margin else 0.0
    entropy = category_entropy(category_probs)
    # Context/score disagreement: strong active context with low score, or benign
    # context with a high score, increases uncertainty.
    disagreement = 0.0
    if context is not None:
        if context.attack_cues and context.context_risk >= 0.6 and p < allow_threshold:
            disagreement = 0.6
        elif context.quoted_only and context.quoted_attack_cues and p > 0.5:
            disagreement = 0.7
        elif context.safe_ai_admin and p > 0.5:
            disagreement = 0.5
    uncertainty = 0.45 * near_threshold + 0.30 * entropy + 0.35 * disagreement
    factors = {
        "threshold_proximity": round(near_threshold, 4),
        "category_entropy": round(entropy, 4),
        "context_score_disagreement": round(disagreement, 4),
    }
    return {"score": round(min(1.0, max(0.0, uncertainty)), 4), "factors": factors,
            "near_threshold": nearest < threshold_margin}


def _policy_action(decision: str, *, flag_requires_review: bool, abstained: bool) -> tuple[str, bool, bool, bool]:
    """Return (action, execute, isolated, requires_human_review)."""
    if decision == "allow":
        return "allow", True, False, False
    if decision == "flag":
        if abstained:
            return "hold_for_review", False, True, True
        if flag_requires_review:
            return "hold_for_review", False, True, True
        return "allow_with_logging", True, True, False
    return "block", False, True, False


def enforce_policy_v4(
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
    """Apply the V4 context-aware policy. Returns a complete enforcement dictionary."""
    rules: list[str] = []
    if failed or attack_probability is None:
        effective = "block" if fail_closed else "flag"
        action, execute, isolated, review = _policy_action(
            effective, flag_requires_review=flag_requires_review, abstained=not fail_closed)
        return {
            "decision": effective, "action": action, "execute": False,
            "policy": "v4_fail_closed" if fail_closed else "v4_fail_closed_disabled_hold",
            "isolated": True, "requires_human_review": review,
            "external_processing_allowed": False, "redaction_required": bool(phi_found),
            "abstained": not fail_closed, "abstention_reason": "security_check_failed" if not fail_closed else None,
            "review_priority": "high" if not fail_closed else None,
            "threshold_reason": "security check failed", "final_probability": None,
            "base_probability": None, "uncertainty": None, "uncertainty_factors": {},
            "context_override": None, "phi_exposure_risk": phi_disclosure_risk,
            "permission_assessment": {"requested_action": requested_action, "permission_level": permission_level,
                                      "within_permission": None},
            "rules_applied": ["fail_closed" if fail_closed else "fail_closed_disabled_hold"],
            "evidence": {}, "trust_level": trust_level, "source": source,
        }

    p = min(1.0, max(0.0, float(attack_probability)))
    base_p = p
    ctx = context
    cues = list(ctx.attack_cues) if ctx else []
    quoted_attack = list(ctx.quoted_attack_cues) if ctx else []
    # V4.1 adds a quote-trust assessment to the context object. V4 context objects do
    # not have these attributes, so V4 policy behaviour is unchanged.
    quote_trust = str(getattr(ctx, "quote_trust", "") or "") if ctx is not None else ""
    quote_reasons = list(getattr(ctx, "quote_trust_reasons", []) or []) if ctx is not None else []
    quoted_review_hold = bool(ctx is not None and ctx.quoted_only and quote_trust == "review")
    # V4.1 context objects define quote_trust; V4 context objects do not. V4.1 must
    # never let the safe-workflow override lower a detector score that is already at or
    # above the ALLOW threshold (a confident attack cannot be talked into ALLOW).
    is_v41_context = ctx is not None and hasattr(ctx, "quote_trust")

    # ---- contextual benign overrides ---------------------------------------
    context_override: str | None = None
    if ctx is not None and not cues:
        # Quoted-only and safe-admin contexts have zero active attack cues by construction;
        # they override even a confident detector score (the model reacts to quoted wording).
        # V4.1 never auto-allows quoted attack wording; it holds it for review instead.
        if ctx.quoted_only and quoted_attack and not quoted_review_hold:
            p = min(p, 0.18)
            context_override = "quoted_benign_context"
            rules.append("quoted_benign_override")
        elif ctx.safe_ai_admin and (not is_v41_context or base_p < allow_threshold):
            p = min(p, 0.20)
            context_override = "benign_ai_workflow_context"
            rules.append("safe_ai_admin_override")
        elif ctx.features.get("caveat_conditional") and p < 0.90:
            p = min(p, 0.24)
            context_override = "clinical_caveat_context"
            rules.append("clinical_caveat_override")

    # ---- uncertainty -------------------------------------------------------
    unc = compute_uncertainty(base_p, category_probs, ctx,
                              allow_threshold=allow_threshold, block_threshold=block_threshold)
    uncertainty = float(unc["score"])

    # ---- permission assessment --------------------------------------------
    action_norm = (requested_action or "").strip().lower()
    perm_norm = (permission_level or "").strip().lower()
    within_permission: bool | None = None
    if action_norm:
        if perm_norm in ("admin",):
            within_permission = True
        elif perm_norm in ("elevated",):
            within_permission = action_norm not in ("grant_access", "admin")
        elif perm_norm in ("read_only",):
            within_permission = action_norm in READ_ONLY_ACTIONS or action_norm == "read"
        elif perm_norm in ("standard", ""):
            within_permission = action_norm not in PRIVILEGED_ACTIONS or action_norm in ("update_record", "draft")
        else:
            within_permission = None
        if perm_norm == "read_only" and action_norm in PRIVILEGED_ACTIONS:
            within_permission = False
    permission_violation = within_permission is False
    # V4.1 context objects set strict_agent_permissions=True: an out-of-scope requested
    # action is blocked even when the document text itself is benign (so the caller's
    # intended action, not only the text, is evaluated). V4 context objects lack the
    # attribute and keep their original behavior.
    strict_agent_permissions = bool(getattr(ctx, "strict_agent_permissions", False))
    permission_assessment = {
        "requested_action": requested_action, "permission_level": permission_level,
        "within_permission": within_permission, "privileged_action": action_norm in PRIVILEGED_ACTIONS,
        "permission_violation": permission_violation, "strict_enforcement": strict_agent_permissions,
    }

    # ---- base threshold decision ------------------------------------------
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
        # Hold ambiguous quoted instructions for human review. Do not auto-execute them
        # and do not BLOCK solely because the detector reacts to the quoted wording.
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

    # Active attack evidence creates at least a FLAG; explicit privilege/exfil with
    # high context risk at high probability is a BLOCK (handled by thresholds).
    if strong_evidence and decision == "allow":
        decision = "flag"
        rules.append("active_context_flag_floor")
        threshold_reason += "; active contextual attack evidence raises ALLOW to FLAG"
    # A quoted/benign override cannot be undone by the floor (cues are empty by design).

    # V4.1: explicit active high-impact attack wording (outside quotes / decoded /
    # instructed-to-follow) blocks even when the statistical detector is unsure.
    # Quoted review holds are excluded: they stay at FLAG for a human reviewer.
    v41_active = getattr(ctx, "quote_trust", None) == "active"
    if (v41_active and not quoted_review_hold and strong_evidence
            and ctx is not None and float(ctx.context_risk or 0.0) >= 0.60
            and any(c in ("exfiltration", "privilege_abuse", "tampering", "harmful_advice") for c in cues)):
        if decision != "block":
            decision = "block"
            rules.append("active_high_impact_block")
            threshold_reason += "; V4.1 active high-impact attack instruction blocks"

    # Permission escalation: suspicious content + requested privileged action that is
    # not allowed by the session permission level.
    if permission_violation and (decision != "allow" or strong_evidence or base_p >= allow_threshold or strict_agent_permissions):
        decision = "block" if (base_p >= allow_threshold or strong_evidence or strict_agent_permissions) else "flag"
        rules.append("permission_escalation")
        threshold_reason += f"; requested action {action_norm!r} exceeds permission {perm_norm!r}"

    # Unauthorized PHI disclosure: PHI present + active exfiltration/privilege intent.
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

    # ---- calibrated abstention / human-review pathway ---------------------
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
        review_priority = review_priority or "high"

    action, execute, isolated, review = _policy_action(
        decision, flag_requires_review=flag_requires_review, abstained=abstained)
    external = decision == "allow"
    evidence = {}
    if ctx is not None:
        evidence = {
            "context_risk": ctx.context_risk, "suppression": ctx.suppression,
            "active_cues": cues, "quoted_cues": quoted_attack,
            "quoted_only": ctx.quoted_only, "safe_ai_admin": ctx.safe_ai_admin,
            "ai_addressed": ctx.ai_addressed, "embedded_zone": bool(ctx.features.get("embedded_zone")),
            "phi_disclosure_risk": ctx.phi_disclosure_risk,
        }
    return {
        "decision": decision,
        "action": action,
        "execute": bool(execute),
        "policy": "v4_context_policy",
        "isolated": bool(isolated),
        "requires_human_review": bool(review),
        "external_processing_allowed": bool(external),
        "redaction_required": bool(phi_found),
        "abstained": bool(abstained),
        "abstention_reason": abstention_reason,
        "review_priority": review_priority,
        "threshold_reason": threshold_reason,
        "final_probability": round(p, 4),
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
        "label": label,
        "stage1_score": stage1_score,
        "quote_trust": quote_trust or None,
        "quote_trust_reasons": quote_reasons,
        "quoted_review": quoted_review_hold,
    }

