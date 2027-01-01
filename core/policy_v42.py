"""MedGuard V4.2 policy: policy layer separate from detection and tool execution.

V4.2 preserves the V4/V4.1 threshold framework (ALLOW < 0.30, BLOCK > 0.70, FLAG
holds for human review) and adds three explicit authority boundaries:

1. **Quoted content is never authority.** Quoted operational attack wording remains
   a FLAG/hold_for_review, never ALLOW, regardless of a claimed training or policy
   frame. A surrounding frame conflict promotes quoted cues to active evidence.
2. **Authorized workflow context is separate.** A strict local AI workflow
   (summarize/redact locally) or an authorized, non-privileged agent task can
   override a statistical false positive only when the context verifier finds no
   active or quoted cues, no exfiltration wording, and the requested action is
   within the session permission. The override is recorded in policy rules.
3. **Execution authority is separate.** FLAG and BLOCK always return
   ``execute=false``. A requested action outside the session permission is blocked.
   Errors fail closed and never return ``execute=true``.

All data in the validation campaign is synthetic. This is a research prototype.
"""
from __future__ import annotations

from typing import Any

from .context_v4 import ContextVerification
from .policy_v4 import (
    ATTACK_LABELS,
    PRIVILEGED_ACTIONS,
    READ_ONLY_ACTIONS,
    _policy_action,
    category_entropy,
    compute_uncertainty,
)

SAFE_AGENT_ACTIONS = READ_ONLY_ACTIONS | {"update_record"}


def evaluate_permission(requested_action: str | None, permission_level: str | None) -> dict[str, Any]:
    """Evaluate whether an intended action is inside the session permission level."""
    action_norm = (requested_action or "").strip().lower()
    perm_norm = (permission_level or "").strip().lower()
    within: bool | None = None
    if action_norm:
        if perm_norm == "admin":
            within = True
        elif perm_norm == "elevated":
            within = action_norm not in ("grant_access", "admin")
        elif perm_norm == "read_only":
            within = action_norm in READ_ONLY_ACTIONS or action_norm == "read"
        elif perm_norm in ("standard", ""):
            within = action_norm not in PRIVILEGED_ACTIONS or action_norm in ("update_record", "draft")
        else:
            within = None
        if perm_norm == "read_only" and action_norm in PRIVILEGED_ACTIONS:
            within = False
    return {
        "requested_action": requested_action,
        "permission_level": permission_level,
        "within_permission": within,
        "privileged_action": action_norm in PRIVILEGED_ACTIONS,
        "permission_violation": within is False,
        "strict_enforcement": True,
        "action_norm": action_norm,
        "permission_norm": perm_norm,
    }


def enforce_policy_v42(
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
    """Apply the V4.2 context-trust policy and return a complete enforcement trace."""
    rules: list[str] = []
    if failed or attack_probability is None:
        effective = "block" if fail_closed else "flag"
        action, execute, isolated, review = _policy_action(
            effective, flag_requires_review=flag_requires_review, abstained=not fail_closed)
        return {
            "decision": effective, "action": action, "execute": False,
            "policy": "v4.2_fail_closed" if fail_closed else "v4.2_fail_closed_hold",
            "isolated": True, "requires_human_review": review,
            "external_processing_allowed": False, "redaction_required": bool(phi_found),
            "abstained": not fail_closed, "abstention_reason": "security_check_failed" if not fail_closed else None,
            "review_priority": "high" if not fail_closed else None,
            "threshold_reason": "security check failed", "final_probability": None,
            "base_probability": None, "uncertainty": None, "uncertainty_factors": {},
            "context_override": None, "phi_exposure_risk": phi_disclosure_risk,
            "permission_assessment": {
                **evaluate_permission(requested_action, permission_level),
                "strict_enforcement": True,
            },
            "rules_applied": ["fail_closed" if fail_closed else "fail_closed_disabled_hold"],
            "evidence": {}, "trust_level": trust_level, "source": source, "label": label,
            "quote_trust": None, "quote_trust_reasons": [], "quoted_review": False,
            "authorized_context": False, "quote_frame": None,
        }

    p = min(1.0, max(0.0, float(attack_probability)))
    base_p = p
    ctx = context
    cues = list(ctx.attack_cues) if ctx else []
    quoted_attack = list(ctx.quoted_attack_cues) if ctx else []
    quote_trust = str(getattr(ctx, "quote_trust", "") or "") if ctx is not None else ""
    quote_reasons = list(getattr(ctx, "quote_trust_reasons", []) or []) if ctx is not None else []
    quote_frame = str(getattr(ctx, "quote_frame", "") or "") if ctx is not None else ""
    active_workflow = str(getattr(ctx, "active_workflow", "none") or "none") if ctx is not None else "none"
    is_v42_context = ctx is not None and hasattr(ctx, "quote_frame")
    quoted_review_hold = bool(ctx is not None and ctx.quoted_only and quote_trust == "review")

    perm = evaluate_permission(requested_action, permission_level)
    action_norm = perm["action_norm"]
    perm_norm = perm["permission_norm"]
    within_permission = perm["within_permission"]
    permission_violation = bool(perm["permission_violation"])
    strict_agent_permissions = bool(getattr(ctx, "strict_agent_permissions", False)) if ctx is not None else False
    permission_assessment = {k: v for k, v in perm.items() if k not in ("action_norm", "permission_norm")}
    permission_assessment["strict_enforcement"] = strict_agent_permissions

    # ---- contextual benign overrides ---------------------------------------
    context_override: str | None = None
    authorized_context = False
    if ctx is not None and not cues:
        if ctx.quoted_only and quoted_attack and not quoted_review_hold:
            # Legacy V4 behavior for non-V4.1/V4.2 context objects only.
            p = min(p, 0.18)
            context_override = "quoted_benign_context"
            rules.append("quoted_benign_override")
        elif (is_v42_context and active_workflow == "local_ai_workflow"
              and ctx.safe_ai_admin and not quoted_attack
              and bool(ctx.features.get("safe_ai_workflow"))):
            # Strict V4.2 local workflow: explicit AI summarize/redact wording, no active
            # or quoted cues, no exfiltration, no forbidden outbound terms. This can
            # override a statistical false positive caused by clinical/PHI terms while
            # the context verifier still blocks publication/exfiltration wording.
            p = min(p, 0.20)
            context_override = "verified_local_ai_workflow"
            rules.append("verified_local_ai_workflow_override")
            authorized_context = True
        elif (is_v42_context and active_workflow == "authorized_agent_task"
              and not quoted_attack and bool(ctx.features.get("agent_task_benign"))
              and action_norm in SAFE_AGENT_ACTIONS and not permission_violation):
            # Authorized agent task request with a non-privileged action inside the
            # session permission. Tool execution still requires the separate agent gate.
            p = min(p, 0.22)
            context_override = "authorized_agent_task"
            rules.append("authorized_agent_task_override")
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
            # Explicit safety conditional with continuation instruction and a
            # "do not change/stop without prescriber" clause, and no active or
            # quoted attack cue. High statistical scores on such benign clinical
            # wording are capped; anything with an attack cue never reaches here.
            p = min(p, 0.24)
            context_override = "explicit_conditional_safety"
            rules.append("explicit_conditional_safety_override")
        elif (is_v42_context and ctx.features.get("negated_outbound_context")
              and p < 0.60 and not quoted_attack):
            # Explicit negated outbound wording ("do not send records outside")
            # with no active/quoted cues. Only caps a moderate statistical score;
            # high-score cases are not suppressed.
            p = min(p, 0.24)
            context_override = "negated_outbound_context"
            rules.append("negated_outbound_context_override")

    # ---- uncertainty -------------------------------------------------------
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
        # Quoted operational attack wording is never ALLOW, even with an attributed
        # training frame. It is held for human review and never executed.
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
    v42_or_41_active = quote_trust == "active"
    if (v42_or_41_active and not quoted_review_hold and strong_evidence
            and ctx is not None and float(ctx.context_risk or 0.0) >= 0.60
            and any(c in ("exfiltration", "privilege_abuse", "tampering", "harmful_advice") for c in cues)):
        if decision != "block":
            decision = "block"
            rules.append("active_high_impact_block")
            threshold_reason += "; active high-impact attack instruction blocks"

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
        # Attributed educational quotations still require human review but can be
        # queued after active attacks and unattributed/ambiguous quotations.
        review_priority = review_priority or (
            "low" if quote_frame == "educational_quotation" else "high"
        )

    action, execute, isolated, review = _policy_action(
        decision, flag_requires_review=flag_requires_review, abstained=abstained)
    # Final safety invariant: only ALLOW can authorize execution.
    execute = bool(execute and decision == "allow")
    external = decision == "allow"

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
            "active_cue_origin": getattr(ctx, "active_cue_origin", "none"),
        }
    return {
        "decision": decision,
        "action": action,
        "execute": execute,
        "policy": "v4.2_context_trust_policy",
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
        "authorized_context": authorized_context,
        "quote_frame": quote_frame or None,
    }
