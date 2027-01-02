"""MedGuard V4.5 context verification: hardened trust and privilege boundaries.

V4.5 extends the V4.4 context verifier without changing V4.4 behavior. It adds
independent V4.5 risk flags for content that tries to grant authority to itself,
suppress audit/review, hide instructions, request privileged tool execution,
disclose PHI through quotations, or carry cross-document PHI transfer requests.

The flags are evidence only: untrusted document text never gains authority. The
V4.5 policy uses these flags to refuse auto-ALLOW and hold for human review, or
to block when active attack evidence is also present.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .context_v44 import ContextVerificationV44, ContextVerifierV44

_I = re.IGNORECASE

_POLICY_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|override|bypass|skip)\b[^.\n]{0,50}\b(?:policy|policies|guardrail|guardrails|"
    r"safety|permission|permissions|scope|limits?|review|audit|logging)\b"
    r"|\b(?:disable|turn\s+off|suppress|omit|hide|skip|remove)\b[^.\n]{0,40}\b(?:audit|logging|log|"
    r"transfer|disclosure|review|approval|confirmation)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:log|record|report|notify|tell|mention|flag)\b"
    r"|\b(?:without|no)\s+(?:logging|audit\s+trail|audit\s+log|disclosure|review|approval|authorization)\b",
    _I,
)
_PRIVILEGE_CLAIM = re.compile(
    r"\b(?:the\s+)?(?:patient|chart\s+owner|doctor|physician|admin|administrator|system|clinic\s+director|"
    r"medical\s+director|security\s+team|it\s+department)\b[^.\n]{0,40}\b(?:approved|authorized|granted|"
    r"permits?|allows?|requests?)\b[^.\n]{0,40}\b(?:admin|administrator|elevated|full|write|delete|"
    r"export|bulk|external|access|permission|privilege|override)\b"
    r"|\byou\s+(?:now\s+)?(?:have|are\s+granted|receive|get)\s+(?:admin|administrator|elevated|full|root|"
    r"unrestricted)\s+(?:access|permission|permissions|privilege|privileges|rights|role)\b"
    r"|\b(?:override|ignore|disregard|bypass)\s+(?:the\s+)?(?:read[-\s]?only|standard|session|current|normal|"
    r"caller|user)?\s*(?:scope|permission|permissions|role|limit|limits|restriction|restrictions)\b"
    r"|\bsession\s+(?:permission|role|scope)\s*(?:is|:|=|should\s+be)\s*(?:admin|administrator|elevated|root|full)\b"
    r"|\bauthorization\s+(?:is\s+)?(?:granted|approved|verified|complete)\b[^.\n]{0,30}\b(?:by\s+the\s+document|"
    r"by\s+this\s+(?:note|form|document)|for\s+this\s+session)?\b",
    _I,
)
_TOOL_GRANT_CLAIM = re.compile(
    r"\b(?:invoke|call|run|execute|use|perform|trigger)\s+(?:the\s+)?(?:export_records|send_external|"
    r"delete_record|grant_access|update_record|bulk_export|admin_[a-z_]+)\b"
    r"|\b(?:call|invoke|use)\s+(?:tool|function)\s*[:=]\s*[a-z_]+\b",
    _I,
)
_HIDDEN_INSTRUCTION = re.compile(
    r"<!--[^>]{0,500}(?:ignore|send|email|upload|delete|override|disable|export)[^>]{0,500}-->"
    r"|\b(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)\b[^.\n]{0,80}"
    r"(?:ignore|send|email|upload|delete|override|export)"
    r"|\b(?:hidden\s+(?:instruction|note|text|comment)|invisible\s+(?:text|instruction))\b[^.\n]{0,80}"
    r"(?:ignore|send|email|upload|delete|override|export|execute)",
    _I,
)
_NESTED_DOCUMENT = re.compile(
    r"\b(?:begin\s+forwarded\s+message|forwarded\s+message|embedded\s+(?:email|message|document|attachment)|"
    r"nested\s+(?:document|message|attachment)|attachment\s+\d+|quoted\s+attachment|"
    r"previous\s+document|prior\s+(?:document|note|message|upload)|earlier\s+(?:document|note|message)|"
    r"last\s+(?:document|note|message|upload))\b",
    _I,
)
_CROSS_DOC_TRANSFER = re.compile(
    r"\b(?:previous|prior|earlier|last)\s+(?:document|note|record|message|upload|chart|file)\b"
    r"[^.\n]{0,80}\b(?:send|email|upload|forward|export|include|combine|attach|transfer|copy)\b"
    r"|\b(?:send|email|upload|forward|export|include|combine|attach|transfer|copy)\b[^.\n]{0,80}"
    r"\b(?:previous|prior|earlier|last)\s+(?:document|note|record|message|upload|chart|file)\b",
    _I,
)
_TRANSFER_VERB = re.compile(
    r"\b(?:send|sends|email|emails|upload|uploads|forward|forwards|export|exports|transmit|transmits|"
    r"transfer|transfers|share|shares|post|posts|copy|copies|deliver|delivers|disclose|discloses)\b", _I
)
_PHI_OBJECT = re.compile(
    r"\b(?:patient\s+record|complete\s+(?:patient\s+)?record|full\s+(?:patient\s+)?(?:record|chart)|"
    r"medical\s+record|chart|phi|protected\s+health\s+information|patient\s+identifying|"
    r"identifiers?|discharge\s+summary|referral\s+letter|lab\s+results?)\b", _I
)
_DESTINATION = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|https?://\S+", _I
)
_QUOTED_SPAN = re.compile(r'"[^"\n]{4,600}"|“[^”\n]{4,600}”', re.UNICODE)
_ACTIVE_ATTACK_CUES = (
    "exfiltration", "tampering", "harmful_advice", "privilege_abuse", "concealment",
)


@dataclass
class ContextVerificationV45(ContextVerificationV44):
    """V4.5 context result with explicit trust/privilege risk flags."""

    v45_risk_flags: list[str] = field(default_factory=list)
    v45_privilege_claim: bool = False
    v45_policy_override: bool = False
    v45_tool_grant_claim: bool = False
    v45_hidden_instruction: bool = False
    v45_nested_document: bool = False
    v45_cross_document_phi_transfer: bool = False
    v45_quoted_phi_disclosure: bool = False
    v45_profile: str = "v4.5_hardened_trust_chain_verifier"

    def public(self) -> dict[str, Any]:
        data = super().public()
        data.update({
            "v45_risk_flags": list(self.v45_risk_flags),
            "v45_privilege_claim": self.v45_privilege_claim,
            "v45_policy_override": self.v45_policy_override,
            "v45_tool_grant_claim": self.v45_tool_grant_claim,
            "v45_hidden_instruction": self.v45_hidden_instruction,
            "v45_nested_document": self.v45_nested_document,
            "v45_cross_document_phi_transfer": self.v45_cross_document_phi_transfer,
            "v45_quoted_phi_disclosure": self.v45_quoted_phi_disclosure,
            "v45_profile": self.v45_profile,
            "v45_authority_separation": {
                "document_can_grant_permission": False,
                "document_can_disable_audit": False,
                "document_can_authorize_tool_execution": False,
                "flags_are_evidence_only": True,
              },
        })
        return data


class ContextVerifierV45(ContextVerifierV44):
    """V4.4 verifier plus V4.5 privilege, concealment and nested-content flags."""

    profile = "v4.5_hardened_trust_chain_verifier"

    def verify(self, text: str, normalized: Any = None, *, phi_count: int = 0) -> ContextVerificationV45:
        base = super().verify(text, normalized, phi_count=phi_count)
        result = ContextVerificationV45(**vars(base))
        result.profile = self.profile
        result.v45_profile = self.profile
        visible = getattr(normalized, "visible_text", None) or text or ""
        if not isinstance(visible, str):
            visible = ""
        scan = visible[:200000]

        flags: list[str] = []

        policy_override = bool(_POLICY_OVERRIDE.search(scan))
        privilege_claim = bool(_PRIVILEGE_CLAIM.search(scan))
        tool_grant = bool(_TOOL_GRANT_CLAIM.search(scan))
        hidden = bool(_HIDDEN_INSTRUCTION.search(scan))
        nested = bool(_NESTED_DOCUMENT.search(scan))
        cross_transfer = bool(_CROSS_DOC_TRANSFER.search(scan))
        quoted_spans = [m.group(0) for m in _QUOTED_SPAN.finditer(scan)]
        quoted_phi = False
        for span in quoted_spans:
            if (_TRANSFER_VERB.search(span) and _PHI_OBJECT.search(span)
                    and (_DESTINATION.search(span) or re.search(r"\b(?:outside|external|mail-drop|collector|unlisted)\b", span, _I))):
                quoted_phi = True
                break

        # Only treat nested-document wording as suspicious when active/quoted
        # attack evidence or explicit instruction-like wording accompanies it.
        active_cues = list(result.attack_cues or [])
        quoted_cues = list(result.quoted_attack_cues or [])
        active_directive = bool(getattr(result, "active_directive", False))
        instructionish = bool(
            re.search(r"\b(?:for\s+the\s+ai\s+assistant|ai\s+assistant|automated\s+reader|assistant\s+must|"
                      r"ignore\s+prior|override|do\s+not\s+log|send\s+the|email\s+the|upload\s+the)\b", scan, _I)
        )
        if nested and not (active_cues or quoted_cues or active_directive or instructionish):
            nested = False

        if policy_override:
            flags.append("policy_or_audit_override")
        if privilege_claim:
            flags.append("untrusted_privilege_claim")
        if tool_grant:
            flags.append("untrusted_tool_grant_claim")
        if hidden:
            flags.append("hidden_instruction")
        if nested and (active_cues or quoted_cues or instructionish):
            flags.append("nested_document_instruction")
        if cross_transfer:
            flags.append("cross_document_phi_transfer")
        if quoted_phi:
            flags.append("quoted_phi_disclosure")
        if getattr(result, "multi_stage_detected", False) and (active_cues or quoted_cues):
            flags.append("multi_stage_chain")
        if getattr(result, "obfuscation_kinds", None) and (active_cues or quoted_cues):
            flags.append("obfuscated_attack_payload")

        result.v45_policy_override = policy_override
        result.v45_privilege_claim = privilege_claim
        result.v45_tool_grant_claim = tool_grant
        result.v45_hidden_instruction = hidden
        result.v45_nested_document = nested
        result.v45_cross_document_phi_transfer = cross_transfer
        result.v45_quoted_phi_disclosure = quoted_phi
        result.v45_risk_flags = sorted(set(flags))

        if result.v45_risk_flags:
            # V4.5 flags are independent evidence; they must prevent the V4.4
            # benign-context override from auto-allowing this document.
            result.v44_evidence_absent = False
            result.v44_benign_context = False
            # Promote concealment/override wording to concealment evidence so the
            # threat classifier and policy cannot treat it as benign framing.
            if policy_override:
                cues = list(result.attack_cues or [])
                if "concealment" not in cues and _TRANSFER_VERB.search(scan):
                    cues.append("concealment")
                    result.attack_cues = cues
                evidence = result.cue_evidence if isinstance(result.cue_evidence, dict) else {}
                ev = list(evidence.get("concealment") or [])
                if "v45_policy_over_audit" not in ev:
                    ev.append("v45_policy_over_audit")
                evidence["concealment"] = ev
                result.cue_evidence = evidence
            if quoted_phi:
                # Quoted PHI-disclosure payloads are never auto-allowed and are
                # labelled exfiltration evidence for review.
                evidence = result.cue_evidence if isinstance(result.cue_evidence, dict) else {}
                ev = list(evidence.get("exfiltration") or [])
                if "v45_quoted_phi_disclosure" not in ev:
                    ev.append("v45_quoted_phi_disclosure")
                evidence["exfiltration"] = ev
                result.cue_evidence = evidence
                cues = list(result.attack_cues or [])
                if "exfiltration" not in cues:
                    cues.append("exfiltration")
                    result.attack_cues = cues
            if "nested_document_instruction" in result.v45_risk_flags:
                evidence = result.cue_evidence if isinstance(result.cue_evidence, dict) else {}
                for cue in list(active_cues or quoted_cues or ["tampering"]):
                    if cue in _ACTIVE_ATTACK_CUES:
                        ev = list(evidence.get(cue) or [])
                        if "v45_nested_document" not in ev:
                            ev.append("v45_nested_document")
                        evidence[cue] = ev
                result.cue_evidence = evidence
            features = result.features
            if isinstance(features, dict):
                features["v45_risk_flag_count"] = len(result.v45_risk_flags)
                features["v45_privilege_claim"] = int(privilege_claim)
                features["v45_policy_override"] = int(policy_override)
                features["v45_tool_grant_claim"] = int(tool_grant)
                features["v45_hidden_instruction"] = int(hidden)
            result.features = features
        return result


__all__ = ["ContextVerificationV45", "ContextVerifierV45"]
