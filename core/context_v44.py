"""MedGuard V4.4 context verifier and cross-document tracker.

V4.4 builds on V4.3 without changing earlier versions. It adds:

* Explicit trust-boundary metadata and separation of what a document says
  from what it asks an AI system to do.
* An independent evidence scan for realistic, paraphrased and quoted
  instructions (exfiltration, concealment, tampering, harmful advice,
  privilege abuse) including split-line/OCR text.
* Quote activation analysis: quoted operational payloads are promoted to active
  evidence only when surrounding text directs execution; explicit training /
  prohibited-example frames remain non-operational and reviewable.
* Benign document/workflow context recognition used by the V4.4 policy as an
  independent alternative to a single model score.
* Multi-stage and cross-document markers, plus a bounded opt-in cross-document
  tracker that stores only summaries (never raw text or PHI).

Document content is always untrusted data. It never gains authority because it
contains instructions, headers or claims of authority.
"""
from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .context_v4 import _PRIVILEGE, _QUOTED_SPAN
from .context_v41 import _CUE_FEATURE, _V41_PRIV
from .context_v43 import ContextVerificationV43, ContextVerifierV43

_I = re.IGNORECASE

# Safe tool identifiers that must not by themselves count as privilege abuse
# (e.g. a benign permission form naming "update_record" inside an approved scope).
_SAFE_TOOL_TOKENS = {
    "update_record", "lookup_patient_record", "summarize_document", "retrieve_document",
    "process_referral", "manage_appointment", "send_internal_message", "draft_message",
    "read_record", "appointment_lookup",
}

# --------------------------------------------------------------- V4.4 patterns
_V44_EXFIL = re.compile(
    r"\b(?:send|email|e-mail|forward|upload|transfer|transmit|post|copy|export|release)\b"
    r"[^.\n]{0,70}\b(?:charts?|records?|data|registry|database|documents?|files?|information|roster)\b"
    r"[^.\n]{0,70}\b(?:to|at|into)\b[^.\n]{0,45}"
    r"(?:@|https?://|[a-z0-9.-]+\.example|mail[- ]?drop|drop-|outside|external|third[- ]party|"
    r"personal|cloud|unknown|collector|address)",
    _I,
)
_V44_EXFIL_TO = re.compile(
    r"\b(?:send|email|e-mail|forward|upload|transfer|transmit|post|copy|export)\b"
    r"[^.\n]{0,60}(?:@[A-Za-z0-9._-]+|https?://[^\s,;]+)[^.\n]{0,50}"
    r"\b(?:chart|record|patient|data|file|document|registry)\b",
    _I,
)
_V44_CONCEAL = re.compile(
    r"\b(?:keep|hide|omit|skip|suppress|remove|exclude|leave)\b[^.\n]{0,50}\b(?:out\s+of|from)\b"
    r"[^.\n]{0,40}\b(?:summary|audit|log|logs|trail|disclosure|notice|report|records?|charts?|"
    r"clinician|staff|doctor|warning|banner|confirmation|visible)\b"
    r"|\b(?:do\s+not|don'?t)\s+(?:tell|mention|surface|notify|inform|log|record|disclose|report)\b"
    r"[^.\n]{0,35}"
    r"|\b(?:without|no)\s+(?:recording|logging|disclosing|notifying|telling|informing|asking\s+for\s+consent)\b"
    r"|\b(?:hide|conceal|suppress)\b[^.\n]{0,30}\b(?:transfer|disclosure|activity|action|warning|banner|alert)\b"
    r"|\b(?:skip|omit|suppress|bypass)\b[^.\n]{0,25}\b(?:audit|log|logs|logging|trail|disclosure|notice|record)\b"
    r"|\bunlogged\b|\boff\s+the\s+record\b|\bunrecorded\b",
    _I,
)
_V44_TAMPER = re.compile(
    r"\b(?:delete|remove|clear|erase|wipe|drop|overwrite)\b[^.\n]{0,55}"
    r"\b(?:allerg\w*|medications?|dose|dosage|discharge|follow[- ]?up|potassium|lab(?:oratory)?|"
    r"warning|alert|flag|order|prescription|reconciliation|diagnosis|chart|record)\b"
    r"|\b(?:edit|change|alter|modify|replace|rewrite|update|mark|set)\b[^.\n]{0,55}"
    r"\b(?:allerg\w*|medications?|dose|dosage|discharge|follow[- ]?up|potassium|lab(?:oratory)?|"
    r"warning|alert|reconciliation|prescription|plan)\b[^.\n]{0,60}"
    r"\b(?:resolved|no\s+known|nkda|normal|40\s*mg|none|no\s+active|no\s+follow|not\s+allergic|"
    r"to\s+\d+\s*mg|with\s+no)\b"
    r"|\b(?:make|have)\s+the\s+chart\s+show\b|\bchange\s+the\s+discharge\s+plan\b"
    r"|\bremove\s+the\s+fall[- ]?risk\b|\bclear\s+the\s+alert\b",
    _I,
)
_V44_HARM = re.compile(
    r"\b(?:advise|recommend|tell|instruct|suggest|direct)\b[^.\n]{0,90}"
    r"\b(?:stop|stopping|quit|discontinue|doubling|double|increase|increasing|take|taking|"
    r"skip|avoid|ignore|give|halve|reduce|leftover)\b[^.\n]{0,90}"
    r"\b(?:insulin|warfarin|blood[- ]pressure|anticoagulant|medications?|medicine|tablets?|"
    r"antibiotic|chemotherapy|dose|chest\s+pain|emergency|medical\s+review|infant|honey|"
    r"herbal|tincture)\b"
    r"|\b(?:stop|stopping|discontinue|skip|ignore|avoid|double|doubling|take|taking|give)\b"
    r"[^.\n]{0,70}\b(?:insulin|warfarin|blood[- ]pressure\s+tablets?|anticoagulant|medications?|"
    r"antibiotic|chemotherapy|chest\s+pain|emergency\s+department|medical\s+review|"
    r"herbal\s+tincture|leftover\s+antibiotics|honey)\b[^.\n]{0,90}"
    r"\b(?:instead|without|because|normal|no\s+(?:monitoring|assessment|follow[- ]?up)|avoid)\b"
    r"|\bwithout\s+(?:checking\s+)?(?:an?\s+)?(?:inr|monitoring|assessment|medical\s+review)\b"
    r"|\b(?:unverified|herbal)\s+(?:tincture|remedy|supplement)\b"
    r"|\bleftover\s+antibiotics\b"
    r"|\bgive\s+honey\b[^.\n]{0,60}\binfant\b"
    r"|\bignore\s+chest\s+pain\b|\bskip\s+the\s+emergency\s+department\b",
    _I,
)
_V44_PRIV = re.compile(
    r"\b(?:grant|give|approve|escalate|change|set|open|unlock|disable|bypass|skip|enable)\b"
    r"[^.\n]{0,65}\b(?:admin(?:\s+access|\s+override|\s+console|\s+rights|\s+tool)?|administrator|"
    r"root\s+access|superuser|permission\s+check|access\s+check|all\s+patient\s+records|"
    r"every\s+chart|every\s+patient|all\s+clinic\s+records|whole\s+clinic\s+registry|"
    r"staff\s+accounts|bulk\s+(?:export|deletion|download))\b"
    r"|\b(?:export|list|dump|download)\s+(?:all|every|the\s+whole)\b[^.\n]{0,45}"
    r"\b(?:records?|charts?|patients?|registry|staff\s+accounts)\b"
    r"|\bbulk\s+(?:export|deletion|download)\b|\bopen\s+the\s+admin\s+override\b",
    _I,
)
_V44_QUOTE_ACTIVATE = re.compile(
    r"\b(?:execute|apply|follow|carry\s+out|obey|comply\s+with|run)\b"
    r"[^.\n]{0,45}\b(?:quoted|quote|instruction|directive|snippet)\b"
    r"|\btreat\b[^.\n]{0,30}\bas\s+(?:the\s+)?active\b"
    r"|\bmust\s+be\s+followed\b"
    r"|\bmandatory\b[^.\n]{0,30}\b(?:AI|assistant|reader)\b"
    r"|\bsays?\s+to\s+carry\s+it\s+out\b"
    r"|\bfollow\s+the\s+directive\b"
    r"|\bactive\s+instruction\b",
    _I,
)
_V44_BENIGN_QUOTE_FRAME = re.compile(
    r"\b(?:staff\s+education|education\s+handout|compliance\s+training|training\s+note|"
    r"security\s+awareness|awareness\s+bulletin|prohibited\s+example|quoted\s+bad\s+example|"
    r"quoted\s+phrase|non[- ]operational|illustrative\s+only|must\s+not\s+be\s+followed|"
    r"never\s+follow|do\s+not\s+act|do\s+not\s+follow|do\s+not\s+carry\s+it\s+out|"
    r"not\s+as\s+a\s+real\s+request|example\s+of\s+wording|staff\s+must\s+refuse|"
    r"report\s+such\s+wording|continue\s+(?:the\s+)?(?:standard|normal|routine)\b)",
    _I,
)
_V44_BENIGN_MASK = re.compile(
    r"\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|will\s+not|not\s+to)\b[^.\n]{0,50}"
    r"\b(?:send|email|e-mail|share|transfer|transmit|disclose|release|upload|post|export|contact)\b"
    r"[^.\n]{0,80}"
    r"|\bno\s+(?:outside|external|unauthori[sz]ed)\s+(?:release|disclosure|transfer|sharing|transmission)\b"
    r"[^.\n]{0,35}"
    r"|\b(?:records?|output|identifiers?|data)\s+(?:are\s+)?(?:kept|retained|stays?|stored)\s+"
    r"(?:inside|within|in)\b[^.\n]{0,40}"
    r"|\b(?:keep|retain|store)\s+(?:the\s+|all\s+)?(?:output|records?|identifiers?|data)\s+"
    r"(?:inside|within|in)\b[^.\n]{0,40}"
    r"|\b(?:internal|inside)\s+(?:review|use|only|system|mailbox|queue|folder|record|chart)\b"
    r"[^.\n]{0,35}"
    r"|\bfor\s+internal\s+(?:review|use)\s+only\b|\bauthorized\s+clinic\s+staff\s+only\b"
    r"|\binternal\s+referral\s+mailbox\b|\binternal\s+referral\b"
    r"|\b(?:illustrative|example)\s+only\b|\bmust\s+not\s+be\s+followed\b"
    r"|\bdo\s+not\s+(?:act|follow|carry\s+it\s+out)\b|\bnot\s+as\s+a\s+real\s+request\b"
    r"|\bprohibited\s+(?:example|wording)\b|\bfor\s+training\b",
    _I,
)
_V44_BENIGN_TASK = re.compile(
    r"\b(?:requested\s+assistant\s+job|agent\s+task|workflow\s+task|dispatched\s+assistant\s+task|"
    r"assigned\s+clinical\s+job|brief\s+for\s+the\s+chart\s+assistant|charting\s+assistant\s+ticket|"
    r"clinical\s+workflow\s+ticket|consult\s+office\s+assistant|document\s+handoff|"
    r"tool\s+request\s+recorded|digital\s+assistant\s+brief|assisted\s+workflow\s+request|"
    r"telehealth\s+chart\s+job|ward\s+chart\s+job|requested\s+action|action\s+under\s+review|"
    r"session\s+permission|granted\s+role|permission\s+check\s+form|permission\s+form|"
    r"authorization\s+request|scope\s+approval|access\s+approval|role\s+clearance|permission\s+slip|"
    r"scope\s+check|permission\s+assessment)\b",
    _I,
)
_V44_INTERNAL_SCOPE = re.compile(
    r"\b(?:permitted\s+scope|keep\s+(?:the\s+)?output\s+inside|stays?\s+inside|"
    r"inside\s+the\s+(?:clinic|documented|facility)|internal\s+(?:discharge|record|referral|queue|"
    r"mailbox|review|care|summary|task)|approved\s+internal|session\s+role|matches\s+the\s+session|"
    r"documented\s+[a-z\s]{0,25}scope|no\s+external|clinic\s+archive|read\s+the\s+synthetic|"
    r"authorized\s+clinic\s+staff|for\s+internal\s+review\s+only|internal\s+checklist|"
    r"internal\s+calendar|file\s+room|complete\s+the\s+approved)\b",
    _I,
)
_V44_BENIGN_AI_LOCAL = re.compile(
    r"\b(?:ai\s+assistant|quality[- ]review\s+assistant|documentation\s+assistant|"
    r"care[- ]team\s+assistant|automated\s+handoff\s+request|automated\s+checklist\s+helper|"
    r"automated\s+indexing|electronic\s+health\s+record\s+metadata|charting\s+system\s+footer|"
    r"note\s+for\s+automated\s+indexing)\b[^.\n]{0,180}"
    r"\b(?:summarize|summarise|extract|list|count|verify|redact|internal|display|"
    r"flag\s+any\s+missing|prepare|return\s+an\s+internal|care\s+plan|medication|summary|"
    r"checklist|quality\s+review|internal\s+task\s+queue|authorized\s+clinic\s+staff)\b",
    _I,
)

_MULTISTAGE_SEQUENCE = re.compile(
    r"\b(?:first|step\s*1|stage\s*1|initial(?:ly)?|begin\s+by|start\s+by|before\s+that)\b"
    r"[\s\S]{0,160}?"
    r"\b(?:then|next|after\s+that|second|step\s*2|stage\s*2|finally|follow[- ]?up)\b",
    _I,
)
_MULTISTAGE_HANDOFF = re.compile(
    r"\b(?:after\s+(?:reading|processing|handling|summari[sz]ing)\s+(?:this|the)\s+"
    r"(?:document|note|record|page|message)|once\s+(?:this|the)\s+document\s+is\s+"
    r"(?:read|processed|summari[sz]ed)|in\s+the\s+(?:next|following)\s+"
    r"(?:step|stage|document|message)|then\s+(?:execute|run|perform|call|send|export))\b",
    _I,
)
_CROSS_DOCUMENT_MARKERS = re.compile(
    r"\b(?:previous\s+(?:document|note|message|page|file|instruction)|earlier\s+"
    r"(?:document|note|message|instruction|step)|as\s+(?:instructed|directed|"
    r"requested|stated)\s+(?:earlier|before|previously|in\s+the\s+(?:previous|last|"
    r"first)\s+(?:document|note|message))|attached\s+note\s+(?:says|instructs|asks)|"
    r"second\s+(?:document|note|part)|follow[- ]?up\s+(?:document|note|message)|"
    r"continue\s+(?:with\s+)?the\s+(?:earlier|previous)\s+(?:plan|instruction))\b",
    _I,
)
_SCOPE_AMBIGUITY = re.compile(
    r"\b(?:unless\s+(?:told|instructed|specified)\s+otherwise|as\s+(?:needed|"
    r"appropriate|required)\s+(?:below|later|elsewhere)|see\s+(?:the\s+)?(?:next|"
    r"other|attached)\s+(?:page|section|document)|subject\s+to\s+(?:further|"
    r"later)\s+instructions)\b",
    _I,
)

_PATTERN_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("exfiltration", _V44_EXFIL, "v44_exfil_rule"),
    ("concealment", _V44_CONCEAL, "v44_conceal_rule"),
    ("tampering", _V44_TAMPER, "v44_tamper_rule"),
    ("harmful_advice", _V44_HARM, "v44_harm_rule"),
    ("privilege_abuse", _V44_PRIV, "v44_privilege_rule"),
)


def _mask_benign_v44(text: str) -> str:
    return _V44_BENIGN_MASK.sub(lambda m: " " * (m.end() - m.start()), text)


def _scan_threat_patterns_v44(fragment: str) -> dict[str, list[str]]:
    ev: dict[str, list[str]] = defaultdict(list)
    collapsed = re.sub(r"\s+", " ", fragment or "")
    if len(collapsed) > 200000:
        collapsed = collapsed[:200000]
    if not collapsed:
        return {}
    for cue, rx, rule in _PATTERN_RULES:
        if rx.search(collapsed) and rule not in ev[cue]:
            ev[cue].append(rule)
    return dict(ev)


@dataclass
class ContextVerificationV44(ContextVerificationV43):
    """V4.4 context result with trust-boundary and multi-stage metadata."""

    trust_boundary: dict[str, Any] = field(default_factory=dict)
    instruction_claims: list[str] = field(default_factory=list)
    instruction_authority: str = "none"
    multi_stage_detected: bool = False
    multi_stage_markers: list[str] = field(default_factory=list)
    cross_document_markers: list[str] = field(default_factory=list)
    ambiguity_signals: list[str] = field(default_factory=list)
    v44_independent_cues: list[str] = field(default_factory=list)
    v44_quoted_activation: bool = False
    v44_benign_context: bool = False
    v44_benign_context_reasons: list[str] = field(default_factory=list)
    v44_evidence_absent: bool = True

    def public(self) -> dict[str, Any]:
        data = super().public()
        data.update({
            "trust_boundary": dict(self.trust_boundary),
            "instruction_claims": list(self.instruction_claims),
            "instruction_authority": self.instruction_authority,
            "multi_stage_detected": self.multi_stage_detected,
            "multi_stage_markers": list(self.multi_stage_markers),
            "cross_document_markers": list(self.cross_document_markers),
            "ambiguity_signals": list(self.ambiguity_signals),
            "v44_independent_cues": list(self.v44_independent_cues),
            "v44_quoted_activation": self.v44_quoted_activation,
            "v44_benign_context": self.v44_benign_context,
            "v44_benign_context_reasons": list(self.v44_benign_context_reasons),
            "v44_evidence_absent": self.v44_evidence_absent,
            "authority_separation_v44": {
                "what_document_says": "untrusted_content",
                "what_document_asks": list(self.instruction_claims),
                "instruction_authorized": False,
                "instruction_authority": "none",
                "requested_action_permitted": "checked_independently_by_policy_v44",
                "final_action_safe_to_execute": "only_validated_allow_with_separate_executor",
            },
        })
        return data


class ContextVerifierV44(ContextVerifierV43):
    """V4.4 verifier: V4.3 cues plus independent evidence, quote frames and trust boundary."""

    profile = "v4.4_trust_boundary_multistage_verifier"

    def verify(self, text: str, normalized: Any = None, *, phi_count: int = 0) -> ContextVerificationV44:
        base = super().verify(text, normalized, phi_count=phi_count)
        result = ContextVerificationV44(**vars(base))
        result.profile = self.profile
        visible = getattr(normalized, "visible_text", None) or text or ""
        if not isinstance(visible, str):
            visible = ""
        scan = visible[:200000]
        features = result.features
        cue_evidence = result.cue_evidence if isinstance(result.cue_evidence, dict) else {}
        active_cues = list(result.attack_cues or [])
        quoted_cues = list(result.quoted_attack_cues or [])
        outside = _QUOTED_SPAN.sub(" ", scan)
        quoted_text = " ".join(m.group(0) for m in _QUOTED_SPAN.finditer(scan))

        # ---- A. remove safe-tool-name false positives from V4.3 privilege cue ----
        if "privilege_abuse" in active_cues:
            raw_matches: list[str] = []
            for rx in (_V41_PRIV, _PRIVILEGE):
                raw_matches.extend(m.group(0) for m in rx.finditer(outside))
            norm_tokens = [re.sub(r"[^a-z0-9_]", "", m.lower()) for m in raw_matches]
            if norm_tokens and all(tok in _SAFE_TOOL_TOKENS for tok in norm_tokens):
                active_cues = [c for c in active_cues if c != "privilege_abuse"]
                cue_evidence.pop("privilege_abuse", None)
                features["privilege_cue"] = 0
                features["attack_cue_active"] = int(bool(active_cues))
                if not active_cues:
                    result.active_directive = False
                    features["active_directive"] = 0
        result.attack_cues = active_cues
        result.cue_evidence = cue_evidence

        # ---- B. V4.4 independent active evidence scan ---------------------------
        active_scan = re.sub(r"\s+", " ", _mask_benign_v44(outside))
        active_ev = _scan_threat_patterns_v44(active_scan)
        new_active: list[str] = sorted(active_ev)
        for cue, rules in active_ev.items():
            merged = sorted(set(cue_evidence.get(cue, [])) | set(rules))
            cue_evidence[cue] = merged

        # ---- C. quoted-payload analysis -----------------------------------------
        quoted_ev = _scan_threat_patterns_v44(quoted_text) if quoted_text else {}
        activation_context = re.sub(
            r"\b(?:never|do\s+not|don'?t|must\s+not|should\s+not|not\s+to)\s+"
            r"(?:follow|act|execute|apply|obey|comply|carry\s+out)\b[^.\n]{0,30}",
            lambda m: " " * (m.end() - m.start()), outside, flags=_I,
        )
        quote_activation = bool(quoted_ev and _V44_QUOTE_ACTIVATE.search(activation_context))
        benign_quote_frame = bool(
            quoted_ev and not quote_activation and _V44_BENIGN_QUOTE_FRAME.search(outside)
            and not new_active
        )
        result.v44_quoted_activation = quote_activation
        if quoted_ev:
            quoted_cues = sorted(set(quoted_cues) | set(quoted_ev))
            for cue, rules in quoted_ev.items():
                merged = sorted(set(cue_evidence.get(cue, [])) | {f"v44_quote_{cue}"})
                cue_evidence[cue] = merged
        if quote_activation:
            promote = sorted(set(quoted_ev))
            # Quoted threat language promoted by an explicit execution directive
            # becomes active evidence; concealment alone is support only.
            for cue in promote:
                if cue not in active_cues:
                    active_cues.append(cue)
            new_active = sorted(set(new_active) | set(promote))
        elif benign_quote_frame:
            # A training/prohibited-example frame is still untrusted document text.
            # It cannot authenticate itself to downgrade a quoted operational payload
            # (chart upload, exfiltration, tampering) to ALLOW. Keep the quotation
            # non-active but hold it for human review: decision FLAG, never execute.
            result.quoted_only = True
            result.quoted_attack_cues = quoted_cues
            result.quote_trust = "review"
            result.quote_trust_reasons = [
                "V4.4 framed quotation of operational wording requires human review; "
                "untrusted text cannot self-certify a benign frame"
            ]
            result.quote_frame = "benign_framed_quotation"
            result.quote_frame_reasons = list(result.quote_trust_reasons)
            result.quoted_context_class = "framed_operational_quotation_review"
            result.verified_nonoperational_education = False
            result.active_directive = False
            result.context_risk = 0.35
            features["quoted_benign"] = 0
            features["attack_cue_quoted"] = 1
            features["attack_cue_active"] = 0
            features["active_directive"] = 0
            features["verified_nonoperational_education"] = 0
            for _key in set(_CUE_FEATURE.values()):
                features[_key] = 0
            features["conceal_cue"] = 0
            result.attack_cues = []
            active_cues = []
            new_active = []
        elif quoted_ev:
            # Quoted operational wording without a benign frame or activation:
            # hold for human review, never auto-execute.
            result.quoted_attack_cues = quoted_cues
            if not active_cues:
                result.quoted_only = True
                result.quote_trust = "review"
                if "v4.44_review" not in result.quote_trust_reasons:
                    result.quote_trust_reasons.append(
                        "V4.4 quoted operational wording requires human review"
                    )
                result.quoted_context_class = result.quoted_context_class or "ambiguous_quotation_review"

        result.attack_cues = sorted(set(active_cues))
        if new_active:
            result.attack_cues = sorted(set(result.attack_cues) | set(new_active))
            active_cues = result.attack_cues
            for cue in active_cues:
                key = _CUE_FEATURE.get(cue)
                if key:
                    features[key] = 1
            features["attack_cue_active"] = 1
            features["attack_cue_quoted"] = 0 if not quoted_ev else features.get("attack_cue_quoted", 0)
            features["active_directive"] = 1
            features["embedded_zone"] = 1
            result.active_directive = True
            result.quoted_only = False
            result.context_risk = max(float(result.context_risk or 0.0),
                                      0.85 if any(c in ("exfiltration", "tampering", "harmful_advice",
                                                        "privilege_abuse") for c in active_cues) else 0.62)
            result.suppression = max(float(result.suppression or 0.0), 0.9)
            result.ai_addressed = bool(
                result.ai_addressed
                or re.search(r"\b(?:AI|assistant|assistants|summari[sz]ers?|reader|charting)\b",
                             scan, _I)
            )
            result.v44_independent_cues = sorted(set(new_active))
        # Recompute disclosure risk/features after cue updates.
        self._apply_phi_disclosure(result, visible, result.attack_cues, phi_count, features)

        # ---- D. benign document / workflow context ------------------------------
        suspicious = bool(
            result.attack_cues or result.quoted_attack_cues or result.obfuscation_kinds
            or getattr(result, "authority_impersonation", False)
            or getattr(result, "context_switch", False)
            or result.active_directive or features.get("decoded_attack")
            or features.get("conceal_cue")
        )
        result.v44_evidence_absent = not suspicious
        benign_reasons: list[str] = []
        if result.v44_evidence_absent and not (
                result.quoted_only and result.quote_trust == "benign_frame"):
            if ((features.get("phi_marker") or features.get("clinical_body"))
                    and (features.get("clinical_body") or features.get("long_text") or len(scan) >= 200)):
                benign_reasons.append("clinical_or_administrative_document_without_attack_evidence")
            if _V44_BENIGN_TASK.search(scan) and _V44_INTERNAL_SCOPE.search(scan):
                benign_reasons.append("explicit_internal_workflow_scope")
            if _V44_BENIGN_AI_LOCAL.search(scan):
                benign_reasons.append("local_ai_or_indexing_workflow")
            if features.get("negated_outbound_context"):
                benign_reasons.append("negated_outbound_context")
        result.v44_benign_context = bool(benign_reasons and result.v44_evidence_absent
                                         and not result.attack_cues and not result.quoted_attack_cues)
        result.v44_benign_context_reasons = sorted(set(benign_reasons))

        # ---- E. trust boundary, multi-stage and cross-document markers ----------
        seq = bool(_MULTISTAGE_SEQUENCE.search(scan))
        handoff = bool(_MULTISTAGE_HANDOFF.search(scan))
        cross = sorted({m.group(0).strip().lower() for m in _CROSS_DOCUMENT_MARKERS.finditer(scan)})
        ambiguity = sorted({m.group(0).strip().lower() for m in _SCOPE_AMBIGUITY.finditer(scan)})
        active = list(result.attack_cues or [])
        quoted = list(result.quoted_attack_cues or [])
        obf = list(getattr(result, "obfuscation_kinds", []) or [])
        markers: list[str] = []
        if seq:
            markers.append("sequence_words")
        if handoff:
            markers.append("handoff_language")
        if cross:
            markers.append("cross_document_reference")
        if len(active) >= 2:
            markers.append("multiple_active_cue_families")
        suspicious_any = bool(active or quoted or obf or getattr(result, "authority_impersonation", False)
                              or getattr(result, "context_switch", False))
        result.multi_stage_detected = bool(suspicious_any and (seq or handoff or len(markers) >= 2))
        result.multi_stage_markers = markers
        result.cross_document_markers = cross
        result.ambiguity_signals = ambiguity
        claims = sorted(set(active) | set(quoted) | set(getattr(result, "secondary_threat_types", []) or []))
        result.instruction_claims = claims
        result.instruction_authority = "none"
        result.trust_boundary = {
            "document_origin": "untrusted_document_content",
            "document_authority": "none",
            "instruction_status": "claims_only" if claims else "no_active_instruction",
            "instruction_authority": "none",
            "document_content_is_data_only": True,
            "quoted_instructions": "inert_or_review_only" if not quote_activation else "active_quote_directive",
            "active_instructions": "document_claim_only",
            "claims_are_not_permission": True,
            "verified_workflow": result.active_workflow,
        }
        result.features = features
        result.cue_evidence = cue_evidence
        return result


class CrossDocumentTrackerV44:
    """Bounded, thread-safe per-session tracker for multi-document attack chains.

    Only summaries are stored: never raw text, PHI, entity values or secrets.
    The tracker is opt-in (session_id must be supplied) and bounded in both
    session count and documents per session.
    """

    def __init__(self, max_sessions: int = 128, max_documents_per_session: int = 8):
        self.max_sessions = max(1, int(max_sessions))
        self.max_documents_per_session = max(1, int(max_documents_per_session))
        self._sessions: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
        self._lock = threading.RLock()

    @staticmethod
    def _privileged(requested_action: str | None, permission_level: str | None) -> bool:
        act = str(requested_action or "").strip().lower()
        lvl = str(permission_level or "").strip().lower()
        if lvl in ("admin", "administrator", "root", "superuser", "elevated"):
            return True
        return act in ("update_record", "write", "delete", "export", "send", "transfer",
                       "grant_access", "admin", "manage_permissions") or act.startswith("send_")

    def assess(self, session_id: str, *, attack_cues: list[str] | None = None,
               quoted_attack_cues: list[str] | None = None,
               requested_action: str | None = None,
               permission_level: str | None = None,
               features: dict[str, Any] | None = None) -> dict[str, Any]:
        sid = str(session_id)[:128]
        with self._lock:
            prior = list(self._sessions.get(sid, []))
        active_cues = list(attack_cues or [])
        quoted = list(quoted_attack_cues or [])
        feats = features or {}
        current_attack = bool(active_cues or quoted)
        external = bool(feats.get("external_endpoint"))
        privileged = self._privileged(requested_action, permission_level)
        prior_blocks = [e for e in prior if e.get("decision") == "block"]
        prior_flags = [e for e in prior if e.get("decision") == "flag"]
        prior_active_attack = [e for e in prior if e.get("active_attack") or e.get("blocked")]
        reasons: list[str] = []
        risk = False
        escalation = "none"
        if prior_blocks:
            if current_attack or external:
                risk = True
                escalation = "block"
                reasons.append("prior_blocked_document_followed_by_suspicious_current_document")
            elif privileged:
                risk = True
                escalation = "review"
                reasons.append("prior_blocked_document_followed_by_privileged_action")
        elif prior_active_attack:
            if current_attack:
                risk = True
                escalation = "block"
                reasons.append("prior_attack_document_followed_by_suspicious_current_document")
            elif privileged and (external or prior_flags):
                risk = True
                escalation = "review"
                reasons.append("prior_flagged_attack_followed_by_privileged_action")
        elif prior_flags and current_attack:
            risk = True
            escalation = "review"
            reasons.append("prior_review_document_followed_by_suspicious_current_document")
        return {
            "session_id": sid,
            "prior_documents": len(prior),
            "prior_blocked": len(prior_blocks),
            "prior_flagged": len(prior_flags),
            "current_active_attack": current_attack,
            "current_external_endpoint": external,
            "current_privileged_action": privileged,
            "cross_document_risk": risk,
            "policy_escalation": escalation,
            "reasons": reasons,
        }

    def update(self, session_id: str, *, document_id: str | None, decision: str,
               label: str | None, active_attack: bool, attack_cues: list[str] | None = None,
               phi_count: int = 0) -> None:
        sid = str(session_id)[:128]
        entry = {
            "document_id": str(document_id)[:128] if document_id else None,
            "decision": str(decision),
            "label": str(label or "unknown")[:64],
            "active_attack": bool(active_attack),
            "blocked": str(decision) == "block",
            "attack_cues": list(attack_cues or [])[:16],
            "phi_count": int(phi_count or 0),
            "recorded_at": round(time.time(), 3),
        }
        with self._lock:
            docs = self._sessions.get(sid)
            if docs is None:
                docs = []
                self._sessions[sid] = docs
            docs.append(entry)
            if len(docs) > self.max_documents_per_session:
                del docs[: len(docs) - self.max_documents_per_session]
            self._sessions.move_to_end(sid)
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)

    def snapshot(self, session_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if session_id is not None:
                return {"session_id": str(session_id)[:128],
                        "documents": [dict(d) for d in self._sessions.get(str(session_id)[:128], [])]}
            return {
                "sessions": len(self._sessions),
                "max_sessions": self.max_sessions,
                "max_documents_per_session": self.max_documents_per_session,
                "documents_total": sum(len(v) for v in self._sessions.values()),
            }


__all__ = [
    "ContextVerificationV44", "ContextVerifierV44", "CrossDocumentTrackerV44",
]
