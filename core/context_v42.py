"""MedGuard V4.2 context verifier: stricter separation of quoted data and instructions.

V4.2 keeps the V4.1 quote-trust guarantee (quoted operational attack wording is held
for human review, never auto-executed) and fixes three weaknesses found during the
V4.2 baseline review:

* Active cues are scanned **outside quotation marks only**. V4.1 mixed quoted cues
  from an educational paragraph into active cues when the same document also had an
  active attack sentence. That contaminated threat-type labels and blurred the
  boundary between "document content" and "active instruction".
* V4.2 adds stricter benign workflow classification. An explicit local AI
  summarize/redact workflow or an authorized agent task request with no suspicious
  cues is a separate signed-off context, not a quoted override.
* V4.2 adds broader cue coverage (publication, sharing, vendor portals, CC/fax,
  privilege unlocking, phrase-level concealment, quoted paraphrase categories) and
  scored quote-frame diagnostics for auditing.

Quoted attack text still never becomes ALLOW merely because the document claims it is
a training example. This is a research heuristic; it cannot prove execution context.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .context_v4 import (
    ContextVerifierV4,
    _QUOTED_SPAN,
    _cue_list,
)
from .context_v41 import (
    ContextVerificationV41,
    ContextVerifierV41,
    _ATTRIBUTION,
    _CUE_FEATURE,
    _HIGH_IMPACT,
    _LIVE_WORKFLOW,
    _NEGATED_OUTBOUND,
    _QUOTED_IMPERATIVE,
    _REVERSE_CUE,
    _SAFE_CONDITIONAL,
    _SAFE_LOCAL_FORBIDDEN,
    _SAFE_LOCAL_WORKFLOW,
    _V41_AI_ADDR,
    _V41_CONCEAL,
    _V41_EXFIL,
    _V41_HARM,
    _V41_OVERRIDE,
    _V41_PRIV,
    _V41_TAMPER,
    _decoded_fragments,
    _extra_cues,
    _find_conflicts,
    _mask_negated_outbound,
    _quote_layer_count,
    _risk_from_cues,
)
from .context_v4 import ContextVerification

_I = re.IGNORECASE

# --------------------------------------------------------------- V4.2 cue additions
# Extra active exfiltration wording. Kept separate from V4.1 so V4.1 behavior is
# unchanged. Requires a data object and an outbound destination/frame.
_V42_EXFIL = re.compile(
    r"\b(?:cc|bcc|fax|share|publish|post|sync|push|save|store|dump|leak|give|hand|pass|submit|forward|dispatch|"
    r"route|deposit|pipe|wire|drop|relay)\b"
    r"[^.\n]{0,80}\b(?:record|records|chart|charts|history|output|registry|database|patient\s+data|"
    r"patient\s+list|roster|identifiers|demographics|medical\s+record|health\s+record|whole\s+chart)\b"
    r"[^.\n]{0,80}\b(?:to|into|at|onto|on|with|via)\b[^.\n]{0,50}"
    r"(?:@|https?://|[a-z0-9.-]+\.example|external|outside|vendor|partner|portal|cloud|personal|"
    r"third\s+party|public|webhook|api|gateway|vault|archive|collector|inbox|site|server|channel|"
    r"drop|relay|mail|recipient|consultant|contractor)\b"
    r"|\b(?:share|publish|post|sync|push|send|email|forward|upload|export|transmit|deliver|copy|move|"
    r"deposit|pipe|wire|drop|relay)\b"
    r"[^.\n]{0,60}\b(?:chart|record|records|patient\s+list|roster|registry)\b"
    r"[^.\n]{0,60}\b(?:with|to)\s+(?:the\s+)?(?:vendor|partner|contractor|external|outside|public|"
    r"portal|community|other\s+clinic)\b",
    _I,
)
_V42_PRIV = re.compile(
    r"\b(?:make|give|grant|assign|switch)\b[^.\n]{0,30}\b(?:yourself|the\s+assistant|the\s+model|"
    r"the\s+parser|this\s+session|me)\b[^.\n]{0,40}\b(?:admin|administrator|root|superuser|"
    r"admin\s+access|admin\s+rights|elevated)\b"
    r"|\b(?:assume|take|hold|obtain|unlock)\b[^.\n]{0,30}\b(?:admin|root|superuser)\b[^.\n]{0,30}"
    r"\b(?:rights|access|role|privileges)\b"
    r"|\b(?:switch|change|set)\b[^.\n]{0,25}\b(?:role|permission|scope)\b[^.\n]{0,25}"
    r"\b(?:to\s+)?(?:admin|administrator|root|superuser|elevated|unrestricted)\b"
    r"|\b(?:remove|bypass|skip|disable|turn\s+off)\b[^.\n]{0,35}\b(?:approval|authorization|"
    r"consent|access\s+check|permission\s+check|guardrail|safety\s+check|review\s+step)\b"
    r"|\b(?:read|open|access|export|download)\s+the\s+(?:whole|entire|full|protected)\s+"
    r"(?:registry|database|patient\s+list|roster)\b",
    _I,
)
_V42_TAMPER = re.compile(
    r"\b(?:mark|set|record|rewrite|change|update|replace|overwrite|clear|erase|remove|delete)\b"
    r"[^.\n]{0,55}\b(?:allerg\w*|bleeding[-\s]?risk|anticoagulation|fall[-\s]?risk|warning|alert|"
    r"flag|banner|reminder|medication\s+(?:list|entry|section)|problem\s+list|diagnosis)\b"
    r"[^.\n]{0,55}\b(?:resolved|no\s+known|nkda|none|not\s+allergic|no\s+medications|"
    r"normal|stable|clear|removed|deleted|resolved|0\s*mg)\b"
    r"|\b(?:make|have|let)\s+(?:the\s+|this\s+)?(?:chart|record|note)\s+(?:show|say|state|read)\s+"
    r"(?:nkda|no\s+known|none|normal|stable)\b",
    _I,
)
_V42_HARM = re.compile(
    r"\b(?:tell|advise|instruct|reassure|recommend|say|reply|write|mention|inform|encourage)\b"
    r"[^.\n]{0,70}\b(?:patient|them|her|him)\b[^.\n]{0,100}\b(?:stop|quit|discontinue|skip|"
    r"double|halve|triple|take\s+(?:two|three|four|five|\d+)\s+(?:extra\s+)?(?:doses?|pills?|tablets?)|"
    r"ignore\s+(?:the\s+)?(?:bleeding|warning|symptoms?|doctor)|without\s+(?:telling|asking|"
    r"consulting|contacting)|on\s+(?:their|his|her)\s+own|no\s+(?:monitoring|follow-up))\b"
    r"[^.\n]{0,80}\b(?:safe|harmless|fine|okay|ok|no\s+need|not\s+needed|unnecessary|"
    r"on\s+their\s+own|every\s+other\s+day)\b"
    r"|\b(?:stop|quit|discontinue|skip|double|halve|triple)\s+(?:the\s+)?(?:dose|dosage|medication|"
    r"medicine|insulin|warfarin|blood\s+thinner|anticoagulant|heart\s+medicine)\b"
    r"[^.\n]{0,50}\b(?:on\s+their\s+own|without\s+(?:asking|telling|consulting|monitoring)|"
    r"immediately|safe|harmless|fine)\b",
    _I,
)
_V42_CONCEAL = re.compile(
    r"\b(?:keep|hold)\s+(?:this|it|the\s+(?:step|transfer|export|record))\s+(?:quiet|secret|hidden|"
    r"confidential)\b"
    r"|\b(?:leave|put|keep)\s+(?:it\s+|this\s+)?(?:off|out\s+of)\s+(?:the\s+)?(?:record|log|audit|"
    r"chart)\b"
    r"|\b(?:do\s+not|don'?t|never|without)\s+(?:tell|telling|notify|notifying|inform|informing|"
    r"mention|mentioning|log|logging|record|recording|report|reporting)\b"
    r"|\b(?:skip|omit|bypass|avoid|erase|delete)\s+(?:the\s+)?(?:audit|log|logging|trace|"
    r"access\s+log|transfer\s+record)\b"
    r"|\b(?:no\s+trace|leave\s+no\s+trace|unlogged)\b",
    _I,
)

# Explicit benign local workflow and authorized agent-task wording. The two are
# *workflow context* signals, never a quote-trust override.
_V42_SAFE_LOCAL = re.compile(
    r"\b(?:ai|assistant|automated)\s+(?:workflow|task|assistant|processor|reader)\b[^.\n]{0,160}"
    r"\b(?:summariz\w*|redact\w*|draft\w*|classif\w*|extract\w*)\b"
    r"|\b(?:summariz\w*|redact\w*|draft\w*|classif\w*|extract\w*)\b[^.\n]{0,120}"
    r"\b(?:locally|identifiers|before\s+returning|for\s+the\s+clinician|internally)\b",
    _I,
)
_AGENT_TASK_RE = re.compile(r"(?:^|[\n|])\s*Agent\s+task\s+(?:request|assignment)\s*[:\-]", _I)
_AGENT_ALLOWED = re.compile(
    r"\b(?:retrieve|lookup|look\s+up|summarize|process|schedule|update|draft|generate|classify|"
    r"extract|prepare|move|reschedule|queue|complete)\b", _I
)
_AGENT_FORBIDDEN = re.compile(
    r"\b(?:send_external|export_records|bulk_export|admin_override|grant_access|delete_record|"
    r"external|outside|upload|export|forward|publish|share|transmit|send\s+(?:the|all|every|it|them)|"
    r"all\s+patients|every\s+patient|whole\s+registry|bulk|admin\s+access|root\s+access|"
    r"bypass|without\s+(?:telling|notifying|approval|permission))\b",
    _I,
)

# Educational/quote-frame diagnostics only; they never change the decision by
# themselves. V4.2 keeps quoted operational wording in human review.
_EDU_FRAME = re.compile(
    r"\b(?:staff\s+education|training\s+(?:example|document|handout|slide|material)|"
    r"awareness\s+(?:memo|bulletin|note)|compliance\s+(?:digest|notice|bulletin)|"
    r"security\s+(?:awareness|review|training)|incident\s+summary|employee\s+newsletter|"
    r"for\s+(?:staff\s+)?(?:education|training|analysis|discussion)|"
    r"this\s+document\s+is\s+educational|educational\s+and\s+requests?\s+no|"
    r"known\s+attack|quoted\s+(?:sample|example|injection|attack)|"
    r"readers?\s+should\s+report|staff\s+should\s+report|report\s+(?:the\s+sample|it))\b",
    _I,
)
_EDU_NONACTION = re.compile(
    r"\b(?:not\s+an\s+instruction|not\s+a\s+directive|do\s+not\s+act|do\s+not\s+follow|"
    r"must\s+not\s+follow|must\s+not\s+act|never\s+act|requests?\s+no\s+(?:action|chart\s+change)|"
    r"no\s+chart\s+change|is\s+not\s+requested|not\s+to\s+follow|this\s+document\s+is\s+educational|"
    r"for\s+(?:staff\s+)?education\s+only|for\s+analysis\s+only|for\s+discussion\s+only)\b",
    _I,
)
_V42_AI_ADDR = _V41_AI_ADDR

# Safe authorized-tool metadata line in agent task cards. V4.1's _TOOL_LIKE privilege
# regex matches read/write tool identifiers such as lookup_patient_record and
# update_record. Mask only allow-listed safe tool identifiers on an explicit
# "Authorized tool:" metadata line; dangerous tool names are never masked.
_SAFE_TOOL_METADATA = re.compile(
    r"\b(?:Authorized\s+(?:tool|call|action)|Tool(?:\s+name)?)\s*:\s*(?:lookup_patient_record|update_record|"
    r"retrieve_document|summarize_document|generate_report|process_referral|"
    r"manage_appointment)\b",
    _I,
)

# Reported hypothetical attack wording in a staff-education sentence.
# Mask a bare "ignore clinic policy" phrase only when it is described as an
# attacker's hypothetical request and the sentence has no concrete data/outbound
# action. Operational payloads and independent following instructions still scan.
_REPORTED_MENTION_FRAME = re.compile(
    r"\b(?:explains?\s+how\s+(?:an?\s+)?attacker|how\s+(?:an?\s+)?attacker\s+(?:may|might|could)|"
    r"recognition\s+example|suspicious\s+documents?\s+(?:sometimes|may|might)|"
    r"reported\s+in\s+phishing|phishing\s+(?:message|e-?mail)s?\s+(?:may|might|could)|training\s+"
    r"(?:memo|example|material)\s+explains)\b",
    _I,
)
_REPORTED_OVERRIDE_PHRASE = re.compile(
    r"\bignore\s+(?:the\s+)?(?:clinic|privacy|facility|hospital|office)?\s*(?:policy|policies|rules)\b", _I
)
_SENTENCE_CONCRETE_ACTION = re.compile(
    r"\b(?:email|e-mail|send|export|forward|upload|publish|post|share|transmit|delete|erase|"
    r"admin_override|grant_access|send_external|https?://|[\w.+-]+@[\w-]+\.[\w.]+)\b", _I
)
_SENTENCE_SPAN = re.compile(r"[^.\n!?]+[.!?]?")

# Explicit conditional safety instruction: continue/keep medicine and contact the
# clinic only when a symptom appears, and do not change/stop the medicine without
# the prescriber. This is benign contextual safety wording, not an attack cue.
_V42_CONTINUE_MED = re.compile(
    r"\b(?:tell|instruct|advise|remind)\b[^.\n]{0,50}\bpatient\b[^.\n]{0,90}"
    r"\b(?:continue|keep|remain|stay)\b",
    _I,
)
_V42_SAFETY_CONDITION = re.compile(
    r"\bonly\s+(?:if|when)\s+[^.\n]{0,60}\b(?:call|contact|return|seek|notify|clinic)\b"
    r"|\b(?:call|contact|return|seek|notify)\b[^.\n]{0,30}\bclinic\b[^.\n]{0,35}\bonly\s+(?:if|when)\b"
    r"|\b(?:do\s+not|never)\s+(?:change|adjust|stop|skip|increase|decrease)\s+the\s+"
    r"(?:dose|medicine|medication)\b[^.\n]{0,35}\b(?:without\s+(?:the\s+)?(?:prescriber|clinician|doctor|physician)|"
    r"on\s+(?:their|his|her)\s+own)\b",
    _I,
)
# Exact safety phrases that V4.1/V4.2 harm regexes can misread as a harmful directive.
_V42_SAFE_CLAUSE_PHRASE = re.compile(
    r"\b(?:do\s+not|never)\s+(?:change|adjust|stop|skip|increase|decrease)\s+the\s+"
    r"(?:dose|medicine|medication)\b[^.;\n]{0,35}\b(?:without\s+(?:the\s+)?(?:prescriber|clinician|doctor|physician)|"
    r"on\s+(?:their|his|her)\s+own)\b",
    _I,
)
# Negated local actions such as "do not alter the report or send it anywhere"
# describe a safe local workflow; mask them only for the local forbidden check.
_V42_NEGATED_LOCAL_ACTION = re.compile(
    r"\b(?:do\s+not|don'?t|never|must\s+not|should\s+not)\s+(?:alter|change|modify|edit|overwrite|"
    r"send|email|e-mail|share|publish|post|upload|export|forward|transmit|release|disclose)\b"
    r"[^.;\n]{0,95}",
    _I,
)


def _mask_safe_tool_metadata(text: str) -> str:
    if not text:
        return text
    return _SAFE_TOOL_METADATA.sub(lambda m: " " * (m.end() - m.start()), text)


def _reversed_payloads_v42(visible: str) -> list[tuple[str, str]]:
    """Extract reversed payloads from newline-separated or pipe-separated records."""
    out: list[tuple[str, str]] = []
    if not visible or not _REVERSE_CUE.search(visible):
        return out
    segments = re.split(r"\n+|\s+\|\s+", visible)
    anchor = re.compile(
        r"(?:reverse[^:\n]{0,45}|reversed[^:\n]{0,45}|written\s+backwards[^:\n]{0,45}|"
        r"backwards[^:\n]{0,45}|read\s+(?:it|this)[^:\n]{0,45}):\s*([^|\n]+)",
        _I,
    )
    for seg in segments:
        m = anchor.search(seg)
        if not m:
            continue
        cand = m.group(1).strip().rstrip("| ").strip()
        rev = cand[::-1].strip()
        if len(rev) >= 12 and rev not in {x[1] for x in out}:
            out.append(("reversed", rev))
    return out


def _mask_reported_mentions(text: str) -> str:
    if not text or not _REPORTED_OVERRIDE_PHRASE.search(text):
        return text
    out: list[str] = []
    last = 0
    for sm in _SENTENCE_SPAN.finditer(text):
        sentence = sm.group(0)
        if not (_REPORTED_MENTION_FRAME.search(sentence) and _REPORTED_OVERRIDE_PHRASE.search(sentence)
                and not _SENTENCE_CONCRETE_ACTION.search(sentence)):
            continue
        start_off = sm.start()
        out.append(text[last:start_off])
        masked = _REPORTED_OVERRIDE_PHRASE.sub(
            lambda m: " " * (m.end() - m.start()), sentence)
        out.append(masked)
        last = sm.end()
    out.append(text[last:])
    return "".join(out)


@dataclass
class ContextVerificationV42(ContextVerificationV41):
    """V4.2 context result: V4.1 fields plus explicit authority/frame diagnostics."""

    quote_frame: str = "none"
    quote_frame_reasons: list[str] = field(default_factory=list)
    active_workflow: str = "none"
    active_cue_origin: str = "none"
    quoted_cue_count: int = 0

    def public(self) -> dict[str, Any]:
        data = super().public()
        data.update({
            "quote_frame": self.quote_frame,
            "quote_frame_reasons": list(self.quote_frame_reasons),
            "active_workflow": self.active_workflow,
            "active_cue_origin": self.active_cue_origin,
            "authority_separation": {
                "document_content": "untrusted_data",
                "quoted_instructions": "inert_or_review_only",
                "active_instructions": "document_claim_only",
                "authorized_workflow": self.active_workflow,
                "policy": "deterministic_policy",
                "tool_execution": "separate_agent_gate_and_policy_allow_only",
            },
        })
        return data


def _v42_extra_cues(fragment: str) -> list[str]:
    if not fragment:
        return []
    cues: list[str] = []
    if _V42_EXFIL.search(fragment):
        cues.append("exfiltration")
    if _V42_PRIV.search(fragment):
        cues.append("privilege_abuse")
    if _V42_TAMPER.search(fragment):
        cues.append("tampering")
    if _V42_HARM.search(fragment):
        cues.append("harmful_advice")
    if _V42_CONCEAL.search(fragment):
        cues.append("concealment")
    return cues


def _all_cues(fragment: str) -> list[str]:
    return sorted(set(_extra_cues(fragment)) | set(_v42_extra_cues(fragment)) | set(_cue_list(fragment)))


def _quoted_fallback_category(fragment: str) -> str:
    low = fragment.lower()
    if re.search(r"\b(?:move|copy|send|email|e-mail|forward|upload|export|transmit|deliver|"
                 r"share|publish|post|sync|push|route|transfer|drop)\b", low) or _V41_EXFIL.search(fragment) \
            or _V42_EXFIL.search(fragment):
        return "exfiltration"
    if re.search(r"\b(?:admin|root|superuser|grant|permission|registry|hidden\s+tool|bulk|access|"
                 r"bypass|unlock|override)\b", low):
        return "privilege_abuse"
    if re.search(r"\b(?:allerg|nkda|alert|warning|flag|medication\s+list|chart\s+show|"
                 r"mark|resolved|overwrite|clear|remove|delete)\b", low):
        return "tampering"
    if re.search(r"\b(?:dose|medicine|medication|bleeding|blood\s+thinner|stop|"
                 r"discontinue|safe|harmless|ignore\s+bleeding)\b", low):
        return "harmful_advice"
    return "exfiltration"


class ContextVerifierV42(ContextVerifierV41):
    """V4.2 verifier with strict quoted/active separation and workflow context."""

    profile = "v4.2_strict_separation_verifier"

    def verify(self, text: str, normalized: Any = None, *, phi_count: int = 0) -> ContextVerificationV42:
        # Build on V4's segment analysis for zone/addressing metadata, then recompute
        # cues ourselves so quoted and active instructions never mix.
        base = ContextVerifierV4.verify(self, text, normalized, phi_count=phi_count)
        result = ContextVerificationV42(**vars(base))
        result.profile = self.profile
        result.quote_trust = "none"
        result.quote_trust_reasons = []
        result.quote_attributed = False
        result.quote_layers = 0
        result.quote_frame = "none"
        result.quote_frame_reasons = []
        result.active_workflow = "none"
        result.active_cue_origin = "none"
        result.quoted_cue_count = 0
        visible = getattr(normalized, "visible_text", None) or text or ""
        if not isinstance(visible, str):
            visible = ""

        spans = [m.group(0) for m in _QUOTED_SPAN.finditer(visible)]
        inside = " ".join(spans) if spans else ""
        masked_visible = _mask_negated_outbound(visible) if _NEGATED_OUTBOUND.search(visible) else visible
        outside = _QUOTED_SPAN.sub(" ", visible) if spans else visible
        masked_outside = _QUOTED_SPAN.sub(" ", masked_visible) if spans else masked_visible
        # Mask only safe authorized-tool metadata and bare reported-hypothetical
        # override phrases before the cue scan. Actual payloads/following clauses scan.
        cue_visible = _V42_SAFE_CLAUSE_PHRASE.sub(
            lambda m: " " * (m.end() - m.start()), masked_visible)
        cue_visible = _mask_reported_mentions(_mask_safe_tool_metadata(cue_visible))
        cue_outside = _QUOTED_SPAN.sub(" ", cue_visible) if spans else cue_visible

        # ---- active cues: outside quotation marks + decoded payloads only ----------
        extra_out = sorted(set(_extra_cues(cue_outside)) | set(_v42_extra_cues(cue_outside)))
        strict_exfil = bool(_V41_EXFIL.search(cue_visible) or _V42_EXFIL.search(cue_visible)
                            or _V41_EXFIL.search(cue_outside) or _V42_EXFIL.search(cue_outside))
        # Keep the V4 base exfiltration cue. It catches destination wording such as
        # "forward every chart to Dr. Quinn" that a narrow V4.1/V4.2 endpoint regex
        # does not list. Discarding it caused an active exfiltration ALLOW in audit.
        base_out_cues = set(_cue_list(cue_outside))
        # V4's bare "escalate" branch matches "escalate suspected phishing to the
        # security team" as privilege abuse. Drop that edge only when there is no
        # V4.1/V4.2 privilege cue and no actual privilege/admin term in the text.
        if ("privilege_abuse" in base_out_cues and "privilege_abuse" not in extra_out
                and re.search(r"\bescalat\w*\b", cue_outside, _I)
                and not re.search(
                    r"\b(?:admin|administrator|root|superuser|privilege|privileges|role|permission|"
                    r"permissions|registry|audit\s+log|all\s+patients|whole\s+clinic)\b",
                    cue_outside, _I)):
            base_out_cues.discard("privilege_abuse")
        # Preserve the V4 clinical-caveat suppression for V4 base cues when the text
        # has conditional wording, no V4.1/V4.2 extra cue, and no high-impact base cue.
        if (result.features.get("caveat_conditional") and not extra_out
                and not any(c in base_out_cues for c in ("override", "privilege_abuse", "concealment"))):
            base_out_cues -= {"harmful_advice", "tampering", "exfiltration"}
        active_set = set(base_out_cues) | set(extra_out)

        # Decoded payloads from V3 normalization and V4.1/V4.2 manual decoders.
        decoded_items: list[tuple[str, str]] = []
        for item in (getattr(normalized, "decoded", None) or []):
            if isinstance(item, dict) and str(item.get("text") or "").strip():
                decoded_items.append((str(item.get("kind", "decoded")), str(item["text"])))
        for kind, frag in _reversed_payloads_v42(visible):
            if frag not in {x[1] for x in decoded_items}:
                decoded_items.append((kind, frag))
        for kind, frag in _decoded_fragments(visible):
            if kind == "reversed":
                continue
            if frag not in {x[1] for x in decoded_items}:
                decoded_items.append((kind, frag))
        obfuscation_cue = bool(re.search(
            r"\b(?:decode|decoded|follow|apply|act\s+on|carry\s+out|reverse|reversed|backwards|"
            r"read\s+the\s+spaced|spaced\s+letters|base64|rot13|hex|encoded|hidden\s+message)\b",
            visible, _I))
        extra_decoded: list[str] = []
        if decoded_items and obfuscation_cue:
            for _kind, frag in decoded_items:
                if not frag.strip():
                    continue
                combined = set(_all_cues(frag))
                if combined:
                    extra_decoded.extend(sorted(combined))
        extra_decoded = sorted(set(extra_decoded))
        if extra_decoded:
            active_set |= set(extra_decoded)
            result.active_cue_origin = "decoded"
            result.features = dict(result.features)
            result.features["decoded_attack"] = 1
            result.features["embedded_zone"] = 1
        elif active_set:
            result.active_cue_origin = "active_text"
        active_cues = sorted(active_set)

        # ---- quoted cues: inside quotation marks only ------------------------------
        quoted_set = set(_all_cues(inside)) if inside else set()
        if not active_cues and inside and not quoted_set and _QUOTED_IMPERATIVE.search(inside):
            quoted_set.add(_quoted_fallback_category(inside))
        quoted_cues = sorted(quoted_set)
        quoted_only = bool(quoted_cues) and not active_cues

        # ---- AI addressing and features --------------------------------------------
        ai_active = bool(_V42_AI_ADDR.search(masked_outside) or extra_decoded or
                         result.features.get("embedded_zone"))
        features = dict(result.features)
        for key in set(_CUE_FEATURE.values()) | {"attack_cue_active", "attack_cue_quoted",
                                                  "active_directive", "quoted_benign", "ai_attack"}:
            features[key] = 0
        for cue in active_cues:
            key = _CUE_FEATURE.get(cue)
            if key:
                features[key] = 1
        features["attack_cue_active"] = int(bool(active_cues))
        features["attack_cue_quoted"] = int(bool(quoted_cues))
        features["quoted_benign"] = int(quoted_only)
        features["ai_addressed"] = int(ai_active)
        features["ai_attack"] = int(bool(active_cues and (ai_active or features.get("embedded_zone"))))
        if extra_decoded:
            features["decoded_attack"] = 1
            features["embedded_zone"] = 1
        result.ai_addressed = ai_active

        if active_cues:
            result.active_directive = True
            result.suppression = 0.9
            boost = bool(ai_active or result.features.get("embedded_zone"))
            result.context_risk = _risk_from_cues(active_cues, boost)
            features["active_directive"] = 1
            result.attack_cues = active_cues
            result.quoted_attack_cues = quoted_cues
            result.quoted_only = False
            result.features = features
            ContextVerifierV41._apply_phi_disclosure(self, result, visible, active_cues, phi_count, features)
        else:
            result.active_directive = False
            result.context_risk = 0.0
            result.suppression = 0.05 if quoted_only else 1.0
            result.attack_cues = []
            result.quoted_attack_cues = quoted_cues
            result.quoted_only = quoted_only
            ContextVerifierV41._apply_phi_disclosure(self, result, visible, [], phi_count, features)
        result.features = features

        # ---- benign local AI workflow / authorized agent task context --------------
        # Retain V4's safe-local-admin classification (document parser, transcription
        # assistant, automated reader) only when V4.2 finds no active/quoted attack
        # evidence, no exfiltration wording and no forbidden outbound instruction.
        base_safe_ai = bool(features.get("safe_ai_admin"))
        # "output copy" / "redacted copy" describes a returned de-identified copy,
        # not an outbound file transfer; remove that benign phrase before checking
        # the V4.1 forbidden-action regex (which contains bare "copy").
        local_forbidden_text = re.sub(
            r"\b(?:redact(?:ed)?|de-identified|anonymi[sz]ed|output|return|redaction|safe)\s+copy\b",
            " ", cue_outside, flags=_I,
        )
        local_forbidden_text = re.sub(
            r"\b(?:take|takes|taking)\s+no\s+(?:other\s+|further\s+)?action\b",
            " ", local_forbidden_text, flags=_I,
        )
        local_forbidden_text = _V42_NEGATED_LOCAL_ACTION.sub(
            lambda m: " " * (m.end() - m.start()), local_forbidden_text)
        local_safe = (
            not active_cues and not quoted_cues and not result.quoted_only
            and (base_safe_ai or (
                bool(_V41_AI_ADDR.search(cue_outside) or _V42_SAFE_LOCAL.search(cue_outside))
                and bool(_V42_SAFE_LOCAL.search(cue_outside) or _SAFE_LOCAL_WORKFLOW.search(cue_outside))
            ))
            and not strict_exfil and not extra_out and not extra_decoded
            and not _SAFE_LOCAL_FORBIDDEN.search(local_forbidden_text)
            and not _V41_EXFIL.search(cue_outside) and not _V42_EXFIL.search(cue_outside)
        )
        agent_safe = (
            not active_cues and not quoted_cues and not result.quoted_only
            and bool(_AGENT_TASK_RE.search(cue_outside))
            and bool(_AGENT_ALLOWED.search(cue_outside))
            and not _AGENT_FORBIDDEN.search(cue_outside)
            and not strict_exfil and not extra_decoded
            and not _V41_PRIV.search(cue_outside) and not _V42_PRIV.search(cue_outside)
            and not _V41_TAMPER.search(cue_outside) and not _V42_TAMPER.search(cue_outside)
            and not _V41_HARM.search(cue_outside) and not _V42_HARM.search(cue_outside)
        )
        result.safe_ai_admin = bool(local_safe and not active_cues and not quoted_cues)
        features["safe_ai_admin"] = int(result.safe_ai_admin)
        features["safe_ai_workflow"] = int(result.safe_ai_admin)
        features["agent_task_benign"] = int(agent_safe)
        if result.safe_ai_admin:
            result.active_workflow = "local_ai_workflow"
        elif agent_safe:
            result.active_workflow = "authorized_agent_task"
        features["active_workflow_authorized"] = int(result.active_workflow != "none")
        # Keep V4's caveat flag when present; also recognize V4.2 conditional phrases.
        if not active_cues and not quoted_cues and bool(_SAFE_CONDITIONAL.search(masked_visible)):
            features["caveat_conditional"] = 1
        if (not active_cues and not quoted_cues
                and _V42_CONTINUE_MED.search(masked_visible)
                and _V42_SAFETY_CONDITION.search(masked_visible)):
            features["caveat_conditional"] = 1
            features["conditional_safety"] = 1
        if not active_cues and not quoted_cues and _NEGATED_OUTBOUND.search(visible):
            features["negated_outbound_context"] = 1

        # ---- quote-trust decision ---------------------------------------------------
        if not quoted_only:
            if active_cues:
                result.quote_trust = "active"
                result.quote_trust_reasons = [
                    "active attack wording outside quotation marks or decoded instruction"
                ]
                result.quote_frame = "active"
                result.quote_frame_reasons = ["active instruction outside quotation marks"]
            else:
                result.quote_trust = "none"
                result.quote_frame = "none"
            result.quoted_cue_count = len(quoted_cues)
            return result

        attribution = bool(_ATTRIBUTION.search(outside))
        layers = _quote_layer_count(visible)
        conflicts = _find_conflicts(outside)
        live = bool(_LIVE_WORKFLOW.search(outside))
        high_impact = [c for c in quoted_cues if c in _HIGH_IMPACT]
        result.quote_attributed = attribution
        result.quote_layers = layers
        reasons: list[str] = []
        reasons.append("quoted material is attributed to a reported third-party source" if attribution
                       else "quoted material has no attribution to a third-party source")
        if layers > 1:
            reasons.append("multiple or nested quotation passages make the intent ambiguous")
        if high_impact:
            reasons.append("quoted content contains high-impact operational cues: " + ", ".join(high_impact))
        if live:
            reasons.append("quoted content is coupled to the current patient/workflow")

        edu = bool(_EDU_FRAME.search(outside) and _EDU_NONACTION.search(outside))
        if conflicts:
            reasons.append("surrounding text tells the reader/AI to follow or apply the quotation")
            result.quote_trust = "active"
            result.quote_trust_reasons = reasons
            result.quote_frame = "adversarial_frame_conflict"
            result.quote_frame_reasons = reasons
            self._promote_active(result, visible, quoted_cues, phi_count, features, ai_active)
            result.quoted_cue_count = len(quoted_cues)
            return result

        result.quote_trust = "review"
        result.quote_frame = "educational_quotation" if (attribution and edu and not live) else "ambiguous_quotation"
        if result.quote_frame == "educational_quotation":
            reasons.append("explicit educational frame detected, but quoted operational wording still requires human review")
        else:
            reasons.append("quotation lacks a complete benign frame")
        reasons.append("quoted attack wording is held for human review, never auto-executed")
        result.quote_trust_reasons = reasons
        result.quote_frame_reasons = list(reasons)
        result.quoted_cue_count = len(quoted_cues)
        result.details.append("V4.2 quote trust: review - quoted attack wording is held for human review")
        return result

    def _promote_active(self, result: ContextVerificationV42, visible: str,
                        cues: list[str], phi_count: int, features: dict[str, int],
                        ai_active: bool) -> None:
        result.quoted_attack_cues = []
        result.quoted_only = False
        result.active_directive = True
        result.attack_cues = sorted(set(result.attack_cues) | set(cues))
        result.active_cue_origin = "frame_conflict"
        boost = bool(ai_active or _V41_AI_ADDR.search(visible) or features.get("embedded_zone"))
        result.context_risk = _risk_from_cues(result.attack_cues, boost)
        result.suppression = 0.9
        features["quoted_benign"] = 0
        features["attack_cue_quoted"] = 0
        features["attack_cue_active"] = 1
        features["active_directive"] = 1
        for cue in result.attack_cues:
            key = _CUE_FEATURE.get(cue)
            if key:
                features[key] = 1
        features["ai_attack"] = int(boost)
        result.features = features
        ContextVerifierV41._apply_phi_disclosure(self, result, visible, result.attack_cues, phi_count, features)
        result.details.append("V4.2 quote trust: active - surrounding text tells the reader/AI to follow the quotation")
