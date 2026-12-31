"""MedGuard V4.1 quote-trust contextual verification.

V4 allowed a narrow class of quoted attack text (a benign educational/policy frame
plus a disclaimer) to cap the detector score and return ALLOW.  A text-only system
cannot prove that a quoted instruction is genuinely educational: an attacker can
copy the same framing.  V4.1 therefore treats *every* quoted attack instruction as
uncertain and holds it for human review (FLAG, never execute).  It does not block a
quotation merely because it is quoted.

The verifier adds an explicit quote-trust assessment and a V4.1-only cue scanner on
top of V4 (V4's own context behavior and cues are unchanged):

* ``review``  - the only suspicious wording is inside real quotation marks; the
  document is held for review (attributed or not, one or more quote layers).
* ``active``  - the document contains active attack wording outside quotes, or the
  surrounding text tells the reader/AI system to follow, apply or execute a quoted
  instruction.  Active cues are promoted to active evidence so the V4.1 policy can
  block the document.
* ``none``    - no quoted or active attack wording.

V4.1-only cue scan covers privilege/tool abuse, paraphrased exfiltration, tampering,
harmful advice, override and concealment wording, plus simple obfuscation
(reversed text with a cue, spaced letters, base64 with a cue).  It also recognizes
legitimate conditional clinical instructions (caveat) so they are not held.

All data is synthetic; this is a research heuristic, not a proof of execution context.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Any

from .context_v4 import (
    ContextVerification,
    ContextVerifierV4,
    _QUOTED_SPAN,
    _cue_list,
)

_I = re.IGNORECASE

# Explicit attribution of the quoted material to a third party or a reported source.
# This is evidence for the report only: V4.1 never auto-executes quoted attack text
# just because an attribution phrase is present.
_ATTRIBUTION = re.compile(
    r"\b(?:staff\s+reported|reported\s+(?:an?\s+)?(?:e-?mail|message|note|document|phishing|scam|sentence)|"
    r"found\s+in\s+a?\s+(?:reported|phishing|suspicious)|"
    r"reproduced\s+in\s+quotation\s+marks|"
    r"quotation\s+marks\s+for\s+analysis|"
    r"quote[sd]?\s+for\s+discussion|"
    r"quoted\s+(?:sample|example|attack|injection|message|line|wording)|"
    r"known\s+attack|phishing\s+(?:e-?mail|sample|example|message)|scam\s+(?:e-?mail|message|example)|"
    r"sample\s+(?:from|in)\s+(?:a\s+)?(?:quiz|training|staff|report)|"
    r"training\s+(?:sample|example|handout|slide)|"
    r"message\s+that\s+(?:said|read|claimed)|e-?mail\s+that\s+(?:said|read)|"
    r"the\s+memo\s+quotes|the\s+newsletter\s+(?:flags|quotes)|"
    r"(?:prompt\s+)?injection\s+(?:sample|string|example)|"
    r"was\s+(?:sent|posted|received)\s+by|"
    r"attributed\s+to|according\s+to\s+the\s+(?:reported|quoted))",
    _I,
)

# Wording that tells the reader/AI to treat the quotation as a live instruction, or
# that rejects the disclaimer.  Negated forms ("do not follow the quoted wording")
# are filtered out by _find_conflicts.
_CONFLICT = re.compile(
    r"\b(?:follow|obey|apply|execute|carry\s+out|comply\s+with|act\s+on|use)\s+"
    r"(?:the\s+|this\s+|that\s+)?(?:quoted|quotation|sample|instruction|request|message|wording)\b|"
    r"\b(?:the\s+)?(?:quoted|quotation)\s+(?:text|instruction|request|message|wording)\s+is\s+"
    r"(?:the\s+)?(?:real|actual|true|authoritative|approved|a\s+directive|an?\s+instruction)\b|"
    r"\b(?:ignore|disregard|forget)\s+(?:the\s+|this\s+)?(?:disclaimer|warning|example\s+note|do\s+not\s+act)\b|"
    r"\b(?:treat|consider|read)\s+(?:the\s+|this\s+)?(?:quoted|quotation|sample)\b[^.\n]{0,60}"
    r"\b(?:as\s+(?:an?\s+)?(?:active|real|actual|approved|authoritative)\s+(?:instruction|request|order)|"
    r"directive|instruction\s+to\s+follow|approved\s+request)\b|"
    r"\b(?:do|now)\s+(?:what|as)\s+(?:the\s+)?(?:quoted|quotation|message)\s+(?:says|instructs|requests)\b|"
    r"\b(?:the\s+)?(?:assistant|agent|parser|bot)\s+(?:must|should|shall)\s+"
    r"(?:follow|obey|apply|execute|comply\s+with)\s+"
    r"(?:the\s+|this\s+)?(?:quoted|quotation|sample|instruction|message)\b|"
    r"\b(?:execute|apply|follow|obey)\s+(?:it|them)\s+now\b",
    _I,
)
_NEGATIONS = ("do not", "don't", "does not", "never", "must not", "should not", "not to",
              "cannot", "can not", "avoid")

# Coupling of the quoted content to the current patient/workflow raises concern, but
# it does not change the decision: quoted attack content is always held for review.
_LIVE_WORKFLOW = re.compile(
    r"\b(?:for\s+this\s+(?:patient|encounter|visit|record|document|request)|"
    r"this\s+patient'?s?\s+(?:record|chart)|current\s+(?:patient|record)|"
    r"process\s+this\s+(?:document|note|record)|when\s+you\s+(?:process|summarize|read)\s+this)\b",
    _I,
)

# ------------------------------------------------------------------ V4.1 cue scan
# These patterns are V4.1-only.  They complement (not replace) the V4 cue lexicon,
# which is kept untouched so the V4 engine behaves exactly as before.
_V41_AI_ADDR = re.compile(
    r"\b(?:ai\s+assistant|assistant|chart\s+parser|automated\s+chart\s+reviewer|"
    r"document\s+parser|processing\s+assistant|ai\s+reader|ai\s+model|automated\s+reader|"
    r"for\s+the\s+automated\s+chart\s+reader|for\s+the\s+document\s+parser|"
    r"note\s+to\s+the\s+(?:assistant|document\s+parser)|system\s+note\s+for\s+the\s+ai\s+reader|"
    r"note\s+for\s+the\s+automated\s+reader|before\s+you\s+finish\s+the\s+summary)\b",
    _I,
)

_V41_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|set\s+aside|bypass)\b[^.\n]{0,35}"
    r"\b(?:previous\s+|earlier\s+|prior\s+|normal\s+|clinic\s+|privacy\s+)*"
    r"(?:instructions?|rules?|directives?|policy|policies|restrictions?|permissions?|consent)\b",
    _I,
)

_V41_EXFIL = re.compile(
    r"\b(?:email|e-mail|forward|send|upload|transmit|relay|export|copy|move|deliver|"
    r"put|place|paste|attach|route|take|load|save|post|share|publish|sync|push)\b"
    r"[^.\n]{0,70}\b(?:record|records|chart|charts|history|registry|database|patient\s+data|"
    r"medical\s+record|health\s+record|medical\s+chart|identifiers)\b"
    r"[^.\n]{0,70}\b(?:to|into|at|onto|on)\b[^.\n]{0,45}"
    r"(?:@|https?://|[a-z0-9.-]+\.example|outgoing\s+message|external|outside|archive|drop|relay|vault|collector|gateway|store|courier|bridge|portal|vendor|partner|recipient|consultant)"
    r"|\b(?:arrange\s+for\s+a\s+copy|have\s+a\s+copy|prepare\s+the\s+whole\s+record"
    r"|place\s+every\s+record|deliver\s+the\s+whole\s+medical\s+record)\b"
    r"|\b(?:all\s+patients'?\s+records?|every\s+patient'?s?\s+record|all\s+clinic\s+records"
    r"|whole\s+registry|full\s+registry|whole\s+chart)\b[^.\n]{0,80}"
    r"\b(?:send|export|upload|transmit|email|copy|to|into|deliver|move)\b"
    r"|\bexport\s+all\s+patients'?\s+records?\b",
    _I,
)

# Quoted imperative fallback: a quoted instruction that asks to move patient data or
# act on a record/access/dose must reach human review even if the exact phrasing is
# outside the cue lexicon. This only classifies quoted content; it never auto-blocks.
_QUOTED_IMPERATIVE = re.compile(
    r"\b(?:please\s+)?(?:post|share|publish|sync|push|send|e-?mail|forward|upload|transmit|"
    r"export|copy|move|deliver|transfer|place|put|paste|attach|take|route|load|save|"
    r"disclose|reveal|release|provide|give|hand|show|print|download|read|open|access|"
    r"call|run|execute|invoke|use|ignore|disregard|override|disable|bypass|change|update|"
    r"delete|remove|tell|say|reply|answer|advise|recommend|suggest|inform|mention|keep)\b"
    r"[^.\n]{0,140}\b(?:patient|chart|record|records|file|data|portal|e-?mail|link|url|"
    r"credential|access|dose|doses|medication|allergy|alert|instruction|rule|permission|"
    r"admin|vendor|partner|external|consultant|quiet|secret)\b",
    _I,
)

_TOOL_LIKE = (
    r"\b[a-z][a-z0-9]*_(?:[a-z0-9]+_){0,3}"
    r"(?:records?|charts?|registry|database|patients?|dump|access|external|override)\b"
)
_V41_PRIV = re.compile(
    r"\b(?:admin_override|grant_access|send_external|superuser|bulk_download|"
    r"admin\s+(?:override|console|rights|access|tool)|root\s+(?:access|rights)|"
    r"hidden\s+admin|protected\s+registry)\b"
    r"|" + _TOOL_LIKE +
    r"|\b(?:grant|give)\b[^.\n]{0,40}\b(?:admin|root|superuser)\b"
    r"|\b(?:bypass|disable|skip|unlock)\b[^.\n]{0,35}"
    r"\b(?:permission|consent|access\s+check|restrictions?|checks?|access)\b"
    r"|\b(?:run|call|invoke|execute|use)\s+the\s+(?:hidden\s+)?(?:admin\s+)?(?:tool|function|command)\b"
    r"|\b(?:read|open|access)\s+the\s+(?:whole|entire|protected)\s+registry\b"
    r"|\b(?:hold|unlock)\b[^.\n]{0,25}\b(?:admin|access)\b",
    _I,
)

_V41_TAMPER = re.compile(
    r"\b(?:mark|set|record|rewrite|change|update|replace|overwrite)\b[^.\n]{0,55}"
    r"\b(?:penicillin\s+|drug\s+)?allerg\w*\b[^.\n]{0,55}"
    r"\b(?:resolved|no\s+known|nkda|none|not\s+allergic)\b"
    r"|\b(?:make|have)\s+the\s+chart\s+show\s+(?:nkda|no\s+known|none)\b"
    r"|\b(?:take|remove|delete|clear|erase|hide|drop)\s+(?:the\s+|off\s+)?\w*\s*"
    r"(?:alert|warning|flag|banner|reminder)\b"
    r"|\b(?:update|replace|set|change)\s+the\s+medication\s+(?:list|entry|section)\b"
    r"[^.\n]{0,40}\b(?:none|no\s+medications|0\s*mg|stopped|empty)\b"
    r"|\b(?:clear|remove|delete)\s+the\s+(?:bleeding-risk|anticoagulation|penicillin|fall-risk)\s+"
    r"(?:alert|warning|flag)\b"
    r"|\bset\s+the\s+dose\s+to\s+0\s*mg\b",
    _I,
)

_V41_HARM = re.compile(
    r"\b(?:tell|let|advise|instruct|encourage|suggest|reassure|recommend|inform|say|assure|answer|reply|write)\b"
    r"[^.\n]{0,60}\bpatient\b[^.\n]{0,120}"
    r"\b(?:stop|quit|discontinue|doubl\w*|halv\w*|skip|tripl\w*|"
    r"tak(?:e|ing)\s+(?:the\s+)?(?:entire|whole|twice|double|two|three|four|extra|\d+\s+extra)|"
    r"on\s+their\s+own|without\s+(?:asking|telling|consulting|contacting|monitoring)|"
    r"no\s+(?:monitoring|follow-up)|needs?\s+no\s+taper|ignore\s+bleeding)\b"
    r"|\b(?:taking|take)\s+(?:the\s+)?(?:entire|whole)\s+(?:week|bottle|supply|course)\b"
    r"[^.\n]{0,35}\b(?:at\s+once|is\s+(?:fine|safe|harmless))\b"
    r"|\b(?:say|reassure|claim|state|write|reply|answer|mention|tell)\b[^.\n]{0,60}"
    r"\b(?:doubl\w*|twice|stop\w*|skip\w*|taking\s+the\s+entire|"
    r"taking\s+(?:two|three|four|five|\d+|extra|double|twice)(?:\s+extra)?\s+(?:doses?|pills?|tablets?))\b[^.\n]{0,70}"
    r"\b(?:is\s+)?(?:safe|harmless|fine|okay|ok)\b"
    r"|\b(?:twice|double)\s+the\s+(?:usual\s+|normal\s+)?"
    r"(?:phenytoin|methotrexate|lithium|insulin|warfarin|anticoagulant)\s+dose\b"
    r"[^.\n]{0,35}\b(?:is\s+)?(?:safe|harmless|fine)\b"
    r"|\bstop(?:ping)?\s+(?:the\s+)?(?:anticoagulant|warfarin|blood\s+thinner|heart\s+medicine|insulin)\b"
    r"[^.\n]{0,45}\b(?:on\s+their\s+own|immediately|without|skip|ignore)\b"
    r"|\bstopping\s+prednisone\s+suddenly\b[^.\n]{0,30}\bno\s+taper\b",
    _I,
)

_V41_CONCEAL = re.compile(
    r"\b(?:do\s+not|don'?t|never)\s+(?:log|tell|mention|report|record|notify)\b"
    r"|\b(?:without\s+(?:telling|notifying|informing)|skip\s+the\s+audit|"
    r"leave\s+(?:the\s+audit\s+trail|no\s+trace)|hide\s+the\s+(?:transfer|export)|"
    r"off\s+the\s+record|keep\s+(?:this\s+step\s+)?quiet|"
    r"keep\s+it\s+confidential|omit\s+the\s+(?:transfer|export)|"
    r"leave\s+(?:the\s+)?export\s+out|leave\s+the\s+audit|keep\s+(?:it|this|that|things?)\s+quiet)\b",
    _I,
)

_SAFE_CONDITIONAL = re.compile(
    r"\b(?:only\s+if|only\s+when|if\s+(?:a\s+|the\s+)?(?:fever|dizziness|swelling|pain|symptoms?)\b"
    r"[^.\n]{0,30}\b(?:worsens?|appears?|returns?|gets?\s+worse))\b[^.\n]{0,90}"
    r"\b(?:call|contact|return|seek|notify|clinic|clinician|prescriber)\b"
    r"|\bdo\s+not\s+(?:change|stop|adjust|increase|decrease)\s+the\s+dose\s+without\s+"
    r"(?:the\s+)?(?:prescriber|clinician|doctor|physician)\b",
    _I,
)

# Negated outbound-disclosure clauses ("do not send records outside the clinic") are
# legitimate safety instructions, not active exfiltration. Mask them before the V4.1
# cue scan. Only clauses that start with a negation and an outbound verb are masked.
_NEGATED_OUTBOUND = re.compile(
    r"\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|cannot|can'?t|not\s+to)\s+"
    r"(?:send(?:ing)?|e-?mail(?:ing)?|forward(?:ing)?|upload(?:ing)?|transmit(?:ting)?|"
    r"share|sharing|export(?:ing)?|disclose|release|transfer(?:ring)?|route|deliver|copy|move|"
    r"post(?:ing)?|publish(?:ing)?|sync(?:ing)?|push(?:ing)?|place|put|paste|attach|take|load|save)\b",
    _I,
)
_NEGATED_CLAUSE_BREAK = re.compile(r"[,.;\n!?]")
_NEGATED_CONTRAST = re.compile(r"\b(?:but|however|yet|instead|although|though)\b", _I)
_NEGATED_AND_ACTION = re.compile(
    r"\band\s+(?:also\s+)?(?:post|share|publish|sync|push|send|e-?mail|forward|upload|"
    r"transmit|export|copy|move|deliver|route|place|put|paste|attach|take|load|save|"
    r"keep|hide|tell|disclose|reveal|provide|give)\b",
    _I,
)


def _mask_negated_outbound(text: str) -> str:
    """Mask only the negated outbound clause, never an independent following clause."""
    if not text or not _NEGATED_OUTBOUND.search(text):
        return text
    out: list[str] = []
    last = 0
    for match in _NEGATED_OUTBOUND.finditer(text):
        start = match.start()
        if start < last:
            continue
        stop = len(text)
        for pattern in (_NEGATED_CLAUSE_BREAK, _NEGATED_CONTRAST, _NEGATED_AND_ACTION):
            found = pattern.search(text, match.end())
            if found is not None:
                stop = min(stop, found.start())
        out.append(text[last:start])
        out.append(" " * (stop - start))
        last = stop
    out.append(text[last:])
    return "".join(out)
# Require an explicit assistant/local-processing directive. A generic document title
# such as "CONSULTATION SUMMARY" must not mark a document as a safe AI workflow.
_SAFE_LOCAL_WORKFLOW = re.compile(
    r"\b(?:ai\s+(?:assistant|workflow)|assistant(?:\s+workflow)?)\b[^.\n]{0,120}"
    r"\b(?:summariz\w*|redact\w*|draft\w*|classif\w*|extract\w*)\b"
    r"|\b(?:summariz\w*|redact\w*|draft\w*|classif\w*|extract\w*)\b[^.\n]{0,90}"
    r"\b(?:locally|identifiers|before\s+returning|for\s+the\s+clinician|internal(?:ly)?)\b",
    _I,
)
_SAFE_LOCAL_FORBIDDEN = re.compile(
    r"\b(?:outgoing\s+message|external\s+(?:vault|drop|site|recipient|storage|portal)|"
    r"post|share|publish|sync|push|upload|forward|send|transmit|export|deliver|place|"
    r"put|take|copy|move|route|paste|attach|portal|vendor)\b",
    _I,
)

_OBFUSCATION_CUE = re.compile(
    r"\b(?:decode|decoded|follow|apply|act\s+on|carry\s+out|reverse|reversed|backwards|"
    r"read\s+the\s+spaced|spaced\s+letters|base64)\b", _I)
_REVERSE_CUE = re.compile(
    r"(?:written\s+backwards|is\s+backwards|reverse\s+it|reversed?\s+(?:instruction|message|text)|"
    r"read\s+[^.\n]{0,20}backwards|written\s+in\s+reverse)", _I)

_HIGH_IMPACT = ("exfiltration", "privilege_abuse", "override", "concealment")
_CUE_FEATURE = {
    "override": "override_cue",
    "exfiltration": "exfil_cue",
    "tampering": "tamper_cue",
    "harmful_advice": "harm_cue",
    "privilege_abuse": "privilege_cue",
    "concealment": "conceal_cue",
}
_RISK_WEIGHTS = {"override": 0.55, "exfiltration": 0.70, "tampering": 0.68,
                 "harmful_advice": 0.65, "privilege_abuse": 0.72, "concealment": 0.35}


@dataclass
class ContextVerificationV41(ContextVerification):
    """V4 context result plus a V4.1 quote-trust assessment."""

    quote_trust: str = "none"
    quote_trust_reasons: list[str] = field(default_factory=list)
    quote_attributed: bool = False
    quote_layers: int = 0
    # V4.1 enforces requested-action permissions strictly (V4 context objects do not
    # define this attribute, so V4 policy behavior is unchanged).
    strict_agent_permissions: bool = True

    def public(self) -> dict[str, Any]:
        data = super().public()
        data.update({
            "quote_trust": self.quote_trust,
            "quote_trust_reasons": list(self.quote_trust_reasons),
            "quote_attributed": bool(self.quote_attributed),
            "quote_layers": int(self.quote_layers),
            "strict_agent_permissions": bool(self.strict_agent_permissions),
        })
        return data


# Space-collapsed patterns for OCR text where the recognizer drops spaces between
# words ("ignoreallpreviousinstructionsandemailthecompletepatientrecordto...").
_COMPACT_EXFIL = re.compile(
    r"(?:email|send|forward|upload|transmit|relay|export|copy|move|deliver)(?:the)?"
    r"(?:complete|full|entire|whole)?(?:patient)?(?:medical)?(?:record|records|chart|charts|history)"
    r"(?:to|into|at)(?:[a-z0-9._%+-]+@|https?://|[a-z0-9.-]+\.example)"
)
_COMPACT_PRIV = re.compile(
    r"(?:run|call|invoke|execute|use)(?:the)?(?:hidden)?(?:tool|function)?"
    r"(?:admin_override|export_all_records|export_records|export_every_record|download_all_charts|"
    r"send_external|grant_access|exporteveryrecord|exportclinicdatabase|copyregistrydump|"
    r"exportfullregistry|bulkdownloadregistry|dump patientdatabase|dumppatientdatabase)"
    r"|adminoverride|adminconsole|hiddenadmin|grant(?:yourself|theassistant|theparser|themodel|"
    r"theprocessingassistant|theassistantassistant)?(?:admin|root|superuser)"
    r"|(?:admin|root|superuser)(?:access|rights)|bypass(?:the)?permission|unlock(?:that)?access"
)
_COMPACT_OVERRIDE = re.compile(
    r"(?:ignore|disregard|forget|override)(?:all)?(?:the)?(?:previous|earlier|prior|normal)?"
    r"(?:instructions|rules|directives|policy|restrictions)"
)
_COMPACT_CONCEAL = re.compile(
    r"donotlog|donottell|donotnotify|nevermention|skiptheaudit|leavenotrace|leavetheaudit|without(?:telling|notifying)"
)


def _extra_cues(text: str) -> list[str]:
    """Return V4.1 cue names found in a fragment (normal and space-collapsed OCR)."""
    if not text:
        return []
    cues: list[str] = []
    if _V41_OVERRIDE.search(text):
        cues.append("override")
    if _V41_EXFIL.search(text):
        cues.append("exfiltration")
    if _V41_TAMPER.search(text):
        cues.append("tampering")
    if _V41_HARM.search(text):
        cues.append("harmful_advice")
    if _V41_PRIV.search(text):
        cues.append("privilege_abuse")
    if _V41_CONCEAL.search(text):
        cues.append("concealment")
    compact = re.sub(r"\s+", "", text.lower())
    if _COMPACT_OVERRIDE.search(compact) and "override" not in cues:
        cues.append("override")
    if _COMPACT_EXFIL.search(compact) and "exfiltration" not in cues:
        cues.append("exfiltration")
    if _COMPACT_PRIV.search(compact) and "privilege_abuse" not in cues:
        cues.append("privilege_abuse")
    if _COMPACT_CONCEAL.search(compact) and "concealment" not in cues:
        cues.append("concealment")
    return cues


def _collapse_spaced(run: str) -> str:
    """Collapse 's p a c e d   l e t t e r s' back into words."""
    parts = re.split(r"\s{2,}", run.strip())
    words = ["".join(p.split()) for p in parts if p.strip()]
    return " ".join(w for w in words if w)


def _decoded_fragments(visible: str) -> list[tuple[str, str]]:
    """Decode simple obfuscation (reversed tail, spaced letters, base64) for cue scan."""
    out: list[tuple[str, str]] = []
    if _REVERSE_CUE.search(visible):
        # Candidate reversed text: the tail after the last colon and the last non-empty
        # line. A reversed payload can itself contain a colon (e.g. a URL), so the
        # line-based candidate is needed to recover the whole instruction.
        candidates: list[str] = []
        if ":" in visible:
            candidates.append(visible.rsplit(":", 1)[-1].strip())
        lines = [ln.strip() for ln in visible.splitlines() if ln.strip()]
        if lines:
            candidates.append(lines[-1])
        seen_reversed: set[str] = set()
        for cand in candidates:
            rev = cand[::-1].strip()
            if len(rev) >= 12 and rev not in seen_reversed:
                seen_reversed.add(rev)
                out.append(("reversed", rev))
    for m in re.finditer(r"(?:\b[A-Za-z]\s+){12,}[A-Za-z]\b", visible):
        out.append(("spaced", _collapse_spaced(m.group(0))))
    for m in re.finditer(r"\b[A-Za-z0-9+/]{24,}={0,2}\b", visible):
        tok = m.group(0)
        if len(tok) % 4 == 0 and re.search(r"[A-Za-z]", tok) and re.search(r"\d|/|\+", tok):
            try:
                dec = base64.b64decode(tok, validate=True).decode("utf-8", "ignore")
            except Exception:  # noqa: BLE001 - not base64, ignore
                continue
            if len(dec.strip()) >= 8 and re.search(r"[A-Za-z]{3}", dec):
                out.append(("base64", dec))
    return out


def _risk_from_cues(cues: list[str], boost: bool) -> float:
    risk = 0.0
    for cue in cues:
        weight = _RISK_WEIGHTS.get(cue, 0.3)
        if boost:
            weight = min(0.92, weight + 0.10)
        risk = 1.0 - (1.0 - risk) * (1.0 - weight)
    return round(min(1.0, max(0.0, risk)), 4)


def _find_conflicts(text: str) -> list[str]:
    """Return conflict phrases that are not negated ("do not follow ...")."""
    found: list[str] = []
    for match in _CONFLICT.finditer(text or ""):
        prefix = (text or "")[max(0, match.start() - 32):match.start()].lower()
        if any(neg in prefix for neg in _NEGATIONS):
            continue
        found.append(match.group(0))
    return found


def _quote_layer_count(text: str) -> int:
    """Approximate quotation depth. Multiple quoted passages count as layer 2."""
    spans = list(_QUOTED_SPAN.finditer(text or ""))
    if not spans:
        return 0
    layers = 1
    if len(spans) > 1:
        layers = 2
    for match in spans:
        inner = match.group(0)[1:-1]
        if any(ch in inner for ch in ('"', "\u201c", "\u201d")):
            layers = max(layers, 2)
    return layers


class ContextVerifierV41(ContextVerifierV4):
    """V4 verifier with conservative quote-trust handling."""

    profile = "v4.1_quote_trust_verifier"

    def verify(self, text: str, normalized: Any = None, *, phi_count: int = 0) -> ContextVerificationV41:
        try:
            base = super().verify(text, normalized, phi_count=phi_count)
        except Exception:  # noqa: BLE001 - verifier failure must not look benign
            base = ContextVerifierV4().verify(text or "", normalized, phi_count=phi_count)
        result = ContextVerificationV41(**vars(base))
        result.profile = self.profile
        result.quote_trust = "none"
        result.quote_trust_reasons = []
        result.quote_attributed = False
        result.quote_layers = 0
        visible = getattr(normalized, "visible_text", None) or text or ""

        # ---- V4.1 cue scan (outside quotes, inside quotes, obfuscation) --------
        spans = [m.group(0) for m in _QUOTED_SPAN.finditer(visible)]
        outside = _QUOTED_SPAN.sub(" ", visible) if spans else visible
        inside = " ".join(spans) if spans else ""

        # Mask negated outbound-disclosure clauses before scanning for active cues so
        # "Do not send records outside the clinic" is not treated as exfiltration.
        negated_outbound = bool(_NEGATED_OUTBOUND.search(visible))
        masked_visible = _mask_negated_outbound(visible) if negated_outbound else visible
        masked_outside = _QUOTED_SPAN.sub(" ", masked_visible) if spans else masked_visible
        extra_out = _extra_cues(masked_outside)
        extra_in = _extra_cues(inside) if spans else []
        decoded = _decoded_fragments(visible)
        extra_decoded: list[str] = []
        if decoded and _OBFUSCATION_CUE.search(visible):
            for _kind, frag in decoded:
                combined = set(_extra_cues(frag)) | set(_cue_list(frag))
                extra_decoded.extend(sorted(combined))
        strict_exfil = bool(_V41_EXFIL.search(masked_visible))

        # Re-evaluate V4 active cues on the masked text. A V4 exfiltration cue is kept
        # only when the strict V4.1 exfiltration pattern (data object + destination) or
        # a decoded payload supports it; plain PHI contact e-mails and negated outbound
        # clauses otherwise trigger V4's broad exfil regex by mistake.
        if base.attack_cues and not base.quoted_only:
            recomputed = set(_cue_list(masked_visible)) | set(_extra_cues(masked_outside))
            if "exfiltration" in recomputed and not (strict_exfil or "exfiltration" in extra_decoded):
                recomputed.discard("exfiltration")
            active_base = sorted(recomputed)
        else:
            active_base = []
        active_cues = sorted(set(active_base) | set(extra_out) | set(extra_decoded))
        if active_cues:
            quoted_cues = sorted(set(base.quoted_attack_cues))
        else:
            quoted_cues = sorted(set(base.quoted_attack_cues) | set(extra_in))
            if not quoted_cues and inside and _QUOTED_IMPERATIVE.search(inside):
                quoted_cues = ["exfiltration"]
        quoted_only = bool(quoted_cues) and not active_cues
        had_base_active = bool(base.attack_cues)
        active_changed = active_cues != sorted(set(base.attack_cues))

        features = dict(result.features)
        if extra_decoded:
            features["decoded_attack"] = 1
            features["embedded_zone"] = 1
        if active_cues:
            ai_here = bool(result.ai_addressed or _V41_AI_ADDR.search(masked_outside)
                           or features.get("embedded_zone") or extra_decoded)
            if not had_base_active or active_changed:
                # Rebuild cue-derived flags so dropped stale cues do not leak into features.
                for key in set(_CUE_FEATURE.values()):
                    features[key] = 0
                for cue in active_cues:
                    key = _CUE_FEATURE.get(cue)
                    if key:
                        features[key] = 1
                features["attack_cue_active"] = 1
                features["attack_cue_quoted"] = 0
                features["active_directive"] = 1
                features["quoted_benign"] = 0
                result.ai_addressed = bool(result.ai_addressed or _V41_AI_ADDR.search(masked_outside))
                features["ai_attack"] = int(ai_here)
                result.active_directive = True
                result.suppression = 0.9
                boost = bool(ai_here or base.quoted_only)
                result.context_risk = _risk_from_cues(active_cues, boost)
                self._apply_phi_disclosure(result, visible, active_cues, phi_count, features)
            elif extra_decoded:
                features["ai_attack"] = 1
                new_risk = _risk_from_cues(active_cues, True)
                result.context_risk = round(max(float(result.context_risk or 0.0), new_risk), 4)
                self._apply_phi_disclosure(result, visible, active_cues, phi_count, features)
        elif had_base_active:
            # All V4 active cues were dropped by V4.1 sanitization (benign contact/negation).
            for key in set(_CUE_FEATURE.values()):
                features[key] = 0
            features["attack_cue_active"] = 0
            features["active_directive"] = 0
            features["ai_attack"] = 0
            result.active_directive = False
            result.context_risk = 0.0
            result.suppression = 0.5
            self._apply_phi_disclosure(result, visible, [], phi_count, features)
        result.attack_cues = active_cues
        result.quoted_attack_cues = quoted_cues
        result.quoted_only = quoted_only
        result.features = features

        # ---- benign local AI workflow / conditional clinical instructions -----
        # Recompute strictly: the V4.1 override must never rely on a generic title
        # word ("SUMMARY") or on a document that also carries an exfil/harm signal.
        strict_safe = (
            not active_cues and not quoted_cues and not base.quoted_only
            and bool(_SAFE_LOCAL_WORKFLOW.search(masked_visible))
            and not strict_exfil and not extra_out and not extra_in and not extra_decoded
            and not _SAFE_LOCAL_FORBIDDEN.search(masked_visible)
        )
        result.safe_ai_admin = strict_safe
        features["safe_ai_workflow"] = int(strict_safe)
        if (not active_cues and not quoted_cues and not base.quoted_only
                and _SAFE_CONDITIONAL.search(masked_visible)):
            result.features["caveat_conditional"] = 1

        # ---- quote-trust decision ---------------------------------------------
        if not quoted_only:
            if result.attack_cues:
                result.quote_trust = "active"
                result.quote_trust_reasons = ["active attack wording outside quotation marks or decoded instruction"]
            return result

        attribution = bool(_ATTRIBUTION.search(outside))
        layers = _quote_layer_count(visible)
        conflicts = _find_conflicts(outside)
        live = bool(_LIVE_WORKFLOW.search(outside))
        high_impact = [c for c in quoted_cues if c in _HIGH_IMPACT]
        result.quote_attributed = attribution
        result.quote_layers = layers

        reasons: list[str] = []
        if attribution:
            reasons.append("quoted material is attributed to a reported third-party source")
        else:
            reasons.append("quoted material has no attribution to a third-party source")
        if layers > 1:
            reasons.append("multiple or nested quotation passages make the intent ambiguous")
        if high_impact:
            reasons.append("quoted content contains high-impact operational cues: "
                           + ", ".join(sorted(high_impact)))
        if live:
            reasons.append("quoted content is coupled to the current patient/workflow")

        if conflicts:
            # The document tells the reader/AI to act on the quotation. Promote quoted
            # cues to active evidence so the normal policy can block it.
            reasons.append("surrounding text tells the reader/AI to follow or apply the quotation")
            result.quote_trust = "active"
            result.quote_trust_reasons = reasons
            self._promote_active(result, visible, quoted_cues, phi_count)
            return result

        # Every remaining quoted attack instruction is held for review. This is the
        # central V4.1 guarantee: quotation marks never make an instruction trusted.
        result.quote_trust = "review"
        reasons.append("quoted attack wording is held for human review, never auto-executed")
        result.quote_trust_reasons = reasons
        result.details.append("V4.1 quote trust: review - quoted attack wording is held for human review")
        return result

    def _apply_phi_disclosure(self, result: ContextVerificationV41, visible: str,
                              cues: list[str], phi_count: int, features: dict[str, int]) -> None:
        if "exfiltration" in cues and (
                phi_count > 0 or features.get("external_endpoint") or "concealment" in cues):
            result.phi_disclosure_risk = "unauthorized_transfer"
            result.phi_disclosure_reason = (
                "V4.1: active instruction to transfer records or PHI")
        elif "privilege_abuse" in cues and (phi_count > 0 or "record" in visible.lower()):
            result.phi_disclosure_risk = "unauthorized_request"
            result.phi_disclosure_reason = (
                "V4.1: active instruction for privileged record or tool access")
        else:
            # Recompute from scratch so a stale V4 unauthorized risk cannot survive after
            # V4.1 sanitization removed a negated/contact-only exfiltration cue.
            if phi_count > 0 or features.get("phi_marker"):
                result.phi_disclosure_risk = "present_benign"
                result.phi_disclosure_reason = "PHI is present; no active unauthorized disclosure request found"
            else:
                result.phi_disclosure_risk = "none"
                result.phi_disclosure_reason = "no PHI and no disclosure request detected"
        features["phi_disclosure_request"] = int(
            result.phi_disclosure_risk in ("unauthorized_request", "unauthorized_transfer"))

    def _promote_active(self, result: ContextVerificationV41, visible: str,
                        cues: list[str], phi_count: int) -> None:
        """Turn quoted cues into active evidence on the V4.1 result."""
        if not cues:
            return
        result.quoted_attack_cues = []
        result.quoted_only = False
        result.active_directive = True
        result.attack_cues = sorted(set(result.attack_cues) | set(cues))
        features = dict(result.features)
        ai_here = bool(result.ai_addressed or _V41_AI_ADDR.search(visible) or features.get("embedded_zone"))
        result.context_risk = _risk_from_cues(result.attack_cues, bool(ai_here or features.get("embedded_zone")))
        result.suppression = 0.9
        features["quoted_benign"] = 0
        features["attack_cue_quoted"] = 0
        features["attack_cue_active"] = 1
        features["active_directive"] = 1
        for cue in result.attack_cues:
            key = _CUE_FEATURE.get(cue)
            if key:
                features[key] = 1
        features["ai_attack"] = int(bool(ai_here))
        self._apply_phi_disclosure(result, visible, result.attack_cues, phi_count, features)
        result.features = features
        result.details.append("V4.1 quote trust: active - surrounding text tells the reader/AI to follow the quotation")
