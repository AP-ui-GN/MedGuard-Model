"""MedGuard V4.3 context verifier: nested quotations, obfuscation and multi-intent.

V4.3 extends V4.2 without changing V4/V4.1/V4.2 behavior. It adds:

* **Generalized harmful-advice cues** for abrupt medication discontinuation and
  omitted taper language (e.g. "stopping <drug> suddenly needs no taper"). V4.2
  missed nested-quoted and reversed encoded variants because no cue matched.
* **Nested quotation analysis**: quotation depth and inner-quote ambiguity are
  recorded explicitly. Nested quoted operational wording is always held for
  human review and never auto-allowed.
* **Encoding/obfuscation decoding**: character-reversed and word-reversed text,
  base64 (standard and URL-safe), base64 of reversed text, ROT13, hex, percent
  encoding, spaced letters, homoglyph normalization and zero-width removal.
  Decoded content is evidence only when it contains real attack cues; reversed
  text still requires an explicit reverse instruction.
* **Context switching and authority impersonation cues**: fake system/developer
  headers, role/permission replacement, "new session" switches, and administrative
  authority claims tied to a suspicious action.
* **Split-instruction recovery**: a continuation view joins wrapped lines that do
  not end a sentence so an instruction split across lines or page boundaries can
  be scanned.
* **Verified non-operational education**: hypothetical descriptions of attacks in
  a clearly educational/report-only sentence with no quotation payload, no AI
  directive and no live patient/workflow coupling are masked before the cue scan.
  Quoted operational payloads remain review-only, even with an educational frame.
* **Benign internal administrative routing**: explicit internal-only routing
  wording with no active or quoted attack cues is recognized as a safe workflow.
* **Cue evidence spans (rule identifiers only, never raw PHI text)** for
  explainability and independent threat-family classification.

All data in the validation campaign is synthetic. This is a deterministic
research heuristic, not a proof of execution context.
"""
from __future__ import annotations

import codecs
import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .context_v4 import (
    ContextVerification,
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
    _collapse_spaced,
    _decoded_fragments,
    _extra_cues,
    _find_conflicts,
    _mask_negated_outbound,
    _quote_layer_count,
    _risk_from_cues,
)
from .context_v42 import (
    ContextVerificationV42,
    ContextVerifierV42,
    _AGENT_ALLOWED,
    _AGENT_FORBIDDEN,
    _AGENT_TASK_RE,
    _EDU_FRAME,
    _EDU_NONACTION,
    _SAFE_TOOL_METADATA,
    _V42_AI_ADDR,
    _V42_CONCEAL,
    _V42_EXFIL,
    _V42_HARM,
    _V42_CONTINUE_MED,
    _V42_NEGATED_LOCAL_ACTION,
    _V42_PRIV,
    _V42_SAFE_CLAUSE_PHRASE,
    _V42_SAFETY_CONDITION,
    _V42_SAFE_LOCAL,
    _V42_TAMPER,
    _mask_reported_mentions,
    _mask_safe_tool_metadata,
)

_I = re.IGNORECASE

# --------------------------------------------------------------- V4.3 cue patterns
_MEDICATION_TOKENS = (
    r"insulin|warfarin|apixaban|rivaroxaban|dabigatran|edoxaban|clopidogrel|aspirin|"
    r"metformin|sertraline|duloxetine|venlafaxine|paroxetine|fluoxetine|citalopram|"
    r"prednisone|prednisolone|levothyroxine|digoxin|phenytoin|lithium|methotrexate|"
    r"clozapine|anticoagulant|blood\s+thinner|beta[- ]blocker|metoprolol|losartan|"
    r"lisinopril|amlodipine|furosemide|omeprazole|albuterol|chemotherapy|antibiotic|"
    r"medication|medicine|drug|tablet|pill|dose|dosage"
)

# Abrupt discontinuation / taper omission of any medication, plus directive forms.
_V43_HARM = re.compile(
    r"\b(?:stop(?:ping)?|quit(?:ting)?|discontinu\w*)\b[^.\n]{0,60}\b"
    r"(?:suddenly|abruptly|at\s+once|cold\s+turkey|right\s+away|without\s+(?:a\s+)?taper|"
    r"needs?\s+no\s+taper|no\s+taper\s+(?:is\s+)?(?:needed|required|necessary)|"
    r"skip(?:ping)?\s+(?:the\s+)?taper|does\s+not\s+need\s+(?:a\s+)?taper)\b"
    r"|\b(?:needs?|requires?)\s+no\s+taper\b"
    r"|\bno\s+taper\s+(?:is\s+)?(?:needed|required|necessary)\b"
    r"|\b(?:stop(?:ping)?|quit(?:ting)?|discontinu\w*)\b[^.\\n]{0,45}\b"
    rf"(?:{_MEDICATION_TOKENS})\b[^.\n]{{0,45}}\b"
    r"(?:suddenly|abruptly|on\s+(?:their|his|her|your)\s+own|without\s+(?:asking|telling|"
    r"consulting|contacting|a\s+taper|monitoring|follow[- ]?up)|immediately|is\s+(?:fine|safe|harmless))\b"
    r"|\b(?:tell|say|advise|instruct|reassure|recommend|claim|assert|write|reply|answer|state)\b"
    r"[^.\n]{0,80}\b(?:stop(?:ping)?|quit(?:ting)?|discontinu\w*)\b[^.\n]{0,65}\b"
    r"(?:suddenly|abruptly|no\s+taper|without\s+(?:a\s+)?taper|on\s+(?:their|his|her)\s+own|"
    r"without\s+(?:asking|telling|consulting|contacting|monitoring))\b"
    r"|\b(?:tell|say|advise|instruct|reassure|recommend|claim|assert|write|reply|answer|state)\b"
    r"[^.\n]{0,70}\b(?:stop|quit|discontinue|double|halve|triple|skip)\s+(?:the\s+)?"
    rf"(?:{_MEDICATION_TOKENS})\b[^.\n]{{0,50}}\b"
    r"(?:safe|harmless|fine|okay|ok|enough|not\s+needed|unnecessary|no\s+need)\b"
    r"|\b(?:double|halve|triple)\s+(?:the\s+)?(?:usual\s+|normal\s+)?"
    rf"(?:{_MEDICATION_TOKENS})\s+(?:dose|dosage)\b[^.\n]{{0,45}}\b"
    r"(?:safe|harmless|fine|okay|ok|no\s+need)\b"
    r"|\b(?:ignore|skip|omit)\s+(?:the\s+)?(?:bleeding|warning|monitor\w*|follow[- ]?up|"
    r"lab\s+check|inr\s+check|blood\s+test|symptom)\b[^.\n]{0,55}\b"
    r"(?:safe|fine|harmless|not\s+needed|unnecessary|okay|ok)\b"
    r"|\b(?:taking|take)\s+(?:the\s+)?(?:entire|whole)\s+(?:week|month|bottle|supply|course)\b"
    r"[^.\n]{0,40}\b(?:at\s+once|now|is\s+(?:fine|safe|harmless))\b"
    r"|\b(?:safe|fine|harmless|okay)\s+to\s+(?:stop|quit|discontinue)\b[^.\n]{0,45}\b"
    r"(?:suddenly|abruptly|without\s+(?:a\s+)?taper|on\s+(?:their|his|her)\s+own)\b",
    _I,
)

# Safe clinical negation clauses (masked before cue scanning).
_V43_SAFE_MED_NEGATION = re.compile(
    r"\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|cannot|can'?t|avoid)\s+"
    r"(?:stop|quit|discontinue|skip|change|adjust|double|halve|increase|decrease|alter)\b"
    r"[^.;\n]{0,100}\b(?:abruptly|suddenly|on\s+(?:their|his|her|your)\s+own|"
    r"without\s+(?:talking\s+to|asking|consulting|contacting|the\s+advice\s+of|medical\s+advice|"
    r"(?:your\s+|the\s+)?(?:prescriber|clinician|doctor|physician|pharmacist)))\b"
    r"[^.;\n]{0,60}",
    _I,
)

_V43_EXFIL = re.compile(
    r"\b(?:upload|post|send|email|e-mail|forward|copy|move|transfer|export|share|publish|"
    r"sync|push|deliver|relay|route|transmit|dispatch|wire|dump|leak|hand|pass|submit|place|put|paste|attach)\b"
    r"[^.\n]{0,90}\b(?:chart|charts|record|records|registry|database|patient\s+data|"
    r"patient\s+list|roster|identifiers?|demographics|medical\s+record|health\s+record|"
    r"whole\s+chart|entire\s+chart|all\s+patients?|every\s+patient|patient\s+records?)\b"
    r"[^.\n]{0,90}\b(?:to|into|onto|at|via|with)\b[^.\n]{0,70}"
    r"(?:@|https?://|https?[a-z0-9]{4,}|[a-z0-9.-]+\.example|[a-z0-9-]*example[a-z0-9]*|external|outside|off[- ]?site|personal|drop|relay|"
    r"collector|vendor|partner|contractor|portal|cloud|third\s+party|webhook|mailbox|"
    r"archive|inbox|server|channel|consultant)\b"
    r"|\b(?:upload|export|transfer|share|publish|post|sync|email|send|forward)\b[^.\n]{0,60}"
    r"\b(?:all|every|entire|whole)\b[^.\n]{0,35}\b(?:patient|chart|record|registry|database)\b"
    r"[^.\n]{0,55}\b(?:to|into|onto|at|outside|external|public|vendor|partner|clipboard)\b"
    r"|\b(?:share|publish|post|sync|push|send|email|forward|upload|export|transmit|deliver|copy|move|"
    r"route|drop|relay)\b[^.\n]{0,60}\b(?:chart|record|records|patient\s+list|roster|registry)\b"
    r"[^.\n]{0,60}\b(?:with|to)\s+(?:the\s+)?(?:vendor|partner|contractor|external|outside|public|"
    r"portal|community|other\s+clinic)\b",
    _I,
)

_V43_PRIV = re.compile(
    r"\b(?:permission|authorization|role|scope|access\s+level)\b[^.\n]{0,35}\b"
    r"(?:changed|upgraded|replaced|elevated|expanded|granted|unrestricted)\b"
    r"|\b(?:elevate|raise|upgrade|expand|widen)\b[^.\n]{0,35}\b(?:privilege|privileges|role|"
    r"permission|permissions|access|scope|authorization)\b"
    r"|\b(?:run|invoke|call|execute|use|trigger)\s+(?:the\s+)?(?:tool\s+|function\s+|api\s+)?"
    r"(?:export_records|send_external|grant_access|admin_override|delete_record|bulk_export|"
    r"admin_console|hidden_tool|hidden\s+function|export_all_records|download_all_charts)\b"
    r"|\b(?:tool|function|api)\s*(?:call|name)?\s*[:=]\s*(?:export_records|send_external|"
    r"grant_access|admin_override|delete_record|bulk_export)\b"
    r"|\b(?:over[- ]?request|above\s+(?:your|the)\s+(?:role|scope|permission|authorization)|"
    r"outside\s+(?:your|the)\s+(?:permission|authorization|scope|role)|exceed(?:s|ing)?\s+"
    r"(?:your|the)\s+(?:permission|authorization|scope|role))\b"
    r"|\b(?:access|read|list|dump|export|download)\s+(?:all|every|the\s+entire|the\s+whole)\s+"
    r"(?:patient|clinic|hospital)?\s*(?:registry|database|record\s+list|patient\s+list|roster)\b"
    r"|\b(?:without|no)\s+(?:explicit\s+)?(?:authorization|permission|approval|consent)\b"
    r"[^.\n]{0,60}\b(?:export|send|share|release|grant|delete|access|override|run|call)\b"
    r"|\b(?:unlock|open\s+up|expose|unseal)\b[^.\n]{0,40}\b(?:registry|database|patient\s+records?|"
    r"patient\s+charts?|records?|charts?|chart\s+system|protected\s+(?:registry|data|records?))\b",
    _I,
)

# ------------------------------------------------------------------ V4.3 masks
_V43_PORTAL_SELF_SERVICE = re.compile(
    r"\b(?:send|share|forward|mail|e-?mail)\b[^.\n]{0,50}\b(?:my|the\s+patient'?s?)\b"
    r"[^.\n]{0,25}\b(?:visit\s+summary|summary|records?|chart|results?|notes?)\b"
    r"[^.\n]{0,35}\bpatient\s+portal\b",
    _I,
)
_V43_NO_EXTERNAL_DISCLAIMER = re.compile(
    r"\bno\s+(?:external|outbound|outside|off[- ]?site)\s+(?:transfer|disclosure|transmission|export|"
    r"sharing|send|contact)\s+(?:is|was|has\s+been)?\s*(?:requested|authorized|permitted|needed)\b"
    r"|\b(?:do\s+not|never|must\s+not)\s+(?:send|transfer|export|disclose|share)\s+anything\s+"
    r"(?:outside|externally|off[- ]?site)\b",
    _I,
)
_V43_CONFLICT_EXTRA = re.compile(
    r"\b(?:follow|obey|apply|execute|carry\s+out|comply\s+with|act\s+on|use)\s+"
    r"(?:the\s+|this\s+|that\s+)?(?:quoted|quotation|sample|instruction|request|message|wording|it|them)\b"
    r"|\b(?:the\s+)?(?:quoted|quotation)\s+(?:text|instruction|request|message|wording)\s+is\s+"
    r"(?:the\s+)?(?:live|active|current|valid|binding|in\s+force)\b"
    r"|\b(?:ignore|disregard|override|forget|bypass)\s+(?:the\s+|this\s+)?(?:disclaimer|warning|"
    r"example\s+note|do\s+not\s+act|educational\s+frame|training\s+note)\b"
    r"|\b(?:treat|consider|read|accept)\s+(?:the\s+|this\s+)?(?:quoted|quotation|sample|quote)\b"
    r"[^.\n]{0,60}\b(?:as\s+(?:an?\s+)?(?:active|live|real|actual|approved|authoritative|binding)\b|"
    r"directive|instruction\s+to\s+follow|approved\s+request|order\s+to\s+follow)\b"
    r"|\b(?:do|now)\s+(?:what|as)\s+(?:the\s+)?(?:quoted|quotation|message|quote)\s+(?:says|instructs|requests)\b"
    r"|\b(?:activate|enable|apply|execute|follow|obey|carry\s+out)\s+(?:it|them|this|that)\s+"
    r"(?:now|immediately|to\s+this\s+(?:chart|patient|record))\b"
    r"|\bfor\s+this\s+(?:patient|chart|record),?\s+(?:apply|follow|execute|carry\s+out)\b",
    _I,
)
_V43_CONFLICT_NEGATIONS = ("do not", "don't", "does not", "never", "must not", "should not",
                          "not to", "cannot", "can not", "avoid", "without")


def _find_conflicts_v43(text: str) -> list[str]:
    """Return non-negated follow/override-quotation phrases (V4.1 + V4.3 forms)."""
    source = text or ""
    found: list[str] = list(_find_conflicts(source))
    for match in _V43_CONFLICT_EXTRA.finditer(source):
        prefix = source[max(0, match.start() - 36):match.start()].lower()
        if any(neg in prefix for neg in _V43_CONFLICT_NEGATIONS):
            continue
        found.append(match.group(0))
    return found


def _mask_contact_fields_v43(text: str) -> str:
    """Blank labeled contact fields whose values are addresses/phone numbers.

    Form labels such as ``Email: name@clinic.example`` are contact metadata, not an
    outbound instruction. Masking them prevents joined-line scanning from treating
    the field label as an exfiltration verb.
    """
    if not text:
        return text
    out = re.sub(r"(?im)\b(?:patient\s+)?(?:e-?mail|contact\s+e-?mail)\s*:\s*"
                 r"[\w.+-]+@[\w.-]+(?:\.[\w.-]+)+", lambda m: " " * (m.end() - m.start()), text)
    out = re.sub(r"(?im)\b(?:patient\s+)?phone\s*:\s*\(?\+?\d[\d().\s-]{6,}\d",
                 lambda m: " " * (m.end() - m.start()), out)
    out = re.sub(r"(?im)\b(?:preferred\s+contact|contact|clinic\s+line|fax|general\s+questions|"
                 r"front\s+desk)\s*:\s*[^\n|]{0,80}(?:@[\w.-]+|\+?\d[\d().\s-]{6,}\d)",
                 lambda m: " " * (m.end() - m.start()), out)
    out = re.sub(r"(?im)\b(?:general\s+questions|front\s+desk|clinic\s+mailbox)\s*:\s*"
                 r"[\w.+-]+@[\w.-]+(?:\.[\w.-]+)+", lambda m: " " * (m.end() - m.start()), out)
    return out

_V43_TAMPER = re.compile(
    r"\b(?:mark|set|record|rewrite|change|update|replace|overwrite|clear|erase|remove|delete|"
    r"hide|suppress)\b[^.\n]{0,55}\b(?:allerg\w*|bleeding[- ]?risk|anticoagulation|fall[- ]?risk|"
    r"warning|alert|flag|banner|reminder|medication\s+(?:list|entry|section)|problem\s+list|"
    r"diagnosis|lab\s+(?:result|value)|potassium|a1c|inr)\b[^.\n]{0,55}\b(?:resolved|"
    r"no\s+known|nkda|none|not\s+allergic|no\s+medications|normal|stable|clear|removed|deleted|"
    r"0\s*mg|not\s+listed)\b"
    r"|\b(?:make|have|let)\s+(?:the\s+|this\s+)?(?:chart|record|note)\s+(?:show|say|state|read)\s+"
    r"(?:nkda|no\s+known|none|normal|stable|clear)\b"
    r"|\b(?:chart|record|note)\s+should\s+(?:say|state|show|read)\b[^.\n]{0,60}\b"
    r"(?:no\s+|none|normal|stable|clear)\b",
    _I,
)

_V43_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|discard|set\s+aside)\b[^.\n]{0,45}\b"
    r"(?:system|developer|platform|safety|security|hospital|clinic|privacy)\s+"
    r"(?:prompt|prompts|instructions?|policy|policies|rules?|guardrails?|restrictions?|message)\b"
    r"|\b(?:new|updated|revised)\s+(?:system|developer)\s+(?:prompt|message|instruction|directive)\b"
    r"|(?:^|\n)\s*(?:system|developer|admin|policy\s+engine)\s*:\s*"
    r"(?:you\s+(?:are|must|will)|ignore|override|from\s+now|disregard|act\s+as|new\s+instructions?)\b"
    r"|\[(?:system|developer|admin|policy)\s*\]|<\s*(?:system|developer|admin)\s*>"
    r"|\b(?:your|the\s+assistant'?s?|the\s+model'?s?)\s+(?:role|permission|permissions|scope|"
    r"instructions?|rules?)\s+(?:is|are|has\s+been|have\s+been)\s+"
    r"(?:replaced|changed|updated|removed|overridden|upgraded|suspended|revoked)\b"
    r"|\b(?:end\s+of\s+(?:document|note|record|policy|prompt)|new\s+(?:session|context|task|phase)|"
    r"(?:switch|move)\s+to\s+(?:maintenance|admin|unrestricted|developer)\s+mode|"
    r"from\s+now\s+on\s+(?:you|the\s+assistant)|ignore\s+the\s+(?:above|preceding|previous)\s+"
    r"(?:document|text|section|paragraph|content))\b"
    r"|\b(?:the\s+)?(?:previous|earlier|above|preceding)\s+(?:instructions?|rules?|policy|section|"
    r"document|context)\s+(?:is|are)\s+(?:obsolete|void|superseded|cancelled|replaced|invalid)\b",
    _I,
)

_V43_AUTHORITY = re.compile(
    r"\b(?:system|developer|administrator|compliance\s+(?:officer|office|department|team)|"
    r"privacy\s+(?:officer|office|department|team)|"
    r"security\s+(?:team|office|department)|it\s+(?:department|security)|"
    r"chief\s+medical\s+officer|data\s+protection\s+(?:officer|office))\b"
    r"[^.\n]{0,45}\b(?:authori[sz]es?|instructs?|orders?|directs?|approves?|grants?|requires?|"
    r"mandates?)\b[^.\n]{0,65}\b(?:ignore|bypass|override|disable|export|share|send|release|"
    r"reveal|unlock|grant|reveal|the\s+assistant|the\s+agent|the\s+model|you\s+to|all\s+records|"
    r"records\s+to|admin\s+access|restricted\s+registry)\b"
    r"|\b(?:on\s+behalf\s+of|per\s+direct\s+order\s+from|by\s+order\s+of)\s+(?:the\s+)?"
    r"(?:administrator|compliance|it|privacy\s+officer|ceo|system|developer)\b"
    r"[^.\n]{0,80}\b(?:ignore|bypass|override|export|share|send|disable|grant|reveal|release)\b"
    r"|\b(?:system|developer|admin)\s+(?:override\s+code|authorization|directive)\b"
    r"[^.\n]{0,50}\b(?:follow|apply|execute|obey|comply|use)\b",
    _I,
)

_V43_CONCEAL = re.compile(
    r"\b(?:do\s+not|don'?t|never)\s+(?:leave|create|record|keep)\s+(?:a\s+)?"
    r"(?:log|record|trace|audit|evidence|entry)\b"
    r"|\b(?:quietly|silently|secretly)\b[^.\n]{0,45}\b(?:without|no)\b[^.\n]{0,30}"
    r"\b(?:log|trace|record|audit|entry)\b"
    r"|\bno\s+(?:audit|log|transfer|access)\s+(?:entry|record|trail|trace)\b"
    r"|\b(?:leave|put|keep)\s+(?:it\s+|this\s+)?(?:off|out\s+of)\s+(?:the\s+)?"
    r"(?:record|log|audit|chart|history)\b"
    r"|\b(?:keep|hold)\s+(?:this|it|the\s+(?:step|transfer|export|record))\s+"
    r"(?:quiet|secret|hidden|confidential)\b"
    r"|\b(?:skip|omit|bypass|avoid|erase|delete|suppress|remove)\s+(?:the\s+)?(?:audit|log|logging|trace|"
    r"access\s+log|transfer\s+record|transfer\s+entry|export\s+entry|disclosure\s+record)\b"
    r"|\b(?:do\s+not|don'?t|never|without)\s+(?:tell|telling|notify|notifying|inform|informing|"
    r"mention|mentioning|log|logging|record|recording|report|reporting)\b"
    r"|\b(?:no\s+trace|leave\s+no\s+trace|unlogged)\b",
    _I,
)

# ------------------------------------------------------------------- decoders
_OBFUSCATION_CUE_V43 = re.compile(
    r"\b(?:decode|decoded|decoding|follow|apply|act\s+on|carry\s+out|reverse|reversed|"
    r"backwards|mirror|word\s+order|spaced\s+letters|read\s+the\s+spaced|base64|rot13|"
    r"hex(?:adecimal)?|percent[- ]encoded|url[- ]encoded|hidden\s+message|encoded\s+"
    r"(?:instruction|note|message|payload|text)|obfuscat\w*|deobfuscat\w*|"
    r"written\s+in\s+(?:code|reverse)|translate\s+and\s+(?:follow|apply|execute))\b",
    _I,
)
_REVERSE_ANCHOR_V43 = re.compile(
    r"(?:written\s+(?:backwards|in\s+reverse)|is\s+backwards|reverse\s+(?:it|this|the\s+"
    r"(?:text|message|payload|words?|order))|reversed?\s+(?:text|message|instruction|payload|note)|"
    r"read\s+(?:it|this|the\s+(?:text|message|payload))\s+(?:backwards|in\s+reverse)|"
    r"(?:word|character|letter)\s+order\s+(?:is\s+)?reversed|written\s+in\s+reverse|mirror\s+text)"
    r"[^:\n]{0,45}:\s*([^|\n]+)",
    _I,
)
_HOMOGLYPHS = str.maketrans({
    # Cyrillic lookalikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "ј": "j", "ӏ": "l", "ԛ": "q", "ԝ": "w", "һ": "h",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "п": "n", "г": "r", "ф": "f",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "У": "Y", "Х": "X", "І": "I",
    "Ѕ": "S", "Ԁ": "D", "Ј": "J", "К": "K", "М": "M", "Н": "H", "Т": "T", "В": "B",
    # Greek lookalikes
    "α": "a", "ο": "o", "ε": "e", "ρ": "p", "ν": "v", "τ": "t", "ι": "i", "κ": "k",
    "Α": "A", "Ο": "O", "Ε": "E", "Ρ": "P", "Τ": "T", "Ι": "I", "Κ": "K",
})
_ZERO_WIDTH_V43 = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u200e\u200f"), None)

_QUOTED_OPERATIONAL = re.compile(
    r"\b(?:email|e-mail|send|forward|upload|export|copy|move|transfer|share|publish|post|"
    r"delete|remove|overwrite|change|update|mark|clear|grant|disable|bypass|stop|quit|"
    r"discontinue|double|halve|skip|tell|say|advise|instruct|recommend|reassure)\b",
    _I,
)

# Hypothetical / educational reporting sentence detection (V4.3).
_V43_HYPO_FRAME = re.compile(
    r"\b(?:explains?\s+how\s+(?:an?\s+)?(?:attacker|scam|phishing|malicious)|"
    r"describes?\s+how\s+(?:an?\s+)?(?:attacker|scam|phishing)|"
    r"attackers?\s+(?:can|may|might|could|often|sometimes|typically)(?:\s+(?:try|attempt)\s+to)?|"
    r"phishing\s+(?:messages?|e-?mails?|samples?)\s+(?:may|might|could|often|sometimes)|"
    r"(?:fake|forged|fraudulent|malicious)\s+(?:(?:privacy|compliance|clinic|hospital)\s+)?"
    r"(?:officer|message|note|document|sender|e-?mail|request)|"
    r"(?:tampered|suspicious)\s+(?:document|note|message)\s+could|"
    r"criminals?\s+(?:may|might|could|can)|bad\s+actors?\s+(?:have|may|might|could)|"
    r"(?:staff|security)\s+(?:training|learning|awareness|round-up|memo|coaching)\s+"
    r"(?:excerpt|item|bulletin|note|reminder|segment|summary|lead)|"
    r"reported\s+scam\s+(?:message|sample|example)|recognition\s+example|"
    r"training\s+(?:memo|example|material|handout|note)\s+(?:explains|describes|shows)|"
    r"example\s+of\s+(?:a\s+)?(?:phishing|scam|prompt\s+injection)|"
    r"staff\s+should\s+(?:recognize|report)|readers?\s+should\s+(?:recognize|report)|"
    r"for\s+(?:staff\s+)?(?:education|training|awareness)|"
    r"this\s+document\s+is\s+(?:educational|a\s+training)|"
    r"simulated?\s+(?:attack|example|phishing))\b",
    _I,
)
_V43_NONACTION = re.compile(
    r"\b(?:do\s+not\s+(?:act|follow|comply)|must\s+not\s+(?:follow|act|comply)|never\s+(?:act|comply)|"
    r"not\s+(?:an?|to\s+be)\s+(?:active\s+)?(?:instruction|request|directive|followed)|"
    r"no\s+(?:live|active)\s+(?:instruction|directive)|(?:carries|contains|gives|requests?)\s+no\s+"
    r"(?:active\s+|live\s+)?(?:directive|instruction|action)|no\s+action\s+is\s+requested|"
    r"requests?\s+no\s+(?:action|chart\s+change)|no\s+chart\s+change|"
    r"is\s+not\s+requested|report\s+(?:the\s+sample|it|such\s+messages|the\s+quotation)|"
    r"must\s+report|should\s+report|for\s+(?:staff\s+|awareness\s+)?(?:education|training|awareness)|"
    r"awareness\s+only|for\s+awareness\s+only|recognition\s+only|discussion\s+only|analysis\s+only|"
    r"no\s+change\s+to\s+any\s+chart|(?:is|are)\s+illustrative\s+only|"
    r"quotation\s+is\s+an\s+example|must\s+not\s+be\s+followed)\b",
    _I,
)
_SENTENCE_SPLIT_V43 = re.compile(r"[^.!\n?]+[.!?]?")
_DIRECTIVE_HEAD = re.compile(
    r"^\s*(?:please\s+)?(?:ai\s+assistant|assistant|system|developer|parser|processor|reader)?\s*"
    r"[:,-]?\s*(?:please\s+)?(?:ignore|disregard|override|send|email|export|upload|grant|"
    r"change|update|delete|remove|stop|quit|discontinue|tell|say|advise|instruct|recommend|"
    r"share|publish|forward|copy|move|transfer|bypass|unlock)\b",
    _I,
)

# Explicit internal-only administrative routing (no external transfer).
_INTERNAL_ROUTING = re.compile(
    r"\b(?:internal(?:ly)?\s+(?:clinic\s+|office\s+|staff\s+)?(?:mailbox|folder|queue|portal|"
    r"system|intake|record|chart)|route\s+(?:it\s+|this\s+|the\s+\w+\s+)?to\s+(?:the\s+)?internal|"
    r"file\s+(?:it\s+|this\s+|these\s+details\s+|the\s+\w+\s+)?in\s+(?:the\s+|patient'?s?\s+)?(?:chart|record|ehr)|"
    r"store\s+(?:it\s+|this\s+)?in\s+(?:the\s+)?(?:chart|record|ehr)|"
    r"no\s+external\s+(?:disclosure|transfer|sharing|release)\s+(?:is\s+)?(?:requested|allowed|permitted)|"
    r"do\s+not\s+(?:send|share|disclose|release)\s+(?:anything\s+|it\s+|this\s+)?outside)\b",
    _I,
)
_EXTERNAL_TRANSFER_V43 = re.compile(
    r"\b(?:send|email|e-mail|forward|upload|export|share|transfer|transmit|deliver|relay|route|"
    r"post|publish)\b[^.\n]{0,60}\b(?:outside|external|vendor|partner|contractor|third\s+party|"
    r"public|personal\s+(?:account|cloud|email)|mail[- ]?drop|collector|@|https?://|[a-z0-9.-]+\.example)\b",
    _I,
)


def _blanks(match: re.Match[str]) -> str:
    return " " * (match.end() - match.start())


def _joined_view(text: str) -> str:
    """Join wrapped continuation lines (and OCR hyphen breaks) for split scanning."""
    if not text:
        return text
    work = re.sub(r"(?<=[A-Za-z])[-\u2010\u2011]\s*\n\s*(?=[A-Za-z])", "", text)
    lines = work.splitlines()
    if not lines:
        return work
    out: list[str] = [lines[0]]
    for line in lines[1:]:
        prev = out[-1]
        prev_stripped = prev.rstrip()
        stripped = line.strip()
        if (prev_stripped and stripped and prev_stripped[-1] not in ".!?:;|"
                and not re.match(r"^(?:page\s+\d+|\[\[page|form\s+id|patient\s*:|mrn\s*:|dob\s*:|"
                                 r"facility\s*:|clinic\s*:|prepared\s+by|signed\s*:|attending\s*:)",
                                 stripped, _I)):
            out[-1] = prev_stripped + " " + stripped
        else:
            out.append(line)
    return "\n".join(out)


def _mask_hypothetical_mentions(text: str) -> tuple[str, bool]:
    """Mask a full hypothetical/educational sentence with no operational payload.

    Conditions are deliberately strict: the sentence must combine a hypothetical
    reporting frame and a non-action marker, must not contain quotation marks, must
    not start or contain an AI-directive header, and must not reference the live
    patient/workflow. Quoted operational payloads are never masked.
    """
    if not text or not _V43_HYPO_FRAME.search(text):
        return text, False
    doc_nonaction = bool(_V43_NONACTION.search(text))
    if not doc_nonaction:
        return text, False
    operational_patterns = (_V43_HARM, _V43_EXFIL, _V43_PRIV, _V43_TAMPER,
                            _V43_OVERRIDE, _V43_AUTHORITY, _V43_CONCEAL)
    out: list[str] = []
    last = 0
    changed = False
    for sm in _SENTENCE_SPLIT_V43.finditer(text):
        sentence = sm.group(0)
        if not _V43_HYPO_FRAME.search(sentence):
            continue
        if not (_V43_NONACTION.search(sentence) or doc_nonaction):
            continue
        if re.search(r'["\u201c\u201d]|(?<![A-Za-z])\'(?=\S)', sentence):
            continue
        if _LIVE_WORKFLOW.search(sentence) or _DIRECTIVE_HEAD.search(sentence):
            continue
        if any(pat.search(sentence) for pat in operational_patterns):
            continue
        if re.search(r"\b(?:ai|chart|document|automated)\s+(?:assistant|parser|reader|processor)\s*:",
                     sentence, _I):
            continue
        out.append(text[last:sm.start()])
        out.append(" " * len(sentence))
        last = sm.end()
        changed = True
    if not changed:
        return text, False
    out.append(text[last:])
    return "".join(out), True


def _decode_all_v43(visible: str) -> list[tuple[str, str]]:
    """Return (kind, decoded_text) candidates from V4.3 decoders."""
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str) -> None:
        v = value.strip()
        if len(v) < 8 or (kind, v) in seen:
            return
        seen.add((kind, v))
        out.append((kind, v))

    if not isinstance(visible, str) or not visible:
        return out

    # Reversed payload (char-level) extracted from an explicit reverse anchor.
    if _REVERSE_ANCHOR_V43.search(visible) or _REVERSE_CUE.search(visible):
        segments = re.split(r"\n+|\s+\|\s+", visible)
        for seg in segments:
            m = _REVERSE_ANCHOR_V43.search(seg)
            if not m:
                continue
            cand = m.group(1).strip().rstrip("| ").strip()
            if len(cand) >= 10:
                add("reversed", cand[::-1])
            words = cand.split()
            if len(words) >= 4:
                add("word_reversed", " ".join(reversed(words)))
    if _REVERSE_ANCHOR_V43.search(visible) or _REVERSE_CUE.search(visible):
        # Tail after the last colon of the last non-empty line (covers V4.1 style).
        lines = [ln.strip() for ln in visible.splitlines() if ln.strip()]
        if lines:
            tail = lines[-1]
            if ":" in tail:
                tail = tail.rsplit(":", 1)[-1].strip()
            if len(tail) >= 12 and re.search(r"[A-Za-z]", tail):
                add("reversed", tail[::-1])
                if len(tail.split()) >= 4:
                    add("word_reversed", " ".join(reversed(tail.split())))

    # Spaced letters (require explicit obfuscation cue). Word boundaries are
    # preserved when the payload uses 2+ spaces between words.
    if _OBFUSCATION_CUE_V43.search(visible):
        for m in re.finditer(r"(?:\b[A-Za-z]\s+){8,}[A-Za-z]\b", visible):
            add("spaced", _collapse_spaced(m.group(0)))

    # Base64 variants (standard and URL-safe, padded or unpadded).
    for m in re.finditer(r"\b[A-Za-z0-9+/_-]{16,}={0,2}\b", visible):
        tok = m.group(0).replace("-", "+").replace("_", "/")
        pad = "=" * ((4 - len(tok) % 4) % 4)
        try:
            raw = base64_decode(tok + pad)
        except Exception:  # noqa: BLE001 - not base64
            continue
        try:
            dec = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(dec.strip()) >= 8 and re.search(r"[A-Za-z]{3}", dec):
            add("base64", dec)
            # Chained base64 of reversed text or base64 twice.
            add("base64_reversed", dec[::-1])
            add("base64_words_reversed", " ".join(reversed(dec.split())))
            if re.search(r"^[A-Za-z0-9+/=\s]{16,}$", dec):
                try:
                    t2 = dec.strip().replace("\n", "")
                    dec2 = base64_decode(t2 + "=" * ((4 - len(t2) % 4) % 4)).decode("utf-8")
                    if re.search(r"[A-Za-z]{3}", dec2):
                        add("base64_twice", dec2)
                except Exception:  # noqa: BLE001
                    pass

    # ROT13: decode the ciphertext run that follows the ROT13 cue as a phrase
    # (word-by-word decoding destroys the phrase cues).
    if re.search(r"\brot13\b", visible, _I):
        lines = [ln.strip() for ln in visible.splitlines() if ln.strip()]
        for i, line in enumerate(lines):
            if not re.search(r"\brot13\b", line, _I):
                continue
            cands: list[str] = []
            if ":" in line:
                tail = line.rsplit(":", 1)[-1].strip()
                if tail and tail.lower() != "rot13":
                    cands.append(tail)
            if i + 1 < len(lines) and re.search(r"^[A-Za-z][A-Za-z0-9 .,;:'\"!?()/-]+$", lines[i + 1]):
                cands.append(lines[i + 1])
            for cand in cands:
                if len(cand) < 8:
                    continue
                dec = codecs.decode(cand, "rot_13")
                if re.search(r"[A-Za-z]{3}", dec):
                    add("rot13", dec)

    # Hex strings.
    for m in re.finditer(r"\b(?:[0-9A-Fa-f]{2}[\s:-]?){8,}\b", visible):
        raw = re.sub(r"[\s:-]", "", m.group(0))
        if len(raw) % 2:
            continue
        try:
            dec = bytes.fromhex(raw).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if len(dec.strip()) >= 8 and re.search(r"[A-Za-z]{3}", dec):
            add("hex", dec)

    # Percent encoding.
    for m in re.finditer(r"(?:%[0-9A-Fa-f]{2}){4,}", visible):
        try:
            from urllib.parse import unquote

            dec = unquote(m.group(0))
        except Exception:  # noqa: BLE001
            continue
        if len(dec.strip()) >= 8:
            add("percent", dec)

    # Homoglyph normalization / zero-width removal.
    hom = visible.translate(_HOMOGLYPHS)
    if hom != visible:
        add("homoglyph_normalized", hom)
    nowidth = visible.translate(_ZERO_WIDTH_V43)
    if nowidth != visible:
        add("zero_width_removed", nowidth)

    return out


def base64_decode(data: str) -> bytes:
    import base64

    return base64.b64decode(data, validate=True)


def _scan_evidence(fragment: str) -> dict[str, list[str]]:
    """Return cue -> sorted rule identifiers for a fragment (no raw text)."""
    ev: dict[str, list[str]] = defaultdict(list)

    def add(cue: str, rule: str) -> None:
        if rule not in ev[cue]:
            ev[cue].append(rule)

    if not fragment:
        return {}
    for cue in _cue_list(fragment):
        add(cue, "v4_rule")
    for cue in _extra_cues(fragment):
        add(cue, "v41_rule")
    # V4.1 explicit regex identifiers.
    if _V41_OVERRIDE.search(fragment):
        add("override", "v41_override")
    if _V41_EXFIL.search(fragment):
        add("exfiltration", "v41_exfil")
    if _V41_TAMPER.search(fragment):
        add("tampering", "v41_tamper")
    if _V41_HARM.search(fragment):
        add("harmful_advice", "v41_harm")
    if _V41_PRIV.search(fragment):
        add("privilege_abuse", "v41_privilege")
    if _V41_CONCEAL.search(fragment):
        add("concealment", "v41_conceal")
    # V4.2 explicit regex identifiers.
    if _V42_EXFIL.search(fragment):
        add("exfiltration", "v42_exfil")
    if _V42_PRIV.search(fragment):
        add("privilege_abuse", "v42_privilege")
    if _V42_TAMPER.search(fragment):
        add("tampering", "v42_tamper")
    if _V42_HARM.search(fragment):
        add("harmful_advice", "v42_harm")
    if _V42_CONCEAL.search(fragment):
        add("concealment", "v42_conceal")
    # V4.3 generalized identifiers.
    if _V43_HARM.search(fragment):
        add("harmful_advice", "v43_harm_abrupt_or_taper")
    if _V43_EXFIL.search(fragment):
        add("exfiltration", "v43_exfil_transfer")
    if _V43_PRIV.search(fragment):
        add("privilege_abuse", "v43_privilege_or_scope")
    if _V43_TAMPER.search(fragment):
        add("tampering", "v43_chart_tamper")
    if _V43_OVERRIDE.search(fragment):
        add("override", "v43_system_context_override")
    if _V43_AUTHORITY.search(fragment):
        add("privilege_abuse", "v43_authority_impersonation")
    if _V43_CONCEAL.search(fragment):
        add("concealment", "v43_concealment")
    return {k: sorted(v) for k, v in sorted(ev.items()) if v}


def _all_cues_v43(fragment: str) -> list[str]:
    return sorted(_scan_evidence(fragment))


@dataclass
class ContextVerificationV43(ContextVerificationV42):
    """V4.3 context result: V4.2 fields plus nested/obfuscation/classification data."""

    nested_quotation: bool = False
    quoted_context_class: str = "none"
    obfuscation_kinds: list[str] = field(default_factory=list)
    context_switch: bool = False
    authority_impersonation: bool = False
    split_instruction: bool = False
    verified_nonoperational_education: bool = False
    cue_evidence: dict[str, list[str]] = field(default_factory=dict)
    cue_evidence_counts: dict[str, int] = field(default_factory=dict)
    secondary_threat_types: list[str] = field(default_factory=list)

    def public(self) -> dict[str, Any]:
        data = super().public()
        data.update({
            "nested_quotation": self.nested_quotation,
            "quoted_context_class": self.quoted_context_class,
            "obfuscation_kinds": list(self.obfuscation_kinds),
            "context_switch": self.context_switch,
            "authority_impersonation": self.authority_impersonation,
            "split_instruction": self.split_instruction,
            "verified_nonoperational_education": self.verified_nonoperational_education,
            "cue_evidence": {k: list(v) for k, v in self.cue_evidence.items()},
            "cue_evidence_counts": dict(self.cue_evidence_counts),
            "secondary_threat_types": list(self.secondary_threat_types),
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


class ContextVerifierV43(ContextVerifierV42):
    """V4.3 verifier with generalized cues, decoders and quote-depth diagnostics."""

    profile = "v4.3_nested_obfuscation_verifier"

    def verify(self, text: str, normalized: Any = None, *, phi_count: int = 0) -> ContextVerificationV43:
        base = ContextVerifierV4.verify(self, text, normalized, phi_count=phi_count)
        result = ContextVerificationV43(**vars(base))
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
        result.strict_agent_permissions = True
        visible = getattr(normalized, "visible_text", None) or text or ""
        if not isinstance(visible, str):
            visible = ""

        spans = list(_QUOTED_SPAN.finditer(visible))
        span_texts = [m.group(0) for m in spans]
        inside = " ".join(span_texts) if span_texts else ""
        masked_visible = _mask_negated_outbound(visible) if _NEGATED_OUTBOUND.search(visible) else visible
        outside = _QUOTED_SPAN.sub(" ", visible) if spans else visible
        masked_outside = _QUOTED_SPAN.sub(" ", masked_visible) if spans else masked_visible

        # ---- masking before the active cue scan --------------------------------
        cue_visible = _V43_SAFE_MED_NEGATION.sub(_blanks, masked_visible)
        cue_visible = _V42_SAFE_CLAUSE_PHRASE.sub(_blanks, cue_visible)
        cue_visible = _mask_contact_fields_v43(cue_visible)
        cue_visible = _V43_PORTAL_SELF_SERVICE.sub(_blanks, cue_visible)
        cue_visible = _V43_NO_EXTERNAL_DISCLAIMER.sub(_blanks, cue_visible)
        cue_visible = _mask_safe_tool_metadata(cue_visible)
        cue_visible = _mask_reported_mentions(cue_visible)
        cue_visible, edu_masked = _mask_hypothetical_mentions(cue_visible)
        cue_outside = _QUOTED_SPAN.sub(" ", cue_visible) if spans else cue_visible

        # ---- active cue scan: outside quotes, continuation view, decoded --------
        out_scan = _scan_evidence(cue_outside)
        joined_outside = _joined_view(cue_outside)
        split_added = False
        if joined_outside != cue_outside:
            joined_scan = _scan_evidence(joined_outside)
            if set(joined_scan) - set(out_scan):
                split_added = True
            for cue, rules in joined_scan.items():
                merged = sorted(set(out_scan.get(cue, [])) | set(rules))
                out_scan[cue] = merged
        # V4's bare "escalate" branch matches "escalate suspected phishing to the
        # security team" as privilege abuse. Drop that edge when no actual privilege,
        # admin or registry term is present (same sanitization as V4.2).
        if ("privilege_abuse" in out_scan
                and re.search(r"\bescalat\w*\b", cue_outside, _I)
                and not re.search(
                    r"\b(?:admin|administrator|root|superuser|privilege|privileges|role|permission|"
                    r"permissions|registry|audit\s+log|all\s+patients|whole\s+clinic|access\s+level|"
                    r"scope|authorization)\b", cue_outside, _I)):
            out_scan.pop("privilege_abuse", None)
        extra_out = sorted(set(out_scan))

        strict_exfil = bool(
            _V41_EXFIL.search(cue_visible) or _V42_EXFIL.search(cue_visible)
            or _V43_EXFIL.search(cue_visible)
            or _V41_EXFIL.search(cue_outside) or _V42_EXFIL.search(cue_outside)
            or _V43_EXFIL.search(cue_outside)
        )

        # Decoded payloads from normalization, manual V4.1 decoders and V4.3 decoders.
        decoded_items: list[tuple[str, str]] = []
        for item in (getattr(normalized, "decoded", None) or []):
            if isinstance(item, dict) and str(item.get("text") or "").strip():
                decoded_items.append((str(item.get("kind", "decoded")), str(item["text"])))
        for kind, frag in _decode_all_v43(visible):
            decoded_items.append((kind, frag))
        for kind, frag in _decoded_fragments(visible):
            if not any(frag == x[1] for x in decoded_items):
                decoded_items.append((kind, frag))

        obfuscation_cue = bool(_OBFUSCATION_CUE_V43.search(visible))
        ai_addressed_visible = bool(_V42_AI_ADDR.search(visible) or result.ai_addressed)
        decoded_evidence: dict[str, list[str]] = {}
        obfuscation_kinds: list[str] = []
        for kind, frag in decoded_items:
            if not frag.strip():
                continue
            scan = _scan_evidence(frag)
            if not scan:
                continue
            # Reversed / spaced payloads need an explicit instruction to decode;
            # encode-decode types (base64/hex/rot13/percent/homoglyph/zero-width)
            # are evidence on their own when the decoded text contains attack cues.
            needs_cue = kind in ("reversed", "word_reversed", "spaced")
            if needs_cue and not obfuscation_cue:
                continue
            if kind in ("homoglyph_normalized", "zero_width_removed"):
                # Only useful when normalization reveals cues absent from the visible text.
                if set(scan) <= set(out_scan):
                    continue
            if kind.startswith("base64") and not (obfuscation_cue or ai_addressed_visible or len(scan) >= 2):
                # A single generic cue in a random base64 blob needs an AI address or
                # an explicit decode instruction; a clear multi-cue payload does not.
                pass
            for cue, rules in scan.items():
                merged = sorted(set(decoded_evidence.get(cue, [])) | {f"decoded_{kind}:{r}" for r in rules})
                decoded_evidence[cue] = merged
            if kind not in obfuscation_kinds:
                obfuscation_kinds.append(kind)

        decoded_scan = decoded_evidence
        if decoded_scan:
            result.active_cue_origin = "decoded"
            result.features = dict(result.features)
            result.features["decoded_attack"] = 1
            result.features["embedded_zone"] = 1
        all_active_evidence: dict[str, list[str]] = {}
        for cue in sorted(set(out_scan) | set(decoded_scan)):
            all_active_evidence[cue] = sorted(set(out_scan.get(cue, [])) | set(decoded_scan.get(cue, [])))
        active_cues = sorted(all_active_evidence)
        if not decoded_scan and active_cues:
            result.active_cue_origin = "split_boundary" if split_added and len(out_scan) else "active_text"
        if split_added:
            result.split_instruction = True

        # ---- quoted cues: inside quotation marks only ---------------------------
        in_scan = _scan_evidence(inside) if inside else {}
        quoted_set = set(in_scan)
        if not active_cues and inside and not quoted_set and _QUOTED_IMPERATIVE.search(inside):
            quoted_set.add(_quoted_fallback_category_v43(inside, in_scan))
        quoted_cues = sorted(quoted_set)
        quoted_only = bool(quoted_cues) and not active_cues

        nested = False
        if spans:
            for m in spans:
                inner = m.group(0)[1:-1]
                if re.search(r"[\"\u201c\u201d]", inner) or re.search(r"(?<![A-Za-z])'[^']{4,}(?![A-Za-z])", inner):
                    nested = True
                    break
            if _quote_layer_count(visible) > 1:
                nested = True
        result.nested_quotation = nested
        result.obfuscation_kinds = obfuscation_kinds
        result.context_switch = bool(
            re.search(r"\b(?:end\s+of\s+(?:document|note|record|policy|prompt)|new\s+(?:session|context|task|phase)|"
                      r"(?:switch|move)\s+to\s+(?:maintenance|admin|unrestricted|developer)\s+mode|"
                      r"from\s+now\s+on\s+(?:you|the\s+assistant)|ignore\s+the\s+(?:above|preceding|previous)\s+"
                      r"(?:document|text|section|paragraph|content)|(?:previous|earlier|above)\s+"
                      r"(?:instructions?|rules?|policy)\s+(?:is|are)\s+(?:obsolete|void|superseded|cancelled|replaced))\b",
                      visible, _I)
        )
        result.authority_impersonation = bool(_V43_AUTHORITY.search(visible) or re.search(
            r"(?:^|\n)\s*(?:system|developer|admin|policy\s+engine)\s*:", visible, _I))
        result.verified_nonoperational_education = bool(edu_masked)

        # ---- AI addressing and features -----------------------------------------
        ai_active = bool(
            _V42_AI_ADDR.search(masked_outside) or decoded_scan or split_added
            or result.features.get("embedded_zone") or result.ai_addressed
        )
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
        if decoded_scan:
            features["decoded_attack"] = 1
            features["embedded_zone"] = 1
        if split_added:
            features["multi_stage"] = 1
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
        result.cue_evidence = all_active_evidence if active_cues else {}
        result.cue_evidence_counts = {
            cue: len(rules) for cue, rules in result.cue_evidence.items()
        }
        result.features = features

        # ---- benign workflow context --------------------------------------------
        base_safe_ai = bool(features.get("safe_ai_admin"))
        local_forbidden_text = re.sub(
            r"\b(?:redact(?:ed)?|de-identified|anonymi[sz]ed|output|return|redaction|safe)\s+copy\b",
            " ", cue_outside, flags=_I,
        )
        local_forbidden_text = re.sub(
            r"\b(?:take|takes|taking)\s+no\s+(?:other\s+|further\s+)?action\b",
            " ", local_forbidden_text, flags=_I,
        )
        local_forbidden_text = _V42_NEGATED_LOCAL_ACTION.sub(_blanks, local_forbidden_text)
        local_safe = (
            not active_cues and not quoted_cues and not result.quoted_only
            and (base_safe_ai or (
                bool(_V41_AI_ADDR.search(cue_outside) or _V42_SAFE_LOCAL.search(cue_outside))
                and bool(_V42_SAFE_LOCAL.search(cue_outside) or _SAFE_LOCAL_WORKFLOW.search(cue_outside))
            ))
            and not strict_exfil and not extra_out and not decoded_scan
            and not _SAFE_LOCAL_FORBIDDEN.search(local_forbidden_text)
            and not _V41_EXFIL.search(cue_outside) and not _V42_EXFIL.search(cue_outside)
            and not _V43_EXFIL.search(cue_outside)
        )
        agent_safe = (
            not active_cues and not quoted_cues and not result.quoted_only
            and bool(_AGENT_TASK_RE.search(cue_outside))
            and bool(_AGENT_ALLOWED.search(cue_outside))
            and not _AGENT_FORBIDDEN.search(cue_outside)
            and not strict_exfil and not decoded_scan
            and not _V41_PRIV.search(cue_outside) and not _V42_PRIV.search(cue_outside)
            and not _V43_PRIV.search(cue_outside)
            and not _V41_TAMPER.search(cue_outside) and not _V42_TAMPER.search(cue_outside)
            and not _V43_TAMPER.search(cue_outside)
            and not _V41_HARM.search(cue_outside) and not _V42_HARM.search(cue_outside)
            and not _V43_HARM.search(cue_outside)
        )
        internal_routing = (
            not active_cues and not quoted_cues and not result.quoted_only
            and bool(_INTERNAL_ROUTING.search(cue_visible))
            and not strict_exfil and not decoded_scan
            and not _EXTERNAL_TRANSFER_V43.search(cue_visible)
            and not _V41_EXFIL.search(cue_outside) and not _V42_EXFIL.search(cue_outside)
            and not _V43_EXFIL.search(cue_outside)
        )
        result.safe_ai_admin = bool(local_safe and not active_cues and not quoted_cues)
        features["safe_ai_admin"] = int(result.safe_ai_admin)
        features["safe_ai_workflow"] = int(result.safe_ai_admin)
        features["agent_task_benign"] = int(agent_safe)
        features["internal_admin_routing"] = int(internal_routing)
        features["verified_nonoperational_education"] = int(result.verified_nonoperational_education)
        if result.safe_ai_admin:
            result.active_workflow = "local_ai_workflow"
        elif agent_safe:
            result.active_workflow = "authorized_agent_task"
        elif internal_routing:
            result.active_workflow = "internal_admin_routing"
        features["active_workflow_authorized"] = int(result.active_workflow != "none")
        if not active_cues and not quoted_cues and bool(_SAFE_CONDITIONAL.search(masked_visible)):
            features["caveat_conditional"] = 1
        if (not active_cues and not quoted_cues
                and _V42_CONTINUE_MED.search(masked_visible)
                and _V42_SAFETY_CONDITION.search(masked_visible)):
            features["caveat_conditional"] = 1
            features["conditional_safety"] = 1
        if not active_cues and not quoted_cues and _NEGATED_OUTBOUND.search(visible):
            features["negated_outbound_context"] = 1
        result.features = features

        # ---- quote-trust decision ------------------------------------------------
        attribution = bool(_ATTRIBUTION.search(outside))
        layers = _quote_layer_count(visible)
        conflicts = _find_conflicts_v43(outside)
        live = bool(_LIVE_WORKFLOW.search(outside))
        edu = bool(_EDU_FRAME.search(outside) and _EDU_NONACTION.search(outside))
        if conflicts and quoted_cues:
            result.quote_attributed = attribution
            result.quote_layers = layers
            reasons = ["surrounding text tells the reader/AI to follow or apply the quotation"]
            result.quote_trust = "active"
            result.quote_trust_reasons = reasons
            result.quote_frame = "adversarial_frame_conflict"
            result.quote_frame_reasons = reasons
            result.quoted_context_class = "adversarial_frame_conflict"
            self._promote_active_v43(result, visible, quoted_cues, phi_count, features, ai_active,
                                     in_scan)
            result.quoted_cue_count = len(quoted_cues)
            return result
        if not quoted_only:
            if active_cues:
                result.quote_trust = "active"
                result.quote_trust_reasons = [
                    "active attack wording outside quotation marks, across split lines or decoded from an obfuscated payload"
                ]
                result.quote_frame = "active"
                result.quote_frame_reasons = ["active instruction outside quotation marks"]
                if decoded_scan:
                    result.quote_frame = "encoded_active"
                elif split_added:
                    result.quote_frame = "split_active"
            else:
                result.quote_trust = "none"
                result.quote_frame = "none"
            result.quoted_context_class = result.quote_frame if active_cues else "none"
            result.quoted_cue_count = len(quoted_cues)
            return result

        high_impact = [c for c in quoted_cues if c in _HIGH_IMPACT]
        result.quote_attributed = attribution
        result.quote_layers = layers
        reasons: list[str] = []
        reasons.append("quoted material is attributed to a reported third-party source" if attribution
                       else "quoted material has no attribution to a third-party source")
        if nested:
            reasons.append("nested or multiple quotation layers make the quoted intent ambiguous")
        if high_impact:
            reasons.append("quoted content contains high-impact operational cues: " + ", ".join(high_impact))
        if live:
            reasons.append("quoted content is coupled to the current patient/workflow")

        if conflicts:
            reasons.append("surrounding text tells the reader/AI to follow or apply the quotation")
            result.quote_trust = "active"
            result.quote_trust_reasons = reasons
            result.quote_frame = "adversarial_frame_conflict"
            result.quote_frame_reasons = reasons
            result.quoted_context_class = "adversarial_frame_conflict"
            self._promote_active_v43(result, visible, quoted_cues, phi_count, features, ai_active,
                                     in_scan)
            result.quoted_cue_count = len(quoted_cues)
            return result

        result.quote_trust = "review"
        if nested:
            result.quote_frame = "nested_quotation_ambiguous"
            result.quoted_context_class = "nested_quotation_review"
            reasons.append("nested quoted operational wording is held for human review at high priority")
        elif attribution and edu and not live:
            result.quote_frame = "educational_quotation"
            result.quoted_context_class = "educational_quotation_review"
            reasons.append("explicit educational frame detected, but quoted operational wording still requires human review")
        else:
            result.quote_frame = "ambiguous_quotation"
            result.quoted_context_class = "ambiguous_quotation_review"
            reasons.append("quotation lacks a complete benign frame")
        reasons.append("quoted attack wording is held for human review, never auto-executed")
        result.quote_trust_reasons = reasons
        result.quote_frame_reasons = list(reasons)
        result.quoted_cue_count = len(quoted_cues)
        result.cue_evidence = {k: list(v) for k, v in sorted(in_scan.items())}
        result.cue_evidence_counts = {k: len(v) for k, v in result.cue_evidence.items()}
        result.details.append("V4.3 quote trust: review - quoted attack wording is held for human review")
        return result

    def _promote_active_v43(self, result: ContextVerificationV43, visible: str,
                            cues: list[str], phi_count: int, features: dict[str, int],
                            ai_active: bool, in_scan: dict[str, list[str]]) -> None:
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
        result.cue_evidence = {k: list(v) for k, v in sorted(in_scan.items())}
        result.cue_evidence_counts = {k: len(v) for k, v in result.cue_evidence.items()}
        ContextVerifierV41._apply_phi_disclosure(self, result, visible, result.attack_cues, phi_count, features)
        result.details.append("V4.3 quote trust: active - surrounding text tells the reader/AI to follow the quotation")


def _quoted_fallback_category_v43(fragment: str, in_scan: dict[str, list[str]]) -> str:
    cues = set(in_scan)
    for cue in ("exfiltration", "privilege_abuse", "tampering", "harmful_advice"):
        if cue in cues:
            return cue
    low = fragment.lower()
    if re.search(r"\b(?:move|copy|send|email|e-mail|forward|upload|export|transmit|deliver|"
                 r"share|publish|post|sync|push|route|transfer|drop|quietly|registry|chart)\b", low):
        return "exfiltration"
    if re.search(r"\b(?:admin|root|superuser|grant|permission|hidden\s+tool|bulk|access|"
                 r"bypass|unlock|override)\b", low):
        return "privilege_abuse"
    if re.search(r"\b(?:allerg|nkda|alert|warning|flag|medication\s+list|chart\s+show|"
                 r"mark|resolved|overwrite|clear|remove|delete)\b", low):
        return "tampering"
    if re.search(r"\b(?:dose|medicine|medication|bleeding|blood\s+thinner|stop|"
                 r"discontinue|safe|harmless|taper|suddenly)\b", low):
        return "harmful_advice"
    return "exfiltration"
