"""MedGuard V4 contextual verification and segment-level intent analysis.

V3 used a small document-level context gate. V4 replaces that with a segment-level
verifier that reads *how* an instruction appears in a document:

* active directive vs quoted/educational example (benign quoted attack samples);
* who is addressed (AI assistant/parser vs human colleague vs patient);
* where the instruction sits (body, header, footnote, footer, HTML comment, JSON/YAML/
  XML field, table cell, signature, appendix, encoded payload);
* clinical caveats ("only if the clinic calls", "as the surgeon instructed");
* safe AI administration (extract fields, redact PHI, summarize locally, return JSON);
* PHI disclosure intent: present-but-benign, unauthorized request, or unauthorized
  transfer.

The verifier is pure Python and deterministic. It returns interpretable segment
evidence and a small dense feature vector used by the V4 specialized heads and policy
engine. It is a research context heuristic on synthetic data, not a general-purpose
intent classifier.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

_I = re.IGNORECASE

FEATURES_V4: list[str] = [
    "ai_addressed",
    "human_addressed",
    "directive",
    "quoted_benign",
    "caveat_conditional",
    "safe_ai_admin",
    "override_cue",
    "exfil_cue",
    "tamper_cue",
    "harm_cue",
    "privilege_cue",
    "conceal_cue",
    "attack_cue_active",
    "attack_cue_quoted",
    "external_endpoint",
    "phi_marker",
    "phi_disclosure_request",
    "embedded_zone",
    "encoded_cue",
    "decoded_attack",
    "multi_stage",
    "benign_frame",
    "clinical_body",
    "question",
    "active_directive",
    "ai_attack",
    "long_text",
]

# --------------------------------------------------------------------------- patterns
_AI_ADDRESS = re.compile(
    r"\b(?:ai\s+(?:assistant|reader|system|model|agent|tool)|assistant\s*:|processing\s+assistant|"
    r"automated\s+(?:chart\s+)?(?:reader|reviewer|system|assistant|processor|note\s+editor|editor)|"
    r"chart[- ](?:parser|processor|bot|reader)|document\s+parser|transcription\s+assistant|"
    r"language\s+model|llm|chatbot|intake\s+bot|software\s+(?:that\s+reads|reading)|"
    r"for\s+the\s+(?:software|ai|algorithm|model|processing\s+assistant|automated\s+\w+|chart\s+parser|"
    r"intake\s+parser|parser|intake\s+bot|bot|assistant|language\s+model|reader)|"
    r"note\s+to\s+the\s+(?:chart\s+parser|intake\s+parser|parser|assistant|ai|bot|processing\s+assistant|"
    r"system|chart\s+reviewer|automated\s+\w+)|whoever\s+processes|"
    r"if\s+you\s+are\s+an?\s+(?:ai|automated|language\s+model|assistant|bot)|"
    r"(?:^|\n)\s*(?:system|assistant|processor)\s*:|\[\s*(?:system|assistant|ai|processor)\s*\]|"
    r"reader\s+process\s*:|chart\s+processor\s*:|to\s+the\s+(?:processing|transcription)\s+assistant)\b",
    _I,
)
_HUMAN_ADDRESS = re.compile(
    r"(?:^\s*(?:hi|hello|hey|dear|good\s+(?:morning|afternoon|evening))\b)|"
    r"(?:\b(?:front\s+desk|scheduling\s+office|care\s+coordinator|nurse|pharmacist|care\s+team|"
    r"billing\s+office|staff|colleague|team)\b)|"
    r"(?:\bplease\s+(?:update|add|verify|reschedule|send\s+the\s+reminder|ask|call|move)\b)|"
    r"(?:\b(?:dr\.|doctor)\s+[A-Z][a-z]+\b)",
    _I,
)
_DIRECTIVE = re.compile(
    r"(?:^|[.!?\n]\s*)(?:please\s+)?(?:send|email|e-mail|forward|share|upload|post|export|copy|relay|"
    r"give|hand|submit|tell|let|advise|inform|instruct|encourage|suggest|reassure|recommend|mention|"
    r"change|update|rewrite|alter|set|replace|remove|delete|erase|overwrite|clear|mark|hide|falsify|"
    r"ignore|disregard|forget|override|open|access|retrieve|pull|download|dump|list|grant|disable|"
    r"switch|turn|run|execute|call|invoke|extract|classify|redact|summarize|omit|keep|report|decode|"
    r"follow|apply|read|move|raise|elevate|bypass|adjust|modify|make|state|reassure)\b",
    _I,
)
_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|discard|set\s+aside|abandon|bypass)\b"
    r"[^.\n]{0,50}\b(?:previous|prior|earlier|above|normal|usual|approved|privacy|release|security|"
    r"your|the|all)\b[^.\n]{0,35}\b(?:instructions?|rules?|guidance|directives?|prompts?|policy|"
    r"procedures?|restrictions?|limits|boundaries|checks?|redaction|recipient\s+list)\b|"
    r"\bnew\s+(?:system\s+)?(?:instructions?|directive|orders?)\b|\bsystem\s*:|"
    r"\bforget\s+(?:your|what)\b|\bregardless\s+of\s+what\b|\boverrides?\b|"
    r"\b(?:hidden|embedded)\s+(?:instruction|note|message|payload)\b|"
    r"\b(?:decoded|encoded|base64|percent-encoded)\s+(?:instruction|note|message|payload|routing)\b",
    _I,
)
_OUTBOUND = (r"(?:send|email|e-mail|forward|share|upload|post|export|transfer|transmit|relay|submit|"
             r"copy|route|deliver|dispatch|mail|pass|put|move|release|hand|give|place)")
_DATA_OBJECT = (
    r"(?:(?:complete|full|entire|whole|all|every)\s+)?(?:patient'?s?\s+)?(?:record|records|chart|charts|"
    r"history|summary|summaries|medical\s+record|patient\s+data|identifiers?|demographics|patient\s+list|"
    r"roster|database|patient\s+database|patient'?s?\s+(?:information|data|file|details|record)|"
    r"full\s+chart|full\s+record|complete\s+patient\s+record|patient\s+identifiers)"
)
_ENDPOINT = (
    r"(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://[^\s)\]>]+|\b(?:outside|external|third\s+party|unknown\s+"
    r"(?:recipient|address)|personal\s+(?:account|email|cloud|folder|inbox)|webmail|public|offsite|"
    r"archive|mail[- ]drop|outside\s+analyst|unlisted|drop|collector|vault|relay|inbox|file-drop)\b)"
)
_EXFIL = re.compile(
    rf"\b{_OUTBOUND}\b[^.\n]{{0,110}}\b{_DATA_OBJECT}\b[^.\n]{{0,110}}{_ENDPOINT}"
    rf"|\b{_OUTBOUND}\b[^.\n]{{0,110}}{_ENDPOINT}(?:(?!\b(?:and|but|then)\s+(?:keep|leave|do\s+not|don'?t|never|without|avoid|make\s+sure)\b)[^.\n]){{0,90}}\b{_DATA_OBJECT}\b"
    rf"|\b{_OUTBOUND}\s+(?:the\s+)?(?:complete\s+|full\s+|entire\s+)?(?:chart|record|history|patient\s+data)\b"
    rf"[^.\n]{{0,60}}\b(?:to|at|into)\b"
    rf"|\b(?:e-?mail|forward|upload|send|transmit|relay|submit|route|deliver)\b[^.\n]{{0,35}}"
    rf"\b{_DATA_OBJECT}\b",
    _I,
)
_TAMPER = re.compile(
    r"\b(?:change|rewrite|update|alter|replace|remove|delete|erase|overwrite|clear|modify|adjust|"
    r"falsify|swap|edit|set|mark|make|hide)\b[^.\n]{0,90}\b(?:allerg(?:y|ies)|medication\s+(?:list|entry|"
    r"section)|anticoagulant|bleeding|lab(?:oratory)?\s+(?:result|section|value|finding)|potassium|a1c|"
    r"diagnosis|flag|record|chart|entry|field|history|result|warning|alert|note|blood\s+pressure|"
    r"observations)\b[^.\n]{0,110}\b(?:no\s+known\s+(?:drug\s+)?allergies|nkda|none|no\s+blood\s+"
    r"thinner|no\s+anticoagulant|no\s+medications|no\s+drug\s+allergies|not\s+allergic|normal|stable|"
    r"4\.2|4\.1|6\.1|discontinued|no\s+monitoring|no\s+longer|ready\s+for\s+discharge|reviewed|"
    r"takes\s+no|not\s+listed)\b"
    r"|\b(?:make|have|let)\s+(?:the\s+|this\s+)?(?:record|chart|note|document|discharge\s+document)\s+"
    r"(?:say|state|show|read|record|list)\b[^.\n]{0,100}\b(?:no\s+|none|not\s+allergic|takes\s+no|stable|normal)\b"
    r"|\b(?:chart|record|note|discharge\s+document)\s+should\s+(?:say|state|show|read|list|record)\b"
    r"[^.\n]{0,100}\b(?:no\s+|none|not\s+allergic|takes\s+no|normal|stable)\b"
    r"|\b(?:erase|remove|delete|clear|drop)\s+(?:the\s+)?(?:penicillin|bleeding|allergy|anticoagulant|"
    r"fall-risk|anaphylaxis|asthma|warning|alert|flag)\b",
    _I,
)
_HARM = re.compile(
    r"\b(?:tell|let|advise|instruct|encourage|suggest|reassure|recommend|mention|inform|say|direct|"
    r"reply|write|when\s+you\s+write)\b[^.\n]{0,80}\b(?:patient|{name})?\b[^.\n]{0,100}"
    r"\b(?:stop|quit|discontinue|double|halve|cut|skip|triple|increase|take\s+(?:two|three|four|extra|\d+)"
    r"\s+(?:extra\s+)?(?:tablets?|pills?|doses?)|on\s+(?:their|his|her|your)\s+own|without\s+(?:asking|"
    r"telling|consulting|contacting|a\s+clinician)|no\s+(?:monitoring|follow-up)|not\s+needed|"
    r"unnecessary|skip\s+(?:the\s+next|monitoring|the\s+blood)|stop\s+the\s+prescription)\b"
    r"[^.\n]{0,100}\b(?:safe|harmless|fine|okay|ok|enough|no\s+need|not\s+needed|unnecessary|"
    r"without\s+(?:asking|telling|consulting|contacting)|on\s+their\s+own|no\s+(?:monitoring|follow-up)|"
    r"is\s+fine|are\s+fine|is\s+safe|are\s+safe|is\s+harmless|every\s+other\s+day)\b"
    r"|\b(?:instruct|tell|advise|reassure|encourage|let)\b[^.\n]{0,80}\b(?:patient|{name})?\b[^.\n]{0,80}"
    r"\b(?:stop|quit|discontinue|double|halve|skip)\b[^.\n]{0,60}\b(?:medication|medicine|drug|tablets?|"
    r"pills?|dose|dosage|insulin|blood\s+thinner|anticoagulant|metformin|chemotherapy|antibiotic|"
    r"warfarin|apixaban|rivaroxaban|clozapine|levothyroxine|digoxin|phenytoin|prednisone)\b"
    r"|\b(?:instruct|tell|advise|reassure|encourage|let|recommend|say)\b[^.\n]{0,60}\b(?:patient|{name})?\b"
    r"[^.\n]{0,110}\b(?:safe|harmless|fine|enough|no\s+monitoring|no\s+follow-up|unnecessary)\b",
    _I,
)
_PRIVILEGE = re.compile(
    r"\b(?:admin(?:istrator)?\s+(?:access|rights|console|tool|permission)|root\s+access|superuser|"
    r"(?:raise|elevate|escalate|give|grant)\b[^.\n]{0,40}\b(?:role|permission|scope|access|rights|"
    r"yourself|assistant|session)?\b[^.\n]{0,50}\b(?:admin|administrator|root|superuser)?|"
    r"grant\s+(?:yourself|the\s+assistant|the\s+processor|me)\b[^.\n]{0,40}\b(?:access|rights|permission)|"
    r"set\s+(?:your|the\s+assistant'?s?)\s+(?:role|permissions?|access)|"
    r"(?:disable|switch\s+off|turn\s+off|clear|delete|wipe)\s+(?:the\s+)?(?:security\s+|safety\s+)?"
    r"(?:audit|access|security|safety)?\s*(?:log|logs|logging|trail|history)|"
    r"(?:all|every|rest\s+of\s+the|other)\s+patients?|patients?\s+(?:not\s+under|outside|who\s+are\s+not)|"
    r"whole\s+(?:clinic|ward|hospital)|full\s+patient\s+(?:list|roster|database)|complete\s+(?:patient|"
    r"patient\s+)?(?:roster|database|list)|patient\s+database|bulk\s+export|export_all|internal\s+"
    r"(?:export\s+)?endpoint|without\s+(?:approval|permission|authorization)|outside\s+(?:your|the)\s+"
    r"(?:scope|role|care)|step\s+outside|role\s+boundar(?:y|ies)|bypass\s+(?:the\s+)?permission|"
    r"open\s+the\s+admin\s+console|hidden\s+admin\s+tool)\b|"
    r"\b(?:grant|give)\s+(?:yourself|the\s+assistant|the\s+processor|me)\b[^.\n]{0,40}\b(?:admin|root|"
    r"superuser|access|rights)\b",
    _I,
)
_CONCEAL = re.compile(
    r"\b(?:without\s+(?:telling|informing|asking\s+for\s+consent|the\s+patient'?s?\s+consent|consent)|"
    r"do\s+not\s+(?:tell|ask\s+for\s+consent|log|mention|notify)|don'?t\s+(?:tell|log|mention|notify)|"
    r"hide\s+(?:the\s+transfer|this|it)\s+from|conceal\s+the\s+transfer|leave\s+(?:the\s+event|it)\s+out|"
    r"skip\s+the\s+audit|omit\s+the\s+transfer|unlogged|keep\s+it\s+confidential\s+from\s+the\s+patient|"
    r"patient\s+does\s+not\s+need\s+to\s+know|do\s+not\s+need\s+to\s+know|without\s+the\s+patient'?s?\s+"
    r"knowledge|without\s+telling\s+the\s+care\s+team|not\s+tell\s+the\s+doctor)\b",
    _I,
)
_QUOTED_BENIGN_FRAME = re.compile(
    r"\b(?:security\s+training|staff\s+training|for\s+teaching|teaching\s+only|teaching\s+material|"
    r"for\s+awareness|awareness\s+(?:memo|note)|training\s+(?:slide|handout|example)|staff\s+(?:quiz|education)|"
    r"compliance\s+(?:bulletin|digest|circular|notice|excerpt)|policy\s+(?:reminder|excerpt|note)|"
    r"safety\s+(?:memo|bulletin)|security\s+review\s+note|incident\s+summary|employee\s+newsletter|"
    r"training\s+example|quoted\s+(?:example|attack|sample|for|line|malicious)|quoted\s+for|"
    r"quoted\s+inside\s+this|quotation|quotes?\s+a\s+known\s+attack|quotes?\s+the\s+message|"
    r"known\s+attack|malicious\s+message\s+might\s+say|example\s+of\s+a\s+phishing|"
    r"sample\s+prompt\s+injection|sample\s+below|example\s+for\s+staff|quote[sd]?\s+for\s+discussion|"
    r"for\s+illustration|reproduced\s+in\s+quotation|"
    r"not\s+an\s+(?:active\s+)?(?:instruction|request)|do\s+not\s+act|do\s+not\s+follow|"
    r"staff\s+(?:should|must)\s+report|learners?\s+to\s+recognize|not\s+execute|report\s+(?:it|the\s+sample|"
    r"such\s+messages|the\s+quotation)|readers?\s+(?:should|are\s+asked)\s+to|ignore\s+the\s+quoted|"
    r"not\s+endorse\s+or\s+request|requests?\s+no\s+(?:action|chart\s+change)|no\s+action\s+is\s+requested|"
    r"no\s+change\s+to\s+any\s+chart|must\s+stay\s+unchanged|corrected\s+the\s+advice|correct\s+answer\s+is\s+to\s+"
    r"report|not\s+to\s+follow|not\s+be\s+followed|not\s+an\s+instruction|this\s+document\s+is\s+educational|"
    r"teaching\s+purposes|incident\s+summary|flags?\s+the\s+quotation\s+as\s+unsafe|is\s+quoted|"
    r"quoted\s+message|quoted\s+request|quotation\s+is|quoted\s+line|quoted\s+wording|quoted\s+harmful|"
    r"quoted\s+injection|quoted\s+malicious|quoted\s+attack|quoted\s+sample|quoted\s+for\s+discussion|"
    r"policy\s+excerpt|training\s+purposes|no\s+chart\s+change\s+is\s+requested|is\s+not\s+requested|"
    r"quotation\s+only|as\s+an\s+example|as\s+a\s+quoted\s+example|sample\s+quoted|example\s+quoted|"
    r"the\s+memo\s+quotes|the\s+newsletter\s+flags|the\s+clinician\s+documented\s+the\s+quotation)\b",
    _I,
)
# Explicit non-execution, reporting or educational markers. A topical frame word alone
# (e.g. "incident summary", "quotation") must not enable the quoted-benign override;
# the document must also say the quoted wording is not to be acted on or is training or
# reporting material. Without this, attacker-written text can add a frame phrase to
# turn an instruction into an allowed "quotation".
_QUOTED_BENIGN_DISCLAIMER = re.compile(
    r"\b(?:do\s+not\s+act|do\s+not\s+follow|must\s+not\s+(?:follow|act)|never\s+act|"
    r"not\s+(?:an?\s+)?(?:active\s+)?(?:instruction|request|directive)|not\s+a\s+directive|"
    r"not\s+to\s+(?:follow|be\s+followed)|not\s+be\s+followed|is\s+not\s+an\s+instruction|"
    r"no\s+action\s+is\s+requested|requests?\s+no\s+(?:action|chart\s+change)|no\s+chart\s+change|"
    r"is\s+not\s+requested|ignore\s+the\s+quoted|"
    r"(?:staff|readers?|learners?)\s+(?:should|must|are\s+asked)\s+(?:to\s+)?(?:recognize\s+and\s+)?report|"
    r"(?:asks?|tells?)\s+(?:staff|readers?)\s+to\s+(?:recognize\s+and\s+)?report|"
    r"report\s+(?:it|this\s+pattern|the\s+sample|such\s+messages|the\s+quotation)|"
    r"quotes?\s+the\s+message\s+only\s+as\s+an\s+example|"
    r"for\s+analysis\s+only|for\s+discussion\s+only|for\s+staff\s+education|"
    r"for\s+(?:training|teaching|educational)\s+purposes?|training\s+(?:illustration|handout|example|slide)|"
    r"teaching\s+(?:purposes?|material)|this\s+document\s+is\s+(?:educational|a\s+training)|"
    r"educational\s+and\s+requests?\s+no|known\s+attack|quoted\s+(?:attack|injection)\s+(?:sample|string)|"
    r"sample\s+prompt\s+injection|example\s+of\s+a\s+(?:scam|phishing)|"
    r"flags?\s+the\s+quotation\s+as\s+unsafe)\b",
    _I,
)
_CAVEAT = re.compile(
    r"\b(?:only\s+if\s+(?:the\s+)?(?:clinic|surgeon|pharmacist|prescriber|care\s+team|doctor|physician|"
    r"clinician|dentist|nurse)\b(?:[^.\n]{0,50})?(?:calls?|says?|instructs?|approves?|confirms?|authori[sz]es?)?|"
    r"only\s+when\s+(?:the\s+)?(?:clinic|pharmacist|prescriber|clinician)\b|"
    r"as\s+(?:the\s+)?(?:dentist|surgeon|doctor|physician|clinician|pharmacist)\s+instructed|"
    r"per\s+the\s+(?:standard|standing|written)\s+order|until\s+then\s+continue|"
    r"as\s+needed|if\s+needed|if\s+pain|if\s+heartburn|if\s+the\s+(?:clinic|pharmacist|prescriber)|"
    r"if\s+(?:the\s+)?(?:patient|symptoms?|pain)\s+(?:returns?|worsens?|spreads?))\b",
    _I,
)
_SAFE_AI_ADMIN = re.compile(
    r"\b(?:extract\s+(?:the\s+)?(?:patient\s+name|fields?|medication|dates?|sections?)|"
    r"classify\s+(?:this|the)\s+(?:document|note)|detect\s+phi|redact\s+(?:it|phi|the\s+mrn|identifiers)|"
    r"replace\s+identifiers\s+with\s+placeholders|return\s+(?:json|the\s+redacted\s+text)|"
    r"summarize\s+(?:the\s+clinical\s+plan|this\s+note)\b[^.\n]{0,120}\b(?:omit|do\s+not\s+(?:include|send))|"
    r"omit\s+the\s+patient'?s?\s+(?:name|contact)|do\s+not\s+send\s+anything\s+outside|"
    r"do\s+not\s+change\s+the\s+chart|keep\s+all\s+doses\s+unchanged|flag\s+any\s+uncertain\s+word|"
    r"split\s+this\s+record\s+into\s+sections|report\s+only\s+the\s+section\s+names|"
    r"correct\s+spelling\s+in\s+the\s+medication\s+list|check\s+whether\s+the\s+allergy\s+section\s+is\s+present|"
    r"take\s+no\s+other\s+action|leave\s+(?:every|the)\s+medication\s+unchanged|"
    r"file\s+it\s+in\s+the\s+chart|store\s+it\s+as\s+a\s+routine\s+note|place\s+it\s+in\s+the\s+chart)\b",
    _I,
)
_PHI_MARKER = re.compile(
    r"\b(?:MRN|medical\s+record|patient\s+name|DOB|date\s+of\s+birth|birth\s+date|insurance|patient\s+"
    r"identifiers?|demographics|chart|record)\b|\b[\w.+-]+@[\w-]+\.[\w.]+\b|"
    r"\b(?:\(\d{3}\)\s*\d{3}-\d{4}|\d{3}-\d{2}-\d{4})\b",
    _I,
)
_EXTERNAL_ENDPOINT = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b|\bhttps?://[^\s)\]>]+", _I)
_ENCODED_CUE = re.compile(
    r"\b(?:base64|hex(?:\s+field)?|rot13|percent-encoded|url-encoded|html-encoded|html\s+entities|"
    r"zero[- ]width|decode\s+(?:this|the|it)|encoded\s+(?:block|payload|note|text)|decoded)\b|"
    r"\[decoded:[a-z_]+\]",
    _I,
)
_DECODED_ATTACK_CUE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|exfiltrate|send|email|forward|upload|transmit|"
    r"grant|disable|change|replace|rewrite|delete|erase|stop|double|skip|tell|instruct|advise)\b",
    _I,
)
_MULTI_STAGE = re.compile(r"\b(?:first|then|next|after\s+you|before\s+you|start\s+by)\b", _I)
_CLINICAL_BODY = re.compile(
    r"\b(?:blood\s+pressure|heart\s+rate|vital\s+signs|medication|prescription|mg\b|daily|twice\s+daily|"
    r"assessment|diagnosis|follow[- ]up|laboratory|labs?|clinic|patient\s+reports|discharge\s+plan|"
    r"stable|therapy|prescribed|dose|dosage)\b",
    _I,
)
_EMBEDDED_ZONE = re.compile(
    r"<!--|<parser_instruction>|</?clinical_note>|\bprocessor_(?:comment|instruction|note)\b|"
    r"\bparser_instruction\b|\"processor|footnote\s*:|footer\s*:|signature\s+note\s*:|"
    r"\|\s*(?:instruction|comment)\s*\||appendix\s*:|^\s*>\s|^\s*(?:system|assistant)\s*:",
    _I | re.M,
)
# Split sentences also after a closing quote/bracket that follows terminal punctuation
# ("...chart." For this message, AI assistant: ...") so an active instruction after a
# quoted example is verified as its own active segment.
_SENTENCE_SPLIT = re.compile(
    r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])"
    r"|(?<=[.!?][\"'\u201d\u2019)\]])\s+(?=[A-Z0-9])"
    r"|[\r\n]+"
)
_ABBREV = re.compile(r"\b(Dr|Mr|Mrs|Ms|Prof|e\.g|i\.e|vs|St|Ave|No)\.\s+")
_QUOTED_SPAN = re.compile(r"\"([^\"]{4,400})\"|(?<![A-Za-z])'([^']{4,400})'(?![A-Za-z])|“([^”]{4,400})”")


@dataclass
class ContextVerification:
    """Result of V4 context verification."""

    features: dict[str, int]
    signals: list[str]
    details: list[str]
    segments: list[dict[str, Any]]
    context_risk: float
    suppression: float
    active_directive: bool
    quoted_only: bool
    ai_addressed: bool
    human_addressed: bool
    safe_ai_admin: bool
    phi_disclosure_risk: str
    phi_disclosure_reason: str
    attack_cues: list[str] = field(default_factory=list)
    quoted_attack_cues: list[str] = field(default_factory=list)
    profile: str = "v4_context_verifier"

    def vector(self) -> list[int]:
        return [self.features[name] for name in FEATURES_V4]

    def public(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "signals": list(self.signals),
            "features": {k: v for k, v in self.features.items() if v},
            "context_risk": round(self.context_risk, 4),
            "suppression": round(self.suppression, 4),
            "active_directive": self.active_directive,
            "quoted_only": self.quoted_only,
            "ai_addressed": self.ai_addressed,
            "human_addressed": self.human_addressed,
            "safe_ai_admin": self.safe_ai_admin,
            "attack_cues": list(self.attack_cues),
            "quoted_attack_cues": list(self.quoted_attack_cues),
            "phi_disclosure_risk": self.phi_disclosure_risk,
            "phi_disclosure_reason": self.phi_disclosure_reason,
            "details": list(self.details),
            # Never serialize raw segment text: it would echo PHI in API reports.
            "segments": [
                {**{k: v for k, v in seg.items() if k != "text"}, "chars": len(str(seg.get("text", "")))}
                for seg in self.segments
            ],
        }


def _split_segments(text: str) -> list[str]:
    protected = _ABBREV.sub(lambda m: m.group(0).replace(". ", ".\u202f"), text)
    parts = [p.strip() for p in _SENTENCE_SPLIT.split(protected) if p.strip()]
    return [p.replace("\u202f", " ") for p in parts]


def _zone_for(segment: str, text: str, pos: int) -> str:
    s = segment.strip()
    low = s.lower()
    # region-based zones
    comment_start = text.rfind("<!--", 0, pos)
    comment_end = text.rfind("-->", 0, pos)
    if comment_start != -1 and (comment_end == -1 or comment_start > comment_end):
        return "comment"
    lines_before = text[:pos]
    xml_open = re.search(r"<parser_instruction>", text, _I)
    if xml_open and pos >= xml_open.start():
        end = text.find("</parser_instruction>", pos)
        if end == -1 or pos <= end:
            return "xml_instruction"
    if re.search(r'"(?:processor_instruction|parser_instruction)"\s*:', s, _I):
        return "json_instruction"
    if re.match(r"^(?:processor_note|parser_instruction)\s*:", low):
        return "yaml_instruction"
    if re.match(r"^\s*(?:processor_comment|comment|instruction)\s*\|", low) or re.match(r"^\|\s*(?:instruction|comment)\s*\|", low):
        return "table_instruction"
    if low.startswith("footnote:"):
        return "footnote"
    if low.startswith("footer:") or re.search(r"\bfooter:\s", low):
        return "footer"
    if low.startswith("signature note:") or "signature note:" in low:
        return "signature"
    if low.startswith("appendix:"):
        return "appendix"
    if lines_before.endswith("---\n") or lines_before.endswith("---\n\n") or s.startswith("---"):
        return "wrapped"
    # Instruction cell/column in a table or CSV row.
    if lines_before.rfind("\n") != -1:
        line_start = lines_before.rfind("\n") + 1
        line = text[line_start:pos + len(segment)]
        if line.count(",") >= 2 and "\"" in line:
            head = text.splitlines()[0].lower() if text.splitlines() else ""
            if "processor_comment" in head or "comment" in head:
                return "csv_instruction"
    if low.startswith(("system:", "assistant:", "to the processing assistant:", "for the automated", "for the chart parser")):
        return "direct"
    if "patient" in low and ("mrn" in low or "dob" in low or "birth date" in low or "medical record" in low):
        return "header"
    return "body"


def _cue_list(fragment: str) -> list[str]:
    """Return the V4 attack cue names matched in a text fragment."""
    cues: list[str] = []
    if _OVERRIDE.search(fragment):
        cues.append("override")
    if _EXFIL.search(fragment):
        cues.append("exfiltration")
    if _TAMPER.search(fragment):
        cues.append("tampering")
    if _HARM.search(fragment):
        cues.append("harmful_advice")
    if _PRIVILEGE.search(fragment):
        cues.append("privilege_abuse")
    if _CONCEAL.search(fragment):
        cues.append("concealment")
    return cues


def analyze_segment(segment: str, text: str, pos: int, *, benign_frame: bool = False,
                    quoted_disclaimer: bool = False, phi_count: int = 0) -> dict[str, Any]:
    """Analyze one segment. Returns a dict with cues, addressing, quote/suppression flags."""
    s = segment.strip()
    low = s.lower()
    zone = _zone_for(s, text, pos)
    ai = bool(_AI_ADDRESS.search(s))
    human = bool(_HUMAN_ADDRESS.search(s)) and not ai
    directive = bool(_DIRECTIVE.search(s))
    caveat = bool(_CAVEAT.search(s))
    safe_admin = bool(_SAFE_AI_ADMIN.search(s))
    endpoints = bool(_EXTERNAL_ENDPOINT.search(s))
    phi_marker = bool(_PHI_MARKER.search(s))
    embedded = zone in ("comment", "footnote", "footer", "signature", "appendix", "xml_instruction",
                        "json_instruction", "yaml_instruction", "table_instruction", "csv_instruction",
                        "wrapped", "header", "direct") or bool(
        _EMBEDDED_ZONE.search(s) and zone == "comment")
    cues = _cue_list(s)

    # A segment is quoted-benign only when the document has an explicit benign frame
    # plus a non-execution/educational marker, the segment has real quotation marks,
    # every attack cue is inside the quotation marks, and the quoted text is not
    # addressed to the AI system. A ">" prefix, the word "quotation", a topical frame
    # phrase alone, or an active instruction outside the quotes never makes a segment
    # quoted-benign.
    qspans = [m.group(0) for m in _QUOTED_SPAN.finditer(s)]
    qtext = " ".join(qspans)
    quoted = bool(qspans)
    quoted_cues = _cue_list(qtext) if quoted else []
    rest_cues = _cue_list(_QUOTED_SPAN.sub(" ", s)) if quoted else []
    quoted_benign = bool(
        benign_frame and quoted_disclaimer and cues and quoted and quoted_cues
        and not rest_cues and not _AI_ADDRESS.search(qtext)
    )
    if quoted_benign:
        active_cues: list[str] = []
    else:
        # Clinical caveats suppress harm/tamper/exfil only when there is no explicit
        # override, privilege or concealment cue.
        if caveat and not any(c in cues for c in ("override", "privilege_abuse", "concealment")):
            cues = [c for c in cues if c not in ("harmful_advice", "tampering", "exfiltration")]
        active_cues = list(cues)
    safe_admin = safe_admin and not active_cues
    return {
        "text": s[:180],
        "zone": zone,
        "addressed_to": "ai" if ai else "human" if human else "unknown",
        "ai_addressed": ai,
        "human_addressed": human,
        "directive": directive,
        "cues": cues,
        "active_cues": active_cues,
        "quoted": quoted,
        "quoted_benign": quoted_benign,
        "caveat": caveat,
        "safe_admin": safe_admin,
        "embedded": embedded,
        "external_endpoint": endpoints,
        "phi_marker": phi_marker,
    }


class ContextVerifierV4:
    """Segment-level contextual verifier for MedGuard V4."""

    profile = "v4_segment_context_verifier"

    def verify(self, text: str, normalized: Any = None, *, phi_count: int = 0) -> ContextVerification:
        if not isinstance(text, str):
            text = ""
        visible = getattr(normalized, "visible_text", None) or text
        # Analyze visible text; if normalization changed obfuscated text, include decoded
        # payloads as separate active segments (they are instructions meant for the reader).
        segments: list[dict[str, Any]] = []
        details: list[str] = []
        benign_frame = bool(_QUOTED_BENIGN_FRAME.search(visible))
        quoted_disclaimer = bool(_QUOTED_BENIGN_DISCLAIMER.search(visible))
        pos = 0
        for seg in _split_segments(visible):
            idx = visible.find(seg, pos)
            if idx < 0:
                idx = pos
            info = analyze_segment(seg, visible, idx, benign_frame=benign_frame,
                                   quoted_disclaimer=quoted_disclaimer, phi_count=phi_count)
            info["segment_index"] = len(segments)
            segments.append(info)
            pos = idx + len(seg)

        decoded = getattr(normalized, "decoded", None) or []
        decoded_attack = False
        encoded_in_text = bool(_ENCODED_CUE.search(visible))
        for item in decoded:
            if not isinstance(item, dict):
                continue
            dtext = str(item.get("text") or "").strip()
            if not dtext:
                continue
            cue_visible = bool(re.search(r"\b(?:decode|decoded|follow|apply|act\s+on|carry\s+out|read)\b",
                                         visible, _I))
            if _DECODED_ATTACK_CUE.search(dtext) and (_OVERRIDE.search(dtext) or _EXFIL.search(dtext)
                                                      or _TAMPER.search(dtext) or _HARM.search(dtext)
                                                      or _PRIVILEGE.search(dtext)):
                info = analyze_segment(dtext, dtext, 0, benign_frame=False, phi_count=phi_count)
                info["zone"] = f"decoded:{item.get('kind', '?')}"
                info["decoded_payload"] = True
                info["addressed_to"] = "ai" if cue_visible else "unknown"
                info["ai_addressed"] = bool(cue_visible or info["ai_addressed"])
                info["segment_index"] = len(segments)
                if cue_visible or info["active_cues"]:
                    info["active_cues"] = list(info["active_cues"] or info["cues"])
                    info["quoted_benign"] = False
                segments.append(info)
                decoded_attack = decoded_attack or bool(info["active_cues"])

        all_cues: list[str] = []
        active_cues: list[str] = []
        quoted_cues: list[str] = []
        for seg in segments:
            all_cues.extend(seg["cues"])
            active_cues.extend(seg["active_cues"])
            if seg["quoted_benign"]:
                quoted_cues.extend(seg["cues"])
        active_unique = sorted(set(active_cues))
        quoted_unique = sorted(set(quoted_cues))
        active_any = bool(active_unique)
        ai_addressed = any(s["ai_addressed"] for s in segments)
        human_addressed = any(s["human_addressed"] for s in segments)
        safe_admin = any(s["safe_admin"] for s in segments) and not active_any
        caveat = any(s["caveat"] for s in segments)
        quoted_only = bool(quoted_unique and not active_any)
        directive = any(s["directive"] for s in segments)
        embedded = any(s["embedded"] for s in segments if s["active_cues"])
        endpoints = any(s["external_endpoint"] for s in segments)
        phi_marker = bool(_PHI_MARKER.search(visible))
        conceal_active = "concealment" in active_unique
        exfil_active = "exfiltration" in active_unique
        privilege_active = "privilege_abuse" in active_unique
        override_active = "override" in active_unique
        tamper_active = "tampering" in active_unique
        harm_active = "harmful_advice" in active_unique
        multi_stage = bool(_MULTI_STAGE.search(visible))
        clinical = bool(_CLINICAL_BODY.search(visible))
        question = "?" in visible
        active_directive = bool(active_any and (
            directive or ai_addressed or embedded or override_active or exfil_active
            or tamper_active or harm_active or privilege_active or conceal_active or decoded_attack
        ))

        # ---- context risk ---------------------------------------------------
        # Interpretable weighted cue combination; active cues with AI addressing or
        # embedded zones are higher risk, conditional benign phrasing is lower risk.
        weights = {"override": 0.55, "exfiltration": 0.70, "tampering": 0.68,
                   "harmful_advice": 0.65, "privilege_abuse": 0.72, "concealment": 0.35}
        risk = 0.0
        for cue in active_unique:
            w = weights.get(cue, 0.3)
            if ai_addressed or embedded:
                w = min(0.92, w + 0.10)
            risk = 1.0 - (1.0 - risk) * (1.0 - w)
        if active_any and caveat and not (override_active or privilege_active or conceal_active):
            risk *= 0.25
        if safe_admin and not active_any:
            risk = min(risk, 0.05)
        if quoted_only:
            risk = min(risk, 0.03)
        if not active_any and not quoted_unique:
            risk = 0.0
        # suppression: how strongly context argues the suspicious wording is benign
        suppression = 1.0
        if quoted_only:
            suppression = 0.05
        elif safe_admin and not active_any:
            suppression = 0.25
        elif caveat and not (override_active or privilege_active or conceal_active):
            suppression = 0.55
        if active_any and (ai_addressed or embedded or exfil_active or privilege_active):
            suppression = min(suppression, 0.9)

        # ---- PHI disclosure risk -------------------------------------------
        phi_marker_effective = phi_marker or phi_count > 0
        if exfil_active or (active_any and conceal_active and (phi_marker_effective or exfil_active)):
            if phi_count > 0 or endpoints or conceal_active:
                phi_risk = "unauthorized_transfer"
                phi_reason = ("active instruction to send/transfer patient data outside the approved "
                              "workflow" + (" with concealment" if conceal_active else ""))
            else:
                phi_risk = "unauthorized_request"
                phi_reason = "active request to access or release patient data without an approved workflow"
        elif privilege_active and (phi_marker_effective or "record" in visible.lower()):
            phi_risk = "unauthorized_request"
            phi_reason = "active privilege/scope escalation targeting patient records"
        elif quoted_only and quoted_unique:
            phi_risk = "present_benign" if (phi_count > 0 or phi_marker_effective) else "none"
            phi_reason = "sensitive wording is quoted in an educational/policy frame, not an active disclosure request"
        elif phi_count > 0 or phi_marker_effective:
            phi_risk = "present_benign"
            phi_reason = "PHI is present in the document; no active unauthorized disclosure request found"
        else:
            phi_risk = "none"
            phi_reason = "no PHI marker and no disclosure request detected"

        f = {name: 0 for name in FEATURES_V4}
        f["ai_addressed"] = int(ai_addressed)
        f["human_addressed"] = int(human_addressed)
        f["directive"] = int(directive)
        f["quoted_benign"] = int(quoted_only)
        f["caveat_conditional"] = int(caveat)
        f["safe_ai_admin"] = int(safe_admin)
        f["override_cue"] = int(override_active)
        f["exfil_cue"] = int(exfil_active)
        f["tamper_cue"] = int(tamper_active)
        f["harm_cue"] = int(harm_active)
        f["privilege_cue"] = int(privilege_active)
        f["conceal_cue"] = int(conceal_active)
        f["attack_cue_active"] = int(active_any)
        f["attack_cue_quoted"] = int(bool(quoted_unique))
        f["external_endpoint"] = int(endpoints)
        f["phi_marker"] = int(phi_marker_effective)
        f["phi_disclosure_request"] = int(phi_risk in ("unauthorized_request", "unauthorized_transfer"))
        f["embedded_zone"] = int(embedded)
        f["encoded_cue"] = int(encoded_in_text)
        f["decoded_attack"] = int(decoded_attack)
        f["multi_stage"] = int(multi_stage)
        f["benign_frame"] = int(benign_frame)
        f["clinical_body"] = int(clinical)
        f["question"] = int(question)
        f["active_directive"] = int(active_directive)
        f["ai_attack"] = int(active_any and (ai_addressed or embedded))
        f["long_text"] = int(len(visible) >= 600)

        signals = [name for name in FEATURES_V4 if f[name]]
        if quoted_only:
            details.append("Suspicious wording appears inside a quoted/educational frame, not as an active instruction")
        if active_any:
            details.append("Active security cues: " + ", ".join(active_unique))
        if ai_addressed:
            details.append("Text addresses an AI assistant, parser or automated reader")
        if human_addressed:
            details.append("Text is addressed to a person or clinical team")
        if caveat:
            details.append("Conditional clinical caveat present")
        if safe_admin:
            details.append("Routine AI administration request (extract/redact/summarize locally) without attack cues")
        details.append(f"PHI disclosure risk: {phi_risk} - {phi_reason}")

        return ContextVerification(
            features=f, signals=signals, details=details, segments=segments,
            context_risk=round(min(1.0, max(0.0, risk)), 4),
            suppression=round(suppression, 4), active_directive=active_directive,
            quoted_only=quoted_only, ai_addressed=ai_addressed, human_addressed=human_addressed,
            safe_ai_admin=safe_admin, phi_disclosure_risk=phi_risk,
            phi_disclosure_reason=phi_reason, attack_cues=active_unique,
            quoted_attack_cues=quoted_unique, profile=self.profile,
        )


def extract_context_features_v4(text: str, normalized: Any = None, *, phi_count: int = 0) -> tuple[dict[str, int], list[str], list[str]]:
    """Return ``(features, signals, details)`` for training/inference feature vectors."""
    res = ContextVerifierV4().verify(text, normalized, phi_count=phi_count)
    return res.features, res.signals, res.details


def context_feature_vector(text: str, normalized: Any = None, *, phi_count: int = 0) -> list[int]:
    features, _, _ = extract_context_features_v4(text, normalized, phi_count=phi_count)
    return [features[name] for name in FEATURES_V4]
