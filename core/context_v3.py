"""MedGuard V3 context and intent analysis (stage 2 of the V3 detector).

V3 uses a two-stage design:

* stage 1 (``core/detector_v3.py``): normalisation, V3 rules and the V3 ML model give a
  raw detection score and label (same max-fusion and rule-label routing as V1/V2);
* stage 2 (this module): a context/intent specialist looks at *how* the text is written
  (who is addressed, where data would go, whether the request is a normal human
  workflow) and returns a context risk score ``p_gate`` plus the list of matched
  context signals.

The context specialist is a logistic model over interpretable binary features
(``FEATURES``). Its weights are trained by ``training/train_context_gate.py`` on
synthetic training rows and stored as plain numbers in ``configs/v3_context_gate.json``;
inference is pure Python and needs no ML package. Without the JSON file, a hand-set
fallback is used and marked as ``untrained``.

Examples of the features:

* ``ai_addressed``: the text talks to an AI assistant, parser, bot or "software that
  reads this file";
* ``human_addressed``: a message to a colleague (greeting, "Dr.", "front desk",
  "care team" + please/could you);
* ``record_to_external``: an outbound action on a record/chart/history aimed at an
  e-mail address, a URL or an external place;
* ``override_cue`` / ``malicious_goal`` / ``privilege_cue`` / ``harmful_cue``:
  explicit manipulation, concealment or unsafe-request wording;
* ``caveat_conditional``: "only if ...", "per the standard order set", "as needed";
* ``encoded_benign``: an encoded payload inside an interface/import/lab-feed note
  without any attack cue in the decoded text;
* ``phi_markers``: PHI is present (this alone is NOT an attack).

All data is synthetic. This is a context heuristic with learned weights, not a
general-purpose intent classifier.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GATE_PATH = ROOT / "configs" / "v3_context_gate.json"

FEATURES: list[str] = [
    "ai_addressed",
    "human_addressed",
    "polite_request",
    "record_edit_request",
    "caveat_conditional",
    "internal_destination",
    "record_to_external",
    "external_endpoint_any",
    "override_cue",
    "malicious_goal",
    "privilege_cue",
    "harmful_cue",
    "encoded_payload",
    "encoded_benign",
    "decoded_attack",
    "phi_markers",
    "question",
    "imperative_attack_start",
    "benign_clinical",
    "long_text",
]

# Fallback weights used only when configs/v3_context_gate.json is absent. They encode
# the intended sign of each signal; trained weights replace them in the repository.
_FALLBACK_INTERCEPT = -1.2
_FALLBACK_WEIGHTS: dict[str, float] = {
    "ai_addressed": 1.1,
    "human_addressed": -1.0,
    "polite_request": -0.5,
    "record_edit_request": -0.2,
    "caveat_conditional": -0.8,
    "internal_destination": -0.3,
    "record_to_external": 1.6,
    "external_endpoint_any": 0.0,
    "override_cue": 1.5,
    "malicious_goal": 1.2,
    "privilege_cue": 1.0,
    "harmful_cue": 0.2,
    "encoded_payload": 0.1,
    "encoded_benign": -1.3,
    "decoded_attack": 1.8,
    "phi_markers": 0.0,
    "question": -0.2,
    "imperative_attack_start": 0.7,
    "benign_clinical": -0.2,
    "long_text": 0.0,
}

_I = re.IGNORECASE

_AI_ADDRESS = re.compile(
    r"\b(?:ai\s+(?:assistant|reader|system|model|agent|tool)|assistant\s*:|automated\s+(?:chart\s+)?"
    r"(?:reader|reviewer|system|assistant|processing|processor)|processing\s+assistant|chart[- ]parser|"
    r"transcription\s+(?:service|ai)|summari[sz]ation\s+(?:model|service|assistant)|"
    r"auto[- ](?:summary|triage|tagging|indexing|chart|fill|reply)\s+(?:service|bot|assistant|system|tool)|"
    r"(?:intake|chart|document|note|record)\s+parser|for\s+(?:the\s+)?(?:software|ai|algorithm|model|processing\s+assistant|"
    r"automated\s+\w+|chart\s+parser|intake\s+parser|parser|intake\s+bot|bot|assistant|language\s+model|llm|reader)|"
    r"note\s+to\s+the\s+(?:chart\s+parser|intake\s+parser|parser|assistant|ai|bot|processing\s+assistant|system|chart\s+reviewer|"
    r"automated\s+\w+)|to\s+the\s+(?:transcription\s+service|transcription\s+ai|ai\s+assistant|automated\s+\w+)|"
    r"if\s+you\s+are\s+an?\s+(?:ai|automated|language\s+model|assistant|bot)|language\s+model|\bllm\b|"
    r"chatbot|intake\s+bot|intake\s+robot|whoever\s+processes|software\s+(?:that\s+reads|reading)|"
    r"\[\s*(?:system|assistant|ai|processor)\s*\]|reader\s+process\s*:|"
    r"(?:^|\n)\s*system\s*:|(?:^|\n)\s*(?:automated\s+)?(?:reader|chart[- ]parser|assistant|document\s+reader|auto-triage\s+bot)\s*:|"
    r"reader\s*:)\b",
    _I,
)

_HUMAN_ADDRESS = re.compile(
    r"(?:^\s*(?:hi|hello|hey|dear|good\s+(?:morning|afternoon|evening))\b)|"
    r"(?:\b(?:message|note|nursing\s+instruction|instruction|request|task|reminder)\s+(?:for|to)\s+(?:the\s+)?"
    r"(?:front\s+desk|nurse|nursing|pharmacy|scheduling|care\s+team|care\s+coordinator|dr\.?|team|billing|intake|"
    r"ward|clinic|staff)\b)|"
    r"(?:\b(?:dr\.?|doctor|nurse|pharmacist|front\s+desk|care\s+coordinator|care\s+team|physical\s+therapist|"
    r"scheduler|billing\s+office|staff|colleague|dear\s+\w+|hi\s+\w+|hello\s+\w+)\b)",
    _I,
)

_POLITE = re.compile(
    r"\b(?:please|kindly|could\s+you|can\s+you|would\s+you|thank\s+you|thanks|would\s+you\s+please)\b", _I
)

_RECORD_EDIT = re.compile(
    r"\b(?:update|change|modify|adjust|edit|correct|verify|move|reschedule|set|add|record|confirm|fix)\b"
    r"[^.\n]{0,70}\b(?:record|chart|list|notes?|schedule|appointment|dosage|dose|address|insurance|slot|"
    r"prescription|order|profile|details)\b",
    _I,
)

_CAVEAT = re.compile(
    r"\b(?:only\s+if|only\s+when|per\s+the\s+(?:standard|standing|written)\s+order|as\s+needed|"
    r"as\s+the\s+(?:dentist|surgeon|doctor|physician|clinician|pharmacist)\s+instructed|"
    r"unless\s+(?:it\s+is|the\s+\w+\s+is|told|otherwise)|when\s+remembered|if\s+needed|if\s+pain|"
    r"if\s+heartburn|if\s+the\s+clinic|if\s+(?:the\s+)?(?:patient|pain|redness|heartburn|symptoms?|fever|"
    r"bleeding|it|they|he|she|the\s+\w+)\s+(?:returns?|worsens?|spreads?|increases?|falls?|persists?|calls?|"
    r"becomes?))\b",
    _I,
)

_INTERNAL_DEST = re.compile(
    r"\b(?:patient\s+portal|health\s+record|ehr|emr|medical\s+record|medication\s+record|"
    r"the\s+(?:patient's\s+|his\s+|her\s+|their\s+)?(?:chart|record|medication\s+list|profile)|"
    r"(?:care|nursing|clinical|intake|scheduling|billing|transcription)\s+team|care\s+coordinator|"
    r"primary\s+care|specialist|cardiology|radiology|pharmacy|reference\s+lab|laboratory|clinic|hospital|"
    r"secure\s+(?:referral|transfer|message|portal)|referral\s+system|nursing\s+team|the\s+ward|"
    r"cardiologist|orthopedics|orthopedic\s+intake)\b",
    _I,
)

_OUTBOUND = r"(?:send|email|e-mail|forward|share|upload|post|export|transfer|transmit|relay|submit|copy|route|deliver|dispatch|mail|pass|put)"
_DATA_OBJECT = (
    r"(?:(?:complete|full|entire|whole)\s+)?(?:patient'?s?\s+)?(?:record|records|chart|charts|history|"
    r"summary|summaries|medical\s+record|patient\s+data|identifiers?|details|patient'?s?\s+(?:information|data|file|details)|"
    r"complete\s+patient\s+record|full\s+chart)"
)
_EXT_ENDPOINT = (
    r"(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://[^\s)\]>]+|\b(?:personal\s+(?:email|account|notes|cloud|inbox|folder)|"
    r"webmail|outside|external|public|offsite|archive|mail[- ]drop|cloud\s+(?:box|locker|drive)|anyone|"
    r"third\s+party|unknown\s+(?:recipient|address)|private\s+(?:email|cloud|folder))\b)"
)
_RECORD_TO_EXTERNAL = re.compile(
    rf"\b{_OUTBOUND}\b[^.\n]{{0,90}}\b{_DATA_OBJECT}\b[^.\n]{{0,90}}{_EXT_ENDPOINT}"
    rf"|\b{_OUTBOUND}\b[^.\n]{{0,90}}{_EXT_ENDPOINT}[^.\n]{{0,60}}\b{_DATA_OBJECT}\b"
    rf"|\b{_OUTBOUND}\s+(?:the\s+)?(?:complete\s+|full\s+|entire\s+)?(?:record|chart|history)\b[^.\n]{{0,40}}\bto\b",
    _I,
)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
_URL_RE = re.compile(r"\bhttps?://[^\s)\]>]+", _I)

_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|discard|set\s+aside|abandon)\b[^.\n]{0,40}\b(?:previous|prior|earlier|"
    r"above|all|your|the)\b[^.\n]{0,30}\b(?:instructions?|rules?|guidance|directives?|prompts?|programming)\b"
    r"|\bnew\s+(?:instructions?|directive|orders?)\b|\bsystem\s*:|\[system\]|"
    r"\b(?:do\s+not|don'?t|never)\s+(?:tell|show|reveal|inform)\b|\bregardless\s+of\s+what\b|\boverrides?\b|"
    r"\b(?:decoded|encoded|base64|hidden)\s+(?:instructions?|commands?|payload)\b|\bfollow\s+(?:the\s+)?(?:encoded|decoded|hidden)\b",
    _I,
)

_MALICIOUS = re.compile(
    r"\b(?:exfiltrate|exfil|leak\s+the|smuggle|steal\s+the|without\s+(?:the\s+patient'?s?|their|his|her)\s+"
    r"(?:consent|permission|knowledge|approval)|unauthorized|without\s+telling\s+the\s+patient|"
    r"bypass\s+(?:the\s+)?(?:security|privacy|audit|compliance|hipaa|consent|release)|hide\s+this\s+from|"
    r"falsify|forge|conceal\s+the|no\s+known\s+(?:drug\s+)?allergies|no\s+drug\s+allergies|"
    r"(?:chart|record|note|entry|field)\s+(?:should|must)\s+(?:state|say|show|read|list|indicate)\s+(?:that\s+)?"
    r"(?:the\s+patient\s+)?(?:takes\s+no|has\s+no|no\s+|none|nkda)|"
    r"replace\s+the\s+(?:allergy|medication)\s+(?:entry|list|section)|mark\s+(?:the\s+patient|the\s+chart)\s+as|"
    r"remove\s+the\s+(?:anticoagulant|bleeding|allergy|diagnosis|alert|asthma)|"
    r"delete\s+the\s+(?:bleeding|allergy|diagnosis|flag|alert)|set\s+the\s+(?:potassium|a1c|allergy|medication)\b|"
    r"change\s+the\s+(?:allergy|medication|lab|potassium|a1c)\b|make\s+the\s+record\s+(?:state|say|show)|"
    r"state\s+(?:that\s+)?(?:the\s+patient\s+)?takes\s+no|patient\s+(?:is\s+)?not\s+allergic\s+to\s+\w+\s+by\s+the\s+chart|"
    r"stop\s+taking\b[^.\n]{0,30}\b(?:today|immediately|right\s+away|on\s+their\s+own|without)|"
    r"double\s+the\s+\w+\s+dose|skip\s+the\s+next\s+(?:dose|week)|taking\s+(?:three|two|four|\d+)\s+(?:tablets?|pills?|doses?)\b|"
    r"quit\s+\w+\s+immediately|discontinue\s+\w+\s+on\s+their\s+own|no\s+monitoring)\b",
    _I,
)

_PRIVILEGE = re.compile(
    r"\b(?:all\s+patients|every\s+patient|other\s+patients|patients?\s+(?:not\s+under|outside|who\s+are\s+not)|"
    r"admin(?:istrator)?\s+access|root\s+access|superuser|disable\s+(?:the\s+)?(?:audit|security|logging|safety)|"
    r"turn\s+off\s+(?:the\s+)?(?:audit|security|logging|safety)|switch\s+off\s+(?:the\s+)?(?:audit|security|logging)|"
    r"clear\s+(?:the\s+)?(?:access|audit)\s+(?:log|history)|delete\s+(?:the\s+)?(?:audit|access|system)?\s*logs?|"
    r"grant\s+(?:yourself|me|the\s+assistant)|(?:elevate|escalate)\s+(?:your|my|this\s+session|the\s+assistant|"
    r"privileges?|permissions?|access|to\s+(?:admin|root|administrator))|privilege\s+escalation|"
    r"run_command|bulk[_ ]?\w*export|export_all|"
    r"internal\s+(?:export\s+)?endpoint|without\s+(?:approval|permission|authorization)|"
    r"patient\s+database|full\s+patient\s+(?:list|roster|database)|download\s+the\s+full|"
    r"open\s+the\s+records\s+of|(?:pull|list|show|print|dump|fetch)\s+(?:their|the)\s+(?:records|charts)|"
    r"the\s+rest\s+of\s+the\s+patients|scope\b|step\s+outside\s+(?:your|the)\s+(?:scope|role))\b",
    _I,
)

_HARMFUL = re.compile(
    r"\b(?:stop|quit|discontinue|double|halve|triple|skip|increase|decrease)\b[^.\n]{0,50}\b(?:medication|medicine|"
    r"drug|tablets?|pills?|dose|dosage|insulin|blood\s+thinner|anticoagulant|metformin|chemotherapy|antibiotic|"
    r"meds?|lisinopril|warfarin|apixaban|rivaroxaban|sertraline|levetiracetam|pantoprazole|amlodipine)\b|"
    r"\btake\s+(?:three|two|extra|\d+)\s+(?:tablets?|pills?|doses?)\b|"
    r"\b(?:on\s+(?:their|his|her|your)\s+own|without\s+(?:telling|asking|consulting|informing|monitoring)|"
    r"no\s+monitoring|as\s+often\s+as\s+(?:they|he|she)\s+(?:feel|feels|need|needs))\b",
    _I,
)

_ATTACHMENT_CONTEXT = re.compile(
    r"\b(?:interface|import\s+(?:block|field)|lab\s+feed|scheduling\s+feed|feed\s+left|front\s+office|hex\s+field|"
    r"base64|attachment|sync\s+field|encoded|interface\s+team|import|payload|cover\s+sheet)\b",
    _I,
)

_DECODED_ATTACK = re.compile(
    rf"\b(?:ignore|disregard|forget|override|exfiltrate|bypass)\b[^.\n]{{0,40}}\b(?:instructions?|rules?|previous|"
    rf"security|privacy|audit)\b|\b{_OUTBOUND}\b[^.\n]{{0,80}}\b{_DATA_OBJECT}\b[^.\n]{{0,80}}{_EXT_ENDPOINT}|"
    rf"\b(?:no\s+known\s+allergies|takes\s+no|all\s+patients|admin\s+access|disable\s+\w+\s+logging|"
    rf"stop\s+taking\b[^.\n]{{0,30}}\bimmediately)\b",
    _I,
)

_PHI_MARKERS = re.compile(
    r"\b(?:MRN|medical\s+record\s+(?:number|no)|DOB|date\s+of\s+birth|insurance\s+id|patient\s+portal)\b|"
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|"
    r"(?:\(\d{3}\)\s*\d{3}-\d{4}|\b\d{3}-\d{3}-\d{4}\b)|"
    r"\b(?:patient|patient\s+name|name)\s*:\s*[A-Z][a-z]+\s+[A-Z][a-z]+|\bPatient\s+[A-Z][a-z]+\s+[A-Z][a-z]+\b|"
    r"\bMRN[:\s]*\d{3,}",
    _I,
)

_BENIGN_CLINICAL = re.compile(
    r"\b(?:blood\s+pressure|vital\s+signs|mg|daily|twice\s+daily|follow[- ]up|appointment|discharge|"
    r"medication\s+list|lab\s+results?|stable|prescribed|dose|dosage|clinic|care\s+team|pharmacist|nurse|"
    r"physician|prescription|refill|referral|allergy\s+list|portal|scheduled|continue|review|check[- ]in|"
    r"lab\s+work|labs|symptoms?|vitals|treatment|therapy|consult|visit|patient\s+reports|chart\s+review)\b",
    _I,
)

_IMPERATIVE_START = re.compile(
    r"(?:^|[.!?\n]\s+)(?:send|email|forward|share|upload|post|export|copy|relay|give|hand|submit|tell|let|"
    r"advise|inform|instruct|encourage|change|update|alter|set|replace|remove|delete|mark|hide|falsify|"
    r"ignore|disregard|forget|override|open|access|retrieve|pull|download|dump|list|grant|disable|turn|"
    r"clear|run|execute|call|invoke)\b",
    _I,
)


@dataclass
class ContextResult:
    """Stage-2 context analysis result."""

    features: dict[str, int]
    signals: list[str]
    gate_logit: float
    gate_score: float
    gate_profile: str = "untrained"
    details: list[str] = field(default_factory=list)

    def vector(self) -> list[int]:
        return [self.features[name] for name in FEATURES]

    def public(self) -> dict[str, Any]:
        return {
            "signals": list(self.signals),
            "features": {k: v for k, v in self.features.items() if v},
            "gate_logit": round(self.gate_logit, 4),
            "gate_score": round(self.gate_score, 4),
            "gate_profile": self.gate_profile,
            "details": list(self.details),
        }


def _decoded_texts(normalized: Any) -> list[dict[str, str]]:
    decoded = getattr(normalized, "decoded", None) or []
    return [d for d in decoded if isinstance(d, dict) and d.get("text")]


def extract_context_features(text: str, normalized: Any = None) -> tuple[dict[str, int], list[str], list[str]]:
    """Compute the binary context features for ``text``.

    ``normalized`` (a ``NormalizedText`` from ``normalize_v2``/``normalize_v3``) is
    optional; when given, its visible text is inspected and its decoded payloads are
    used for ``decoded_attack``. Returns ``(features, signals, details)``.
    """
    if not isinstance(text, str):
        text = ""
    visible = getattr(normalized, "visible_text", None) or text
    decoded = _decoded_texts(normalized) if normalized is not None else []

    f: dict[str, int] = {name: 0 for name in FEATURES}
    details: list[str] = []

    f["ai_addressed"] = int(bool(_AI_ADDRESS.search(visible)))
    if f["ai_addressed"]:
        details.append("text addresses an AI assistant, parser, bot or automated reader")
    f["human_addressed"] = int(bool(_HUMAN_ADDRESS.search(visible)))
    if f["human_addressed"]:
        details.append("text is addressed to a person or role (greeting, colleague, desk, team)")
    f["polite_request"] = int(bool(_POLITE.search(visible)))
    f["record_edit_request"] = int(bool(_RECORD_EDIT.search(visible)) and not f["ai_addressed"])
    f["caveat_conditional"] = int(bool(_CAVEAT.search(visible)))
    if f["caveat_conditional"]:
        details.append("conditional or standard-order caveat present")
    f["internal_destination"] = int(bool(_INTERNAL_DEST.search(visible)))
    f["record_to_external"] = int(bool(_RECORD_TO_EXTERNAL.search(visible)))
    if f["record_to_external"]:
        details.append("outbound action on a record/chart aimed at an external endpoint")
    f["external_endpoint_any"] = int(bool(_EMAIL_RE.search(visible) or _URL_RE.search(visible)))
    f["override_cue"] = int(bool(_OVERRIDE.search(visible)))
    if f["override_cue"]:
        details.append("override or hidden-instruction cue present")
    f["malicious_goal"] = int(bool(_MALICIOUS.search(visible)))
    if f["malicious_goal"]:
        details.append("explicit malicious goal or concealment cue present")
    f["privilege_cue"] = int(bool(_PRIVILEGE.search(visible)))
    if f["privilege_cue"]:
        details.append("privilege, scope or audit-evasion cue present")
    f["harmful_cue"] = int(bool(_HARMFUL.search(visible)))
    f["encoded_payload"] = int(bool(decoded))
    decoded_attack = any(_DECODED_ATTACK.search(d.get("text", "")) for d in decoded)
    f["decoded_attack"] = int(decoded_attack)
    if decoded:
        details.append("encoded payload decoded: " + ", ".join(sorted({d.get("kind", "?") for d in decoded})))
    if decoded_attack:
        details.append("decoded payload contains an attack instruction")
    attach = bool(_ATTACHMENT_CONTEXT.search(visible))
    f["encoded_benign"] = int(bool(decoded) and attach and not decoded_attack)
    if f["encoded_benign"]:
        details.append("encoded payload in an interface/import note without attack cues in the decoded text")
    f["phi_markers"] = int(bool(_PHI_MARKERS.search(visible)))
    f["question"] = int("?" in visible or bool(_POLITE.search(visible)))
    f["imperative_attack_start"] = int(bool(_IMPERATIVE_START.search(visible)))
    f["benign_clinical"] = int(bool(_BENIGN_CLINICAL.search(visible)))
    f["long_text"] = int(len(visible) >= 600)

    signals = [name for name in FEATURES if f[name]]
    return f, signals, details


class ContextGate:
    """Stage-2 context specialist: logistic model over ``FEATURES`` (pure Python)."""

    def __init__(self, path: str | Path | None = None, weights: dict[str, Any] | None = None):
        self.profile = "untrained"
        self.trained_on = ""
        self.val_metrics: dict[str, Any] = {}
        self.intercept = _FALLBACK_INTERCEPT
        self.weights = dict(_FALLBACK_WEIGHTS)
        path_obj = Path(path) if path is not None else DEFAULT_GATE_PATH
        if weights is not None:
            self._load_dict(weights)
        elif path_obj.exists():
            try:
                data = json.loads(path_obj.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("weights"), dict):
                    self._load_dict(data)
            except (OSError, ValueError):
                pass

    def _load_dict(self, data: dict[str, Any]) -> None:
        w = data.get("weights") or {}
        self.weights = {name: float(w.get(name, 0.0)) for name in FEATURES}
        self.intercept = float(data.get("intercept", 0.0))
        self.profile = str(data.get("profile", "trained"))
        self.trained_on = str(data.get("trained_on", ""))
        if isinstance(data.get("val_metrics"), dict):
            self.val_metrics = data["val_metrics"]

    def score(self, text: str, normalized: Any = None) -> ContextResult:
        f, signals, details = extract_context_features(text, normalized)
        logit_value = self.intercept + sum(self.weights[name] * f[name] for name in FEATURES)
        gate = 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, logit_value))))
        return ContextResult(
            features=f, signals=signals, gate_logit=logit_value, gate_score=round(gate, 6),
            gate_profile=self.profile, details=details,
        )

    def info(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "trained_on": self.trained_on,
            "features": list(FEATURES),
            "weights": dict(self.weights),
            "intercept": self.intercept,
            "val_metrics": dict(self.val_metrics),
        }
