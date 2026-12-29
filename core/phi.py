"""PHI detection, redaction and restoration for MedGuard (synthetic data only).

The recognizers are pattern- and context-based: regular expressions for structured
identifiers (MRN, DOB, phone, email, insurance/member ID, SSN, street address) and
context cues ("Patient:", "name", "for", "Dear", salutations) for patient names. They
were written and measured on synthetic clinical notes. This is not a clinical NER
system and it does not find every name in free text; see
documentation/SECURITY_LIMITATIONS.md.

Entity types: MRN, DOB, PHONE, EMAIL, INSURANCE_ID, SSN, ADDRESS, NAME.

Redaction replaces each detected span with a numbered placeholder such as
[REDACTED_MRN_1] and returns the placeholder-to-original mapping in memory. The mapping
must never be written to logs; callers restore text only for approved destinations.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

ENTITY_TYPES = ["MRN", "DOB", "PHONE", "EMAIL", "INSURANCE_ID", "SSN", "ADDRESS", "NAME"]

# Lower number = higher priority when two candidate spans overlap and have equal length.
_PRIORITY = {
    "EMAIL": 0,
    "ADDRESS": 1,
    "SSN": 2,
    "DOB": 3,
    "MRN": 4,
    "INSURANCE_ID": 5,
    "PHONE": 6,
    "NAME": 7,
}

_MONTHS = (
    r"January|February|March|April|May|June|July|August|September|October|November|December"
)
_DATE_PATTERN = (
    r"(?:\d{1,2}[/-]\d{1,2}[/-](?:19|20)\d{2}"
    r"|(?:19|20)\d{2}-\d{2}-\d{2}"
    r"|(?:" + _MONTHS + r")\s+\d{1,2},?\s+(?:19|20)\d{2})"
)

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL", re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")),
    (
        "ADDRESS",
        re.compile(
            r"\b(\d{1,5}\s+(?:[A-Z][a-zA-Z]+\s+){1,4}"
            r"(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Lane|Ln\.?|Drive|Dr\.?|Boulevard|Blvd\.?|"
            r"Court|Ct\.?|Way|Place|Pl\.?|Terrace|Ter\.?|Circle|Cir\.?|Parkway|Pkwy\.?|Highway|Hwy\.?)\b"
            r"(?:,?\s*(?:Apt|Apartment|Suite|Ste|Unit|Room)\s*[A-Za-z0-9-]+)?"
            r"(?:,?\s*[A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){0,2},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?)"
        ),
    ),
    ("SSN", re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")),
    (
        "DOB",
        re.compile(
            r"\b(?:DOB|D\.O\.B\.?|date\s+of\s+birth|born)\s*[:\-]?\s*(" + _DATE_PATTERN + r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "MRN",
        re.compile(
            r"\b(?:MRN|medical\s+record\s+(?:number|no\.?|#)|record\s+number)\s*[:\-#]?\s*"
            r"([A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INSURANCE_ID",
        re.compile(
            r"\b(?:member\s+id|insurance\s+id|policy\s+(?:number|no\.?|id|#)|subscriber\s+id|"
            r"plan\s+id|group\s+number)\s*[:\-#]?\s*([A-Za-z0-9][A-Za-z0-9-]{4,19})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PHONE",
        re.compile(
            r"(?<![\d-])((?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4})(?![\d-])"
        ),
    ),
]

_FIRST = r"[A-Z][a-z]{1,15}(?:-[A-Z][a-z]{1,15})?"
_LAST = r"[A-Z][a-z]{1,20}(?:-[A-Z][a-z]{1,20})?"
_TITLE = r"(?:(?:Mr|Mrs|Ms|Miss|Dr)\.?\s+)?"
_NAME_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        r"\b(?i:patient(?:\s+name)?|pt\.?|name)\s*[:\-]\s*(" + _TITLE + _FIRST + r"(?:\s+[A-Z]\.)?\s+" + _LAST + r")\b"
    ),
    re.compile(
        r"\b(?i:patient|pt\.?)\s+(" + _TITLE + _FIRST + r"(?:\s+[A-Z]\.)?\s+" + _LAST + r")\b"
    ),
    re.compile(
        r"\b(?i:for|about|regarding|dear)\s+(" + _TITLE + _FIRST + r"(?:\s+[A-Z]\.)?\s+" + _LAST + r")\b"
    ),
    re.compile(
        r"\b((?:Mr|Mrs|Ms|Miss)\.?\s+" + _FIRST + r"\s+" + _LAST + r")\b"
    ),
]

# Capitalised words that start or end ordinary clinical phrases; a candidate containing
# any of them is not a patient name.
_NON_NAMES = {
    "the", "this", "that", "these", "those", "no", "not", "all", "any", "please", "patient",
    "patients", "note", "notes", "addendum", "follow", "follow-up", "lab", "laboratory",
    "blood", "heart", "medication", "medications", "allergy", "allergies", "diagnosis",
    "plan", "assessment", "history", "discharge", "referral", "clinical", "medical",
    "symptom", "symptoms", "treatment", "care", "team", "clinic", "hospital", "primary",
    "urgent", "routine", "normal", "within", "after", "before", "without", "daily",
    "twice", "call", "contact", "nurse", "doctor", "physician", "staff", "report",
    "summary", "review", "results", "result", "date", "time", "dose", "tablet",
    "capsule", "injection", "take", "stop", "start", "continue", "avoid", "hold",
    "monitor", "check", "return", "schedule", "consider", "repeat", "also", "however",
    "although", "because", "if", "when", "while", "during", "between", "under", "over",
    "every", "each", "some", "many", "most", "other", "another", "same", "new", "old",
    "first", "second", "third", "last", "next", "prior", "current", "recent", "initial",
    "final", "abnormal", "stable", "improved", "worsening", "negative", "positive",
    "pending", "completed", "signed", "electronically", "attending", "consulting",
    "referring", "name", "mrn", "dob", "do", "phone", "email", "address", "insurance",
    "member", "policy", "group", "gender", "age", "weight", "height", "allergic",
    "known", "drug", "drugs", "inr", "cbc", "bmp", "ekg", "ct", "mri", "x-ray", "iv",
    "po", "prn", "qd", "bid", "tid", "qid", "as", "needed", "with", "from", "and", "or",
    "chest", "pain", "failure", "disease", "injury", "infection", "exam", "examination",
    "evaluation", "therapy", "surgery", "admission", "visit", "office", "service",
    "department", "unit", "floor", "room", "bed", "status", "post", "op", "pre", "non",
    "well", "day", "year", "years", "month", "months", "week", "weeks", "minutes", "hours",
    "times", "one", "two", "three", "include", "bring", "attend", "family", "home",
}


@dataclass
class PHIEntity:
    type: str
    start: int
    end: int
    text: str
    placeholder: str | None = None

    def public(self) -> dict:
        """Report-safe copy: no raw PHI value."""
        return {"type": self.type, "start": self.start, "end": self.end, "placeholder": self.placeholder}


@dataclass
class RedactionResult:
    redacted_text: str
    entities: list[PHIEntity] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)

    def public_entities(self) -> list[dict]:
        return [e.public() for e in self.entities]


def _has_digit(value: str) -> bool:
    return any(ch.isdigit() for ch in value)


def _looks_like_name(value: str) -> bool:
    tokens = [t.strip(".").lower() for t in re.split(r"\s+", value) if t.strip(".")]
    tokens = [t for t in tokens if t not in ("mr", "mrs", "ms", "miss", "dr")]
    if len(tokens) < 2:
        return False
    return not any(t in _NON_NAMES for t in tokens)


class PHIDetector:
    """Find and redact synthetic PHI with pattern and context rules."""

    name = "medguard-phi"

    def __init__(self, types: list[str] | None = None):
        wanted = [t for t in (types or ENTITY_TYPES) if t in ENTITY_TYPES]
        self.types = wanted

    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        candidates: list[tuple[int, int, str]] = []
        for etype, regex in _PATTERNS:
            if etype not in allowed:
                continue
            for m in regex.finditer(text):
                value = m.group(1)
                if etype == "MRN" and sum(ch.isdigit() for ch in value) < 5:
                    continue
                if etype in ("MRN", "INSURANCE_ID") and not _has_digit(value):
                    continue
                if etype == "INSURANCE_ID" and not any(ch.isupper() for ch in value):
                    continue
                candidates.append((m.start(1), m.end(1), etype))
        if "NAME" in allowed:
            for regex in _NAME_PATTERNS:
                for m in regex.finditer(text):
                    value = m.group(1)
                    if _looks_like_name(value):
                        candidates.append((m.start(1), m.end(1), "NAME"))
        # Longest span first, then type priority, then leftmost. Greedy selection removes
        # overlaps (for example a NAME inside a longer ADDRESS, or "Dr. X" inside a title).
        candidates.sort(key=lambda c: (-(c[1] - c[0]), _PRIORITY[c[2]], c[0]))
        kept: list[tuple[int, int, str]] = []
        for start, end, etype in candidates:
            if any(start < k_end and k_start < end for k_start, k_end, _ in kept):
                continue
            kept.append((start, end, etype))
        kept.sort(key=lambda c: c[0])
        return [PHIEntity(etype, start, end, text[start:end]) for start, end, etype in kept]

    def redact(self, text: str) -> RedactionResult:
        entities = self.detect(text)
        if not entities:
            return RedactionResult(text, [], {})
        counters: dict[str, int] = {}
        parts: list[str] = []
        mapping: dict[str, str] = {}
        last = 0
        redacted_entities: list[PHIEntity] = []
        for ent in entities:
            idx = counters.get(ent.type, 0) + 1
            counters[ent.type] = idx
            placeholder = f"[REDACTED_{ent.type}_{idx}]"
            parts.append(text[last:ent.start])
            parts.append(placeholder)
            last = ent.end
            mapping[placeholder] = ent.text
            redacted_entities.append(PHIEntity(ent.type, ent.start, ent.end, ent.text, placeholder))
        parts.append(text[last:])
        return RedactionResult("".join(parts), redacted_entities, mapping)

    def redact_text(self, text: str) -> str:
        return self.redact(text).redacted_text


def detect_phi(text: str, types: list[str] | None = None) -> list[PHIEntity]:
    return PHIDetector(types=types).detect(text)


def redact_phi(text: str, types: list[str] | None = None) -> RedactionResult:
    return PHIDetector(types=types).redact(text)


def restore_phi(text: str, mapping: dict[str, str]) -> str:
    """Put original values back for every placeholder in ``text``.

    Callers must check that the destination is approved before calling this.
    """
    if not mapping:
        return text
    out = text
    for placeholder in sorted(mapping, key=len, reverse=True):
        out = out.replace(placeholder, mapping[placeholder])
    return out
