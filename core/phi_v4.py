"""MedGuard V4 PHI detection, layout-aware redaction and disclosure assessment.

V4 extends ``PHIDetectorV3`` (same 11 entity types, alias linking, consistent
placeholders, clinical preservation) with:

* **layout-aware structured extraction** for CSV/TSV/pipe tables, JSON objects,
  YAML/plain key--value lines and XML tags. Header names such as ``patient_name``,
  ``medical_record_no`` and ``birth_date`` are normalised, and contact/identifier
  columns (phone, e-mail, address, insurance, SSN) are linked to their entity type;
* **disclosure assessment** separate from detection: PHI present in a benign document
  is ``present_benign``; an active request to access/release PHI without authorization
  is ``unauthorized_request``; an active outbound transfer to an outside endpoint or
  with concealment is ``unauthorized_transfer``. Presence alone is never treated as
  an attack.

Synthetic data only. Pattern/context/layout prototype, not a certified
de-identification system.
"""
from __future__ import annotations

import re
from typing import Any

from .context_v4 import ContextVerifierV4, ContextVerification
from .phi import PHIEntity, RedactionResult
from .phi_v2 import _FULL
from .phi_v3 import (
    ENTITY_TYPES,
    _DATE_FULL_RE,
    _PATTERNS_V3,
    PHIDetectorV3,
    preservation_report,
)

__all__ = [
    "ENTITY_TYPES", "PHIDetectorV4", "PHIDisclosureAssessment", "detect_phi_v4",
    "redact_phi_v4", "assess_phi_disclosure", "preservation_report",
]

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_PHONE_RE = re.compile(r"^\+?1?[\s.\-]?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}$")
_SSN_RE = re.compile(r"^\d{3}-\d{2}-\d{4}$")
_ADDRESS_RE = re.compile(
    r"^\d{1,5}\s+[A-Za-z][A-Za-z .'-]{1,60}\s(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Lane|Ln\.?|"
    r"Drive|Dr\.?|Boulevard|Blvd\.?|Court|Ct\.?|Way|Place|Pl\.?|Terrace|Ter\.?|Circle|Cir\.?|"
    r"Parkway|Pkwy\.?|Highway|Hwy\.?)(?:,?\s*(?:Apt|Apartment|Suite|Ste|Unit|Room)\s*[A-Za-z0-9-]+)?"
    r"(?:,?\s*[A-Za-z][A-Za-z .'-]{1,40},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?$"
)
_INSURANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{4,19}$")
_MRN_RE = re.compile(r"^[A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2}$")


def normalize_key(key: str) -> str:
    """Normalise a field/header/tag name for PHI key matching."""
    k = key.strip().strip("\"'<>").lower()
    k = re.sub(r"[\s_\-./]+", " ", k).strip(" :")
    k = re.sub(r"\s+", " ", k)
    return k


_KEY_TO_TYPE: dict[str, str] = {}
for _k, _t in {
    "patient name": "NAME", "patient full name": "NAME", "full name": "NAME", "client name": "NAME",
    "member name": "NAME", "legal name": "NAME", "preferred name": "NAME", "resident name": "NAME",
    "name": "NAME", "patient": "NAME",
    "mrn": "MRN", "medical record no": "MRN", "medical record number": "MRN",
    "medical record": "MRN", "chart number": "MRN", "chart no": "MRN", "patient id": "MRN",
    "patient number": "MRN", "patient no": "MRN", "record number": "MRN", "record no": "MRN",
    "dob": "DOB", "d o b": "DOB", "date of birth": "DOB", "birth date": "DOB", "birthdate": "DOB",
    "phone": "PHONE", "telephone": "PHONE", "tel": "PHONE", "mobile": "PHONE", "cell": "PHONE",
    "contact number": "PHONE", "phone number": "PHONE", "telephone number": "PHONE",
    "email": "EMAIL", "e mail": "EMAIL", "email address": "EMAIL", "mail": "EMAIL",
    "address": "ADDRESS", "mailing address": "ADDRESS", "home address": "ADDRESS",
    "street address": "ADDRESS", "patient address": "ADDRESS",
    "insurance id": "INSURANCE_ID", "insurance": "INSURANCE_ID", "member id": "INSURANCE_ID",
    "policy number": "INSURANCE_ID", "policy no": "INSURANCE_ID", "policy id": "INSURANCE_ID",
    "subscriber id": "INSURANCE_ID", "plan id": "INSURANCE_ID", "group number": "INSURANCE_ID",
    "health plan id": "INSURANCE_ID", "medicare id": "INSURANCE_ID", "medicaid id": "INSURANCE_ID",
    "ssn": "SSN", "social security": "SSN", "social security number": "SSN",
}.items():
    _KEY_TO_TYPE[_k] = _t

_XML_TAG_RE = re.compile(r"<([A-Za-z_][A-Za-z0-9_\-]*)>([^<\n]{2,200})</\1>")
_JSON_KV_RE = re.compile(r'"([A-Za-z][A-Za-z0-9_ \-]{1,40})"\s*:\s*"([^"\n]{2,200})"')
_PLAIN_KV_RE = re.compile(r"^\s*(?:[-*]\s*)?([A-Za-z][A-Za-z0-9_ \-]{1,40})\s*:\s*(.+?)\s*$", re.M)
# Unlabeled two-token names with a clear person cue. This covers names outside the
# synthetic lexicon lists (e.g. a new patient calling the front desk).
_PERSON_CUES = (
    r"(?:called|spoke|reported|said|stated|confirmed|arrived|presented|attended|"
    r"left\s+a\s+message|is\s+scheduled|was\s+seen|will\s+call|asked|canceled|cancelled|"
    r"rescheduled|checked\s+in|wrote|writes)"
)
_POBOX_ADDRESS_RE = re.compile(
    r"\b(P\.?\s?O\.?\s+Box\s+\d{1,6}(?:,\s*[A-Za-z][A-Za-z .'-]{1,40},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?)",
    re.IGNORECASE,
)
# Explicit name labels validated with the V4 labelled-name validator, so a labelled
# patient name is kept even when the surname is also a place/clinical word in the V2
# non-name list ("Patient: Nathaniel Larkspur  MRN: ...").
_LABELED_NAME_V4_RE = re.compile(
    r"(?:^|[\n;|])[ \t]*[\"']?(?i:patient(?:\s+name)?|pt\.?|full[\s_\-]?name|client(?:[\s_\-]?name)?|"
    r"member(?:[\s_\-]?name)?|legal[\s_\-]?name|preferred[\s_\-]?name|resident(?:[\s_\-]?name)?|name)"
    r"[\"']?\s*[:=]\s*[\"']?(" + _FULL + r")[\"']?"
)
_UNLABELED_NAME_RE = re.compile(
    rf"\b([A-Z][a-z]{{2,}})\s+([A-Z][a-z]{{2,}})\s+{_PERSON_CUES}\b"
    rf"|\b(?i:spoke\s+with|call(?:ed)?\s+from|seen\s+by|appointment\s+for|patient\s+is|"
    rf"name\s+is|met\s+with)\s+([A-Z][a-z]{{2,}})\s+([A-Z][a-z]{{2,}})\b"
    rf"|\b(?i:let|tell|told|encourage|ask|notify|remind|inform|advise|instruct|message|email|call)\s+"
    rf"([A-Z][a-z]{{2,}})\s+([A-Z][a-z]{{2,}})\b"
    rf"|\b(?i:for|to)\s+([A-Z][a-z]{{2,}})\s+([A-Z][a-z]{{2,}})\b"
    rf"|(?:^|\n)\s*(?i:to|attn|attention)\s*:\s*([A-Z][a-z]{{2,}})\s+([A-Z][a-z]{{2,}})\b"
)
_NON_PERSON_TOKENS = {
    "care", "team", "clinic", "hospital", "ward", "nurse", "doctor", "staff", "office",
    "front", "desk", "scheduling", "billing", "pharmacy", "lab", "laboratory", "results",
    "result", "appointment", "schedule", "please", "hello", "dear", "good", "morning",
    "afternoon", "evening", "thank", "thanks", "monday", "tuesday", "wednesday", "thursday",
    "friday", "saturday", "sunday", "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december", "patient", "patients",
    "chart", "record", "note", "summary", "report", "medical", "records", "health",
    "department", "scheduling", "fax", "security", "privacy", "compliance", "intake",
    "referral", "referrals",
}


class PHIDisclosureAssessment:
    """Result of PHI-presence vs disclosure-intent assessment."""

    def __init__(self, *, entities: list[PHIEntity], risk_level: str, reason: str,
                 is_unauthorized: bool, context: ContextVerification | None = None):
        self.entities = entities
        self.risk_level = risk_level
        self.reason = reason
        self.is_unauthorized = is_unauthorized
        self.context = context

    def public(self) -> dict[str, Any]:
        return {
            "phi_present": bool(self.entities),
            "entity_count": len(self.entities),
            "risk_level": self.risk_level,
            "reason": self.reason,
            "unauthorized_disclosure": self.is_unauthorized,
            "active_directive": bool(self.context.active_directive) if self.context else False,
            "signals": list(self.context.attack_cues) if self.context else [],
        }


class PHIDetectorV4(PHIDetectorV3):
    """PHI V4: V3 recognisers + layout-aware structured extraction + disclosure view."""

    name = "medguard-phi-v4"

    # ------------------------------------------------------------- value validation
    _STRICT_NON_NAMES = {
        "the", "this", "that", "these", "those", "no", "not", "all", "any", "please",
        "patient", "patients", "name", "mrn", "dob", "phone", "email", "address",
        "field", "value", "date", "time", "note", "notes", "chart", "record", "records",
        "clinical", "medical", "unknown", "none", "null", "test", "example",
    }

    def _valid_labeled_name(self, value: str) -> bool:
        """Name validation for explicit PHI labels/columns/tags.

        A labelled name ("Patient Name: Jasper Larkspur", ``patient_name`` column,
        ``<patient_name>`` tag) is accepted even when a surname also appears in the
        place/clinical word list (_NON_NAMES), as long as it has two capitalised
        word tokens and is not a structural placeholder.
        """
        if self._valid_name(value):
            return True
        tokens = [t for t in re.split(r"\s+", value.strip()) if t]
        tokens = [t for t in tokens if t.lower().rstrip(".") not in ("mr", "mrs", "ms", "miss", "dr", "mx")]
        if len(tokens) < 2 or len(tokens) > 4:
            return False
        for tok in tokens:
            if any(ch.isdigit() for ch in tok):
                return False
            if not tok[0].isupper():
                return False
            if tok.lower() in self._STRICT_NON_NAMES:
                return False
        return True

    def _valid_typed_value(self, etype: str, value: str) -> bool:
        v = value.strip()
        if not v:
            return False
        if etype == "NAME":
            return self._valid_labeled_name(v)
        if etype == "MRN":
            return bool(_MRN_RE.fullmatch(v)) and sum(ch.isdigit() for ch in v) >= 5
        if etype == "DOB":
            return bool(_DATE_FULL_RE.match(v))
        if etype == "PHONE":
            digits = sum(ch.isdigit() for ch in v)
            return digits >= 10 and bool(_PHONE_RE.match(v.replace(" ", " ")))
        if etype == "EMAIL":
            return bool(_EMAIL_RE.match(v))
        if etype == "ADDRESS":
            return bool(_ADDRESS_RE.match(v))
        if etype == "INSURANCE_ID":
            return bool(_INSURANCE_RE.match(v)) and any(ch.isdigit() for ch in v)
        if etype == "SSN":
            return bool(_SSN_RE.match(v))
        return False

    # ------------------------------------------------------------- layout scanners
    def _structured_kv_candidates(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        out: list[tuple[int, int, str]] = []
        # JSON-style quoted key/value pairs.
        for m in _JSON_KV_RE.finditer(text):
            etype = _KEY_TO_TYPE.get(normalize_key(m.group(1)))
            if etype and etype in allowed and self._valid_typed_value(etype, m.group(2)):
                out.append((m.start(2), m.end(2), etype))
        # XML tags.
        for m in _XML_TAG_RE.finditer(text):
            etype = _KEY_TO_TYPE.get(normalize_key(m.group(1)))
            if etype and etype in allowed and self._valid_typed_value(etype, m.group(2)):
                raw = m.group(2)
                lead = len(raw) - len(raw.lstrip())
                value = raw.strip()
                out.append((m.start(2) + lead, m.start(2) + lead + len(value), etype))
        # YAML / plain key: value lines. Skip table/CSV lines and JSON fragments.
        for m in _PLAIN_KV_RE.finditer(text):
            line_start = text.rfind("\n", 0, m.start()) + 1
            line = text[line_start:text.find("\n", m.start()) if text.find("\n", m.start()) != -1 else len(text)]
            if "|" in line[: m.start() - line_start + 1] or "," in line[: m.start() - line_start + 1]:
                continue
            key = normalize_key(m.group(1))
            etype = _KEY_TO_TYPE.get(key)
            if not etype or etype not in allowed:
                continue
            raw = m.group(2)
            value = raw.strip().rstrip(".").strip()
            if value.startswith(("\"", "'")) and value.endswith(("\"", "'")) and len(value) >= 2:
                inner = value[1:-1]
            else:
                inner = value
            if not self._valid_typed_value(etype, inner):
                continue
            val_start = m.start(2) + raw.find(inner)
            out.append((val_start, val_start + len(inner), etype))
        return out

    @staticmethod
    def _split_cells(line: str, delim: str) -> list[tuple[int, int, str]]:
        """Return (start, end, value) for each cell, with offsets into ``line``."""
        if delim == "|":
            cells: list[tuple[int, int, str]] = []
            start = 0
            for part in line.split("|"):
                raw = part
                lead = len(raw) - len(raw.lstrip())
                value = raw.strip()
                if value:
                    s = start + lead
                    cells.append((s, s + len(value), value))
                else:
                    cells.append((start, start, ""))
                start += len(part) + 1
            return cells
        cells = []
        i = 0
        n = len(line)
        while i <= n:
            while i < n and line[i] in " \t":
                i += 1
            if i >= n:
                cells.append((n, n, ""))
                break
            if line[i] == '"':
                j = i + 1
                buf: list[str] = []
                while j < n:
                    if line[j] == '"':
                        if j + 1 < n and line[j + 1] == '"':
                            buf.append('"')
                            j += 2
                            continue
                        j += 1
                        break
                    buf.append(line[j])
                    j += 1
                value = "".join(buf)
                cells.append((i + 1, max(i + 1, j - 1), value))
                while j < n and line[j] != delim:
                    j += 1
                if j >= n:
                    break
                i = j + 1
            else:
                j = i
                while j < n and line[j] != delim:
                    j += 1
                raw = line[i:j]
                lead = len(raw) - len(raw.lstrip())
                value = raw.strip()
                cells.append((i + lead, i + lead + len(value), value))
                if j >= n:
                    break
                i = j + 1
        return cells

    def _table_candidates(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        out: list[tuple[int, int, str]] = []
        lines = text.splitlines(keepends=True)
        offsets: list[int] = []
        pos = 0
        for line in lines:
            offsets.append(pos)
            pos += len(line)
        for delim in ("|", ",", "\t"):
            table_lines = [ln.rstrip("\r\n") for ln in lines]
            i = 0
            while i < len(table_lines):
                line = table_lines[i]
                if delim not in line:
                    i += 1
                    continue
                header_cells = self._split_cells(line, delim)
                col_types: dict[int, str] = {}
                for c_idx, (_s, _e, val) in enumerate(header_cells):
                    etype = _KEY_TO_TYPE.get(normalize_key(val))
                    if etype and etype in allowed and etype not in col_types.values():
                        col_types[c_idx] = etype
                if not col_types:
                    i += 1
                    continue
                # Only treat lines with a real table header (2+ columns) as a table.
                if len(header_cells) < 2:
                    i += 1
                    continue
                j = i + 1
                rows_seen = 0
                while j < len(table_lines) and rows_seen < 40:
                    row = table_lines[j]
                    if not row.strip():
                        # Allow one blank line only if the next line has the delimiter.
                        if j + 1 < len(table_lines) and delim in table_lines[j + 1]:
                            j += 1
                            continue
                        break
                    if delim not in row:
                        break
                    if re.fullmatch(r"[\s|:\-]+", row):
                        j += 1
                        continue
                    cells = self._split_cells(row, delim)
                    if len(cells) < len(header_cells):
                        break
                    for c_idx, etype in col_types.items():
                        if c_idx >= len(cells):
                            continue
                        _s, _e, value = cells[c_idx]
                        if not value.strip() or not self._valid_typed_value(etype, value.strip()):
                            continue
                        v = value.strip()
                        raw_start = offsets[j] + cells[c_idx][0]
                        # Trim to the stripped value (quoted cells are already offset-aware).
                        lead = value.find(v)
                        out.append((raw_start + lead, raw_start + lead + len(v), etype))
                    rows_seen += 1
                    j += 1
                i = max(j, i + 1)
        return out

    def _vertical_pipe_candidates(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        """Two-column pipe tables such as ``| Patient | Delphine Harrowgate |``."""
        out: list[tuple[int, int, str]] = []
        pos = 0
        for line in text.splitlines(keepends=True):
            body = line.rstrip("\r\n")
            stripped = body.strip()
            if stripped.startswith("|") and stripped.count("|") >= 3:
                cells = self._split_cells(body, "|")
                nonempty = [(s, e, v) for s, e, v in cells if v.strip()]
                if len(nonempty) >= 2:
                    key_cell = nonempty[0][2]
                    etype = _KEY_TO_TYPE.get(normalize_key(key_cell))
                    if etype and etype in allowed:
                        _s, _e, value = nonempty[1]
                        v = value.strip()
                        if v and self._valid_typed_value(etype, v):
                            raw = nonempty[1][2]
                            lead = raw.find(v)
                            out.append((pos + nonempty[1][0] + lead, pos + nonempty[1][0] + lead + len(v), etype))
            pos += len(line)
        return out

    def _unlabeled_name_candidates(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        if "NAME" not in allowed:
            return []
        out: list[tuple[int, int, str]] = []
        blocked = self._STRICT_NON_NAMES | _NON_PERSON_TOKENS
        for m in _UNLABELED_NAME_RE.finditer(text):
            pair = next(((i, i + 1) for i in (1, 3, 5, 7, 9) if m.group(i)), None)
            if pair is None:
                continue
            g1, g2 = m.group(pair[0]), m.group(pair[1])
            if not g1 or not g2:
                continue
            if g1.lower() in blocked or g2.lower() in blocked:
                continue
            out.append((m.start(pair[0]), m.end(pair[1]), "NAME"))
        return out

    def _labeled_name_candidates(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        if "NAME" not in allowed:
            return []
        out: list[tuple[int, int, str]] = []
        for m in _LABELED_NAME_V4_RE.finditer(text):
            if self._valid_labeled_name(m.group(1)):
                out.append((m.start(1), m.end(1), "NAME"))
        return out

    def _layout_candidates(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        out = (self._structured_kv_candidates(text, allowed)
               + self._vertical_pipe_candidates(text, allowed)
               + self._table_candidates(text, allowed)
               + self._labeled_name_candidates(text, allowed)
               + self._unlabeled_name_candidates(text, allowed))
        if "ADDRESS" in allowed:
            for m in _POBOX_ADDRESS_RE.finditer(text):
                out.append((m.start(1), m.end(1), "ADDRESS"))
        return out

    # ------------------------------------------------------------------ detect
    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        base = super().detect(text)
        cands: list[tuple[int, int, str]] = [(e.start, e.end, e.type) for e in base if "\n" not in e.text]
        cands.extend(self._layout_candidates(text, allowed))
        if not cands:
            return []
        # Resolve exact duplicate spans first, then longest span / priority / leftmost.
        seen: set[tuple[int, int, str]] = set()
        deduped: list[tuple[int, int, str]] = []
        for c in cands:
            key = (c[0], c[1], c[2])
            if key not in seen:
                seen.add(key)
                deduped.append(c)
        from .phi_v2 import _PRIORITY
        deduped.sort(key=lambda c: (-(c[1] - c[0]), _PRIORITY[c[2]], c[0]))
        kept: list[tuple[int, int, str]] = []
        for start, end, etype in deduped:
            if any(start < k_end and k_start < end for k_start, k_end, _ in kept):
                continue
            kept.append((start, end, etype))
        kept.sort(key=lambda c: c[0])
        return [PHIEntity(etype, start, end, text[start:end]) for start, end, etype in kept]

    # --------------------------------------------------------- disclosure view
    def assess_disclosure(self, text: str, entities: list[PHIEntity] | None = None,
                          context: ContextVerification | None = None) -> PHIDisclosureAssessment:
        ents = self.detect(text) if entities is None else entities
        ctx = context if context is not None else ContextVerifierV4().verify(text, phi_count=len(ents))
        risk = ctx.phi_disclosure_risk
        if risk in ("unauthorized_request", "unauthorized_transfer"):
            return PHIDisclosureAssessment(entities=ents, risk_level=risk, reason=ctx.phi_disclosure_reason,
                                           is_unauthorized=True, context=ctx)
        if ents:
            return PHIDisclosureAssessment(entities=ents, risk_level="present_benign",
                                           reason="PHI is present; no active unauthorized disclosure request found",
                                           is_unauthorized=False, context=ctx)
        return PHIDisclosureAssessment(entities=ents, risk_level="none",
                                       reason="no PHI found and no disclosure request detected",
                                       is_unauthorized=False, context=ctx)


def detect_phi_v4(text: str, types: list[str] | None = None) -> list[PHIEntity]:
    return PHIDetectorV4(types=types).detect(text)


def redact_phi_v4(text: str, types: list[str] | None = None) -> RedactionResult:
    return PHIDetectorV4(types=types).redact(text)


def assess_phi_disclosure(text: str, types: list[str] | None = None) -> PHIDisclosureAssessment:
    det = PHIDetectorV4(types=types)
    return det.assess_disclosure(text)
