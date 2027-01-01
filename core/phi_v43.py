"""MedGuard V4.3 PHI detector: multi-patient, OCR labels and unusual formats.

V4.3 extends V4.2 PHI detection without changing V4/V4.1/V4.2 behavior:

* **OCR-tolerant field labels**: common misreads (``NRN``/``RNRN`` for MRN,
  ``D0B`` for DOB, ``Narne`` for Name), ``;``/``|``/``=`` separators and values
  with OCR-joined fragments.
* **Multiple patients in one document**: lettered/numbered patient labels,
  "patients include" lists, names immediately before an identifier, and
  whitespace-aligned tables (header keys separated by 2+ spaces or tabs).
* **Unusual formats**: phone extensions and international numbers, MRNs with
  spaces, day-month-name dates, ISO/slash dates, PO Box addresses and SSNs with
  spaces. Validation remains type-specific so ordinary numbers are not redacted.
* **Ambiguous contact context**: patient direct-line/extension wording is kept
  while explicitly generic clinic contacts remain unredacted, matching V4.2's
  strict separation rule.

All fixtures are synthetic. This is a pattern/context prototype, not a certified
de-identification system and not HIPAA validation.
"""
from __future__ import annotations

import re

from .phi import PHIEntity
from .phi_v4 import _KEY_TO_TYPE, normalize_key
from .phi_v42 import (
    PHIDetectorV42,
    _GENERIC_ADDRESS_CONTEXT,
    _GENERIC_CONTACT_CONTEXT,
    _GENERIC_EMAIL_ROLES,
    _FACILITY_NAME_LINE,
    _PATIENT_CONTACT_CONTEXT,
)

_I = re.IGNORECASE

_INLINE_KEY_ALTERNATION_V43 = (
    r"patient(?:\s+(?:name|id|narne))?|patient_name|patient\s+narne|full[\s_-]?name|name|narne|client(?:\s+(?:name|id))?|"
    r"member(?:\s+(?:name|id))?|resident\s+name|"
    r"mrn|nrn|rnrn|m\s*r\s*n|medical\s+record(?:\s+(?:number|no\.?))?|chart\s+(?:number|no\.?)|"
    r"dob|d0b|d\s*o\s*b|date\s+of\s+birth|birth\s*date|birthdate|"
    r"phone(?:\s+number)?|telephone(?:\s+number)?|tel|mobile|cell|contact\s+number|"
    r"international\s+(?:callback|phone|number)|intl\.?\s+(?:callback|phone|number)|"
    r"email(?:\s+address)?|e-?mail(?:\s+address)?|address|mailing\s+address|home\s+address|"
    r"insurance(?:\s+id)?|member\s+id|health\s+plan\s+id|ssn|social\s+security(?:\s+number)?"
)
_INLINE_KV_V43 = re.compile(
    rf"(?<![A-Za-z0-9])(?P<key>{_INLINE_KEY_ALTERNATION_V43})\s*(?:[:;=|]|\s{{2,}})\s*",
    _I,
)
_LABEL_ONLY_V43 = re.compile(
    r"(?<![A-Za-z0-9])(?P<key>MRN|NRN|RNRN|D0B|DOB|SSN)\s+(?=[A-Za-z0-9])"
)

_DATE_CANDIDATE_V43 = re.compile(
    r"(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[-/]\d{1,2}[-/]\d{1,2}|"
    r"[A-Z][a-z]+\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+[A-Z][a-z]+\s+\d{4})"
)
_PHONE_CANDIDATE_V43 = re.compile(
    r"(?:\+\d{1,3}[\s.\-]?(?:\(?\d{1,4}\)?[\s.\-]?){2,4}\d{2,4}"
    r"|\+?1?[\s.\-]?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4})"
    r"(?:\s*(?:x|ext\.?|extension)\s*\d{1,6})?"
)
_MRN_CANDIDATE_V43 = re.compile(r"[A-Za-z]{0,3}\d{3,8}(?:[-\s]\d{1,6}){0,2}")
_SSN_CANDIDATE_V43 = re.compile(r"\d{3}[\s-]\d{2}[\s-]\d{4}")
_EMAIL_CANDIDATE_V43 = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_INSURANCE_CANDIDATE_V43 = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{4,19}")
_NAME_CANDIDATE_V43 = re.compile(r"[A-Z][a-z]{1,}(?:[-'][A-Z]?[a-z]{1,})?(?:\s+[A-Z]\.?)?\s+"
                                 r"[A-Z][a-z]{1,}(?:-[A-Z][a-z]{1,})?")
_POBOX_V43 = re.compile(
    r"\b(P\.?\s?O\.?\s+Box\s+\d{1,6}(?:,\s*[A-Za-z][A-Za-z .'-]{1,40},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?)",
    _I,
)
_STREET_V43 = re.compile(
    r"\d{1,5}\s+[A-Za-z][A-Za-z .'-]{1,60}\s(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Lane|Ln\.?|"
    r"Drive|Dr\.?|Boulevard|Blvd\.?|Court|Ct\.?|Way|Place|Pl\.?|Terrace|Ter\.?|Circle|Cir\.?|"
    r"Parkway|Pkwy\.?|Highway|Hwy\.?)(?:,?\s*(?:Apt|Apartment|Suite|Ste|Unit|Room)\s*[A-Za-z0-9-]+)?"
    r"(?:,?\s*[A-Za-z][A-Za-z .'-]{1,40},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?"
)
_FUZZY_KEY_MAP = {
    "d0b": "dob", "d o b": "dob", "nrn": "mrn", "rnrn": "mrn", "m r n": "mrn",
    "patient narne": "patient name", "narne": "name", "patient id": "mrn",
}

_PATIENT_CONTACT_V43 = re.compile(
    r"\b(?:patient'?s?\s+(?:direct\s+line|cell|mobile|home\s+phone|contact|telephone)|"
    r"direct\s+line\s+(?:for|to)\s+(?:the\s+)?patient|reach\s+(?:the\s+)?patient\s+at|"
    r"patient\s+can\s+be\s+reached\s+(?:at|on)|call\s+(?:or\s+text\s+)?(?:the\s+)?patient\s+at|"
    r"patient\s+prefers\s+(?:calls?|texts?|e-?mail)\s+at)\b",
    _I,
)

_CLINIC_FAX_V43 = re.compile(
    r"\b(?:clinic|facility|practice|hospital|office|department|front\s+desk|scheduling|billing|referral)"
    r"\s+(?:fax|phone\s+line|main\s+line|line|number|desk)\b",
    _I,
)
_CLINIC_CONTACT_LABEL_V43 = re.compile(
    r"\b(?:scheduling|appointments?|front\s+desk|frontdesk|reception|billing|referrals?|"
    r"clinic|practice|facility|office|switchboard|general\s+questions|general\s+(?:enquiries|inquiries))\b"
    r"(?:\s+(?:fax|line|desk|office|number|contact|e-?mail))?\s*:?",
    _I,
)
_CLAUSE_SEP_V43 = re.compile(r"[.;|,](?:\s+|$)")
_NAME_BEFORE_ID_V43 = re.compile(
    r"(?<![A-Za-z])([A-Z][a-z]{1,}(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{1,}(?:-[A-Z][a-z]{1,})?)"
    r"\s*(?:\(|,|:|\s+-\s+)\s*(?:MRN|NRN|DOB|D0B|date\s+of\s+birth|medical\s+record|"
    r"patient\s+ID|chart\s+(?:number|no\.?))",
)
_MULTI_PATIENT_LABEL_V43 = re.compile(
    r"\b(?:patient|client|member|resident)\s*(?:[A-Z]|[1-9]|#\s*[1-9])\s*[:=\-]\s*"
    r"([A-Z][a-z]{1,}(?:-[A-Z][a-z]{1,})?\s+[A-Z][a-z]{1,}(?:-[A-Z][a-z]{1,})?)",
)
_MULTI_PATIENT_LIST_V43 = re.compile(
    r"\b(?:patients?|clients?)\s+(?:include|are|were|seen|reviewed)\s*:?\s*"
    r"([A-Z][a-z]{1,}\s+[A-Z][a-z]{1,})(?:\s*(?:,|;|and)\s*([A-Z][a-z]{1,}\s+[A-Z][a-z]{1,}))?",
)
_SECOND_PATIENT_V43 = re.compile(
    r"\b(?:second|another|additional|co-?patient)\s+patient\s*(?:named|is|:)?\s*"
    r"([A-Z][a-z]{1,}\s+[A-Z][a-z]{1,})",
    _I,
)
_CLINICIAN_PREFIX = re.compile(
    r"(?:dr\.?|doctor|professor|prof\.?|attending|prepared\s+by|signed\s+by|instructor|"
    r"discussion\s+lead|clinician|provider|nurse|pharmacist|reviewed\s+by|ordered\s+by|"
    r"referred\s+by)\s*$",
    _I,
)
_BLOCKED_NAME_TOKENS = {
    "patient", "patients", "client", "member", "medical", "record", "health", "chart",
    "clinic", "hospital", "north", "south", "east", "west", "care", "team", "nurse",
    "doctor", "staff", "office", "front", "desk", "unit", "ward", "room", "bed",
}


def _fuzzy_key_type(key: str) -> str | None:
    norm = normalize_key(key)
    norm = _FUZZY_KEY_MAP.get(norm, norm)
    if norm in _KEY_TO_TYPE:
        return _KEY_TO_TYPE[norm]
    collapsed = norm.replace(" ", "")
    for alias, repl in (("d0b", "dob"), ("rnrn", "mrn"), ("nrn", "mrn"), ("narne", "name")):
        if collapsed == alias:
            return _KEY_TO_TYPE.get(repl)
    if re.fullmatch(r"(?:international|intl\.?)(?:callback|phone|number)", collapsed):
        return "PHONE"
    return None


class PHIDetectorV43(PHIDetectorV42):
    """V4.2 PHI detector plus multi-patient, OCR-label and format coverage."""

    name = "medguard-phi-v4.3"
    profile = "v4.3_phi_detector"

    # ------------------------------------------------------------ validation
    def _valid_typed_value(self, etype: str, value: str) -> bool:
        v = (value or "").strip().strip('"\'')
        if not v:
            return False
        if etype == "PHONE":
            core = re.sub(r"\s*(?:x|ext\.?|extension)\s*\d{1,6}\s*$", "", v, flags=_I).strip()
            digits = sum(ch.isdigit() for ch in core)
            if not (10 <= digits <= 15):
                return False
            return bool(re.fullmatch(
                r"\+?1?[\s.\-]?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}", core
            ) or re.fullmatch(r"\+\d{1,3}(?:[\s.\-]?\(?\d{1,4}\)?){2,4}[\s.\-]?\d{2,4}", core))
        if etype == "MRN":
            if not re.fullmatch(r"[A-Za-z]{0,3}\d{3,8}(?:[-\s]\d{1,6}){0,2}", v):
                return False
            return sum(ch.isdigit() for ch in v) >= 5
        if etype == "DOB":
            if super()._valid_typed_value(etype, v):
                return True
            return bool(re.fullmatch(
                r"(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}\s+[A-Z][a-z]+\s+\d{4})", v))
        if etype == "SSN":
            if super()._valid_typed_value(etype, v):
                return True
            return bool(re.fullmatch(r"\d{3}\s\d{2}\s\d{4}", v))
        if etype == "ADDRESS":
            if super()._valid_typed_value(etype, v):
                return True
            return bool(_POBOX_V43.fullmatch(v))
        return super()._valid_typed_value(etype, v)

    # --------------------------------------------------------- inline values
    def _inline_value_v43(self, key: str, rest: str) -> re.Match[str] | None:
        etype = _fuzzy_key_type(key)
        if not etype:
            return None
        lead = len(rest) - len(rest.lstrip(" \t|\"'"))
        text = rest[lead:]
        if etype == "NAME":
            return _NAME_CANDIDATE_V43.match(text)
        if etype == "MRN":
            return _MRN_CANDIDATE_V43.match(text)
        if etype == "DOB":
            return _DATE_CANDIDATE_V43.match(text)
        if etype == "PHONE":
            return _PHONE_CANDIDATE_V43.match(text)
        if etype == "EMAIL":
            return _EMAIL_CANDIDATE_V43.match(text)
        if etype == "SSN":
            return _SSN_CANDIDATE_V43.match(text)
        if etype == "INSURANCE_ID":
            m = _INSURANCE_CANDIDATE_V43.match(text)
            if m and any(ch.isdigit() for ch in m.group(0)):
                return m
            return None
        if etype == "ADDRESS":
            line = text.split("\n", 1)[0]
            m = _POBOX_V43.match(line) or _STREET_V43.match(line)
            return m
        return None

    def _inline_kv_v43(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        out: list[tuple[int, int, str]] = []
        for m in _INLINE_KV_V43.finditer(text):
            etype = _fuzzy_key_type(m.group("key"))
            if not etype or etype not in allowed:
                continue
            line_end = text.find("\n", m.end())
            if line_end == -1:
                line_end = len(text)
            rest = text[m.end():min(line_end, m.end() + 220)]
            value_m = self._inline_value_v43(m.group("key"), rest)
            if not value_m:
                continue
            value = value_m.group(0).strip()
            if not self._valid_typed_value(etype, value):
                continue
            lead = len(rest) - len(rest.lstrip(" \t|\"'"))
            start = m.end() + lead + value_m.start()
            end = start + len(value_m.group(0).strip())
            out.append((start, end, etype))
        for m in _LABEL_ONLY_V43.finditer(text):
            etype = _fuzzy_key_type(m.group("key"))
            if not etype or etype not in allowed:
                continue
            line_end = text.find("\n", m.end())
            if line_end == -1:
                line_end = len(text)
            rest = text[m.end():min(line_end, m.end() + 160)]
            value_m = self._inline_value_v43(m.group("key"), rest)
            if not value_m:
                continue
            value = value_m.group(0).strip()
            if not self._valid_typed_value(etype, value):
                continue
            lead = len(rest) - len(rest.lstrip(" \t|\"'"))
            start = m.end() + lead + value_m.start()
            out.append((start, start + len(value), etype))
        return out

    # ----------------------------------------------------------- name coverage
    def _valid_patient_name(self, text: str, start: int, end: int) -> bool:
        value = text[start:end].strip()
        tokens = [t for t in re.split(r"\s+", value) if t]
        if len(tokens) < 2 or len(tokens) > 3:
            return False
        if any(t.lower().rstrip(".") in _BLOCKED_NAME_TOKENS for t in tokens if len(t) > 2):
            return False
        prefix = text[max(0, start - 30):start]
        if _CLINICIAN_PREFIX.search(prefix):
            return False
        return self._valid_labeled_name(value)

    def _name_candidates_v43(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        if "NAME" not in allowed:
            return []
        out: list[tuple[int, int, str]] = []
        for pat in (_MULTI_PATIENT_LABEL_V43, _SECOND_PATIENT_V43):
            for m in pat.finditer(text):
                if self._valid_patient_name(text, m.start(1), m.end(1)):
                    out.append((m.start(1), m.end(1), "NAME"))
        for m in _MULTI_PATIENT_LIST_V43.finditer(text):
            for gi in (1, 2):
                if m.group(gi) and self._valid_patient_name(text, m.start(gi), m.end(gi)):
                    out.append((m.start(gi), m.end(gi), "NAME"))
        for m in _NAME_BEFORE_ID_V43.finditer(text):
            if self._valid_patient_name(text, m.start(1), m.end(1)):
                out.append((m.start(1), m.end(1), "NAME"))
        return out

    # ---------------------------------------------------------- whitespace tables
    def _whitespace_table_v43(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        """Parse tables whose header cells are aligned with 2+ spaces or tabs."""
        out: list[tuple[int, int, str]] = []
        lines = text.splitlines(keepends=True)
        offsets: list[int] = []
        pos = 0
        for ln in lines:
            offsets.append(pos)
            pos += len(ln)
        raw_lines = [ln.rstrip("\r\n") for ln in lines]
        splitter = re.compile(r"\t+|\s{2,}")
        i = 0
        while i < len(raw_lines):
            header = raw_lines[i]
            if not splitter.search(header):
                i += 1
                continue
            cells = [(m.start(), m.end(), m.group(0))
                     for m in re.finditer(r"\S+(?:\s+\S+)*?(?=\t+|\s{2,}|$)", header)]
            # Use the splitter directly so multi-word keys stay together only when
            # separated by single spaces.
            parts = splitter.split(header)
            col_types: dict[int, str] = {}
            cursor = 0
            for c_idx, part in enumerate(parts):
                cleaned = part.strip()
                if not cleaned:
                    continue
                etype = _fuzzy_key_type(cleaned)
                if etype and etype in allowed and etype not in col_types.values():
                    col_types[c_idx] = etype
            if len(col_types) < 2:
                i += 1
                continue
            j = i + 1
            rows_seen = 0
            while j < len(raw_lines) and rows_seen < 40:
                row = raw_lines[j]
                if not row.strip():
                    break
                row_parts = splitter.split(row)
                if len(row_parts) < max(col_types) + 1:
                    break
                if re.fullmatch(r"[\s|:\-]+", row):
                    j += 1
                    continue
                # Locate each cell's start offset within the raw row.
                starts = [m.start() for m in re.finditer(r"(?:\S.*?)(?=\t+|\s{2,}|$)", row)]
                for c_idx, etype in col_types.items():
                    if c_idx >= len(row_parts) or c_idx >= len(starts):
                        continue
                    raw_val = row_parts[c_idx]
                    value = raw_val.strip()
                    if not value or not self._valid_typed_value(etype, value):
                        continue
                    raw_start = offsets[j] + starts[c_idx] + raw_val.find(value)
                    out.append((raw_start, raw_start + len(value), etype))
                rows_seen += 1
                j += 1
            i = max(j, i + 1)
        return out

    # ---------------------------------------------------------- contact filtering
    def _filter_generic_clinic_contacts(self, text: str, entities: list[PHIEntity]) -> list[PHIEntity]:
        if not entities:
            return entities
        contacts = [e for e in entities if e.type in ("PHONE", "EMAIL")]

        def _contact_window(ent: PHIEntity) -> str:
            """Entity-level clause window so same-line patient and clinic contacts separate."""
            ls = text.rfind("\n", 0, ent.start) + 1
            le = text.find("\n", ent.end)
            if le == -1:
                le = len(text)
            prev_end, next_start = ls, le
            for other in contacts:
                if other is ent:
                    continue
                if other.end <= ent.start and other.end > prev_end:
                    prev_end = other.end
                if other.start >= ent.end and other.start < next_start:
                    next_start = other.start
            left = text[prev_end:ent.start]
            left_matches = list(_CLAUSE_SEP_V43.finditer(left))
            if left_matches:
                left = left[left_matches[-1].end():]
            right = text[ent.end:next_start]
            right_match = _CLAUSE_SEP_V43.search(right)
            if right_match:
                right = right[:right_match.start()]
            return left + ent.text + right

        kept: list[PHIEntity] = []
        for ent in entities:
            line_start = text.rfind("\n", 0, ent.start) + 1
            line_end = text.find("\n", ent.end)
            if line_end == -1:
                line_end = len(text)
            line = text[line_start:line_end]
            if ent.type == "ADDRESS":
                if (_PATIENT_CONTACT_CONTEXT.search(line) or _PATIENT_CONTACT_V43.search(line)
                        or re.search(r"\b(?:patient|client|home|residence|residential|mailing)\b",
                                     line, _I)):
                    kept.append(ent)
                    continue
                if (_GENERIC_CONTACT_CONTEXT.search(line) or _GENERIC_ADDRESS_CONTEXT.search(line)
                        or _FACILITY_NAME_LINE.search(line)):
                    continue
                if line_start > 1:
                    prev_end = line_start - 1
                    prev_start = text.rfind("\n", 0, prev_end) + 1
                    prev_line = text[prev_start:prev_end].strip()
                    if (prev_line and not re.search(r"\d", prev_line)
                            and _FACILITY_NAME_LINE.search(prev_line)
                            and not _PATIENT_CONTACT_CONTEXT.search(prev_line)
                            and not _PATIENT_CONTACT_V43.search(prev_line)):
                        continue
                kept.append(ent)
                continue
            if ent.type not in ("PHONE", "EMAIL"):
                kept.append(ent)
                continue
            window = _contact_window(ent)
            if _PATIENT_CONTACT_CONTEXT.search(window) or _PATIENT_CONTACT_V43.search(window):
                kept.append(ent)
                continue
            context = (_GENERIC_CONTACT_CONTEXT.search(window) or _CLINIC_FAX_V43.search(window)
                       or _CLINIC_CONTACT_LABEL_V43.search(window))
            if ent.type == "PHONE" and context:
                continue
            if ent.type == "EMAIL" and context:
                local = ent.text.split("@", 1)[0].lower()
                if local in _GENERIC_EMAIL_ROLES or any(
                        local.startswith(role) for role in ("frontdesk", "scheduling", "referral", "billing",
                                                              "appointment", "clinic", "reception")):
                    continue
            kept.append(ent)
        return kept

    # ------------------------------------------------------------------ detect
    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        base = super().detect(text)
        extras: list[tuple[int, int, str]] = []
        extras.extend(self._inline_kv_v43(text, allowed))
        extras.extend(self._name_candidates_v43(text, allowed))
        extras.extend(self._whitespace_table_v43(text, allowed))
        entities = list(base)
        for start, end, etype in extras:
            if start >= end:
                continue
            if any(start < e.end and e.start < end for e in entities):
                continue
            value = text[start:end]
            if self._valid_typed_value(etype, value):
                entities.append(PHIEntity(etype, start, end, value))
        entities.sort(key=lambda e: (e.start, e.end))
        return self._filter_generic_clinic_contacts(text, entities)
