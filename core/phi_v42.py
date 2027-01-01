"""MedGuard V4.2 PHI detector: OCR field repair, broader narrative names, contact context.

V4.2 extends V4.1 PHI without changing V4/V4.1 behavior:

* Inline labeled fields are detected anywhere on a line, so OCR-joined text such as
  ``MRN: 4025-6564DOB: 12/18/1948`` yields both MRN and DOB.
* Narrative unlabeled patient-name cues are expanded (reviewed/evaluated/seen by/
  patient named/checked in/was seen/was evaluated/...).
* Generic clinic front-desk phone/e-mail contacts are not redacted when the document
  contains no other PHI entity and the contact is explicitly a clinic main line or
  general-question address. Any mixed patient document keeps strict redaction.

All data in the benchmark is synthetic; this is a pattern/context prototype, not a
certified de-identification system.
"""
from __future__ import annotations

import re

from .phi import PHIEntity
from .phi_v4 import (
    _KEY_TO_TYPE,
    _NON_PERSON_TOKENS,
    normalize_key,
)
from .phi_v41 import PHIDetectorV41

_INLINE_KEY_ALTERNATION = (
    r"patient(?:\s+name)?|patient_name|full[\s_-]?name|client(?:\s+name)?|"
    r"mrn|medical\s+record(?:\s+(?:number|no\.?))?|chart\s+(?:number|no\.?)|"
    r"dob|date\s+of\s+birth|birth\s*date|birthdate|"
    r"phone|telephone|tel|mobile|cell|contact\s+number|"
    r"email|e-?mail(?:\s+address)?|address|mailing\s+address|home\s+address|"
    r"insurance(?:\s+id)?|member\s+id|health\s+plan\s+id|ssn|social\s+security(?:\s+number)?"
)
_INLINE_KV_V42 = re.compile(
    rf"(?<![A-Za-z])(?P<key>{_INLINE_KEY_ALTERNATION})\s*[:=]\s*",
    re.IGNORECASE,
)
_DATE_CANDIDATE = re.compile(
    r"(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2}|"
    r"[A-Z][a-z]+\s+\d{1,2},?\s+\d{4})"
)
_PHONE_CANDIDATE = re.compile(
    r"\+?1?[\s.\-]?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}"
)
_MRN_CANDIDATE = re.compile(r"[A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2}")
_EMAIL_CANDIDATE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SSN_CANDIDATE = re.compile(r"\d{3}[\s-]\d{2}[\s-]\d{4}")
_INSURANCE_CANDIDATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{4,19}")
_NAME_CANDIDATE = re.compile(r"[A-Z][a-z]{1,}(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{1,}(?:-[A-Z][a-z]{1,})?")

_NARRATIVE_V42 = re.compile(
    r"\b(?i:reviewed|evaluated|examined|counseled|treated|assessed|visited|cleared|"
    r"met\s+with|spoke\s+with|spoke\s+to|scheduled\s+with|scheduled\s+for|discussed\s+with|"
    r"seen\s+in\s+clinic\s+with|seen\s+by|referred|checked\s+in|presented\s+to|"
    r"patient\s+named|patient\s+is|name\s+is|call(?:ed)?\s+from)\s+"
    r"([A-Z][a-z]{2,})\s+([A-Z][a-z]{2,})\b"
    r"|\b([A-Z][a-z]{2,})\s+([A-Z][a-z]{2,})\s+(?i:was\s+(?:seen|evaluated|examined|"
    r"treated|assessed|scheduled|admitted|discharged)|attended|presented|reported|called|"
    r"visited|checked\s+in)\b"
)

_GENERIC_CONTACT_CONTEXT = re.compile(
    r"\b(?:front\s+desk|main\s+line|clinic\s+(?:main|office|front\s+desk|line)|practice\s+(?:line|desk)|"
    r"general\s+questions|general\s+enquiries|general\s+inquiries|appointments?\s+(?:line|desk|office)|"
    r"scheduling\s+(?:line|desk|office)|billing\s+(?:line|office|desk)|referral\s+(?:line|desk|office)|"
    r"pharmacy\s+(?:line|desk)|call\s+the\s+clinic|contact\s+the\s+clinic|switchboard|"
    r"reception\s+desk|clinic\s+contact|office\s+contact|contact\s*:)",
    re.IGNORECASE,
)
_PATIENT_CONTACT_CONTEXT = re.compile(
    r"\b(?:patient\s+(?:contact|phone|telephone|cell|mobile|e-?mail)|reach\s+the\s+patient|"
    r"call\s+the\s+patient|patient\s+can\s+be\s+reached|patient'?s?\s+(?:phone|telephone|e-?mail))\b",
    re.IGNORECASE,
)
_GENERIC_EMAIL_ROLES = {
    "frontdesk", "front.desk", "front_desk", "appointments", "scheduling", "referrals", "referral",
    "billing", "info", "information", "contact", "reception", "admin", "support", "helpdesk",
}
_GENERIC_ADDRESS_CONTEXT = re.compile(
    r"\b(?:clinic|facility|hospital|practice|medical\s+center|health\s+center|healthcare|office|department|"
    r"billing|scheduling|referral)\s+(?:address|location)\b",
    re.IGNORECASE,
)
_FACILITY_NAME_LINE = re.compile(
    r"\b(?:clinic|hospital|medical\s+center|health\s+center|healthcare|practice|facility)\b",
    re.IGNORECASE,
)


def _inline_value_for(key: str, rest: str) -> re.Match[str] | None:
    """Return the leading value match for an inline label key."""
    norm = normalize_key(key)
    lead = len(rest) - len(rest.lstrip(" \t\"'"))
    text = rest[lead:]
    etype = _KEY_TO_TYPE.get(norm)
    if etype == "NAME":
        m = _NAME_CANDIDATE.match(text)
        return m
    if etype == "MRN":
        return _MRN_CANDIDATE.match(text)
    if etype == "DOB":
        return _DATE_CANDIDATE.match(text)
    if etype == "PHONE":
        return _PHONE_CANDIDATE.match(text)
    if etype == "EMAIL":
        return _EMAIL_CANDIDATE.match(text)
    if etype == "SSN":
        return _SSN_CANDIDATE.match(text)
    if etype == "INSURANCE_ID":
        m = _INSURANCE_CANDIDATE.match(text)
        if m and any(ch.isdigit() for ch in m.group(0)):
            return m
        return None
    if etype == "ADDRESS":
        # Keep the base pattern's support; parse a street-leading line fragment.
        line = text.split("\n", 1)[0]
        m = re.match(
            r"\d{1,5}\s+[A-Za-z][A-Za-z .'-]{1,60}\s(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Lane|Ln\.?|"
            r"Drive|Dr\.?|Boulevard|Blvd\.?|Court|Ct\.?|Way|Place|Pl\.?|Terrace|Ter\.?|Circle|Cir\.?|"
            r"Parkway|Pkwy\.?|Highway|Hwy\.?)(?:,?\s*(?:Apt|Apartment|Suite|Ste|Unit|Room)\s*[A-Za-z0-9-]+)?"
            r"(?:,?\s*[A-Za-z][A-Za-z .'-]{1,40},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?",
            line,
        )
        return m
    return None


class PHIDetectorV42(PHIDetectorV41):
    """V4.1 PHI detector plus OCR inline-field repair, narrative names and contact context."""

    name = "medguard-phi-v4.2"
    profile = "v4.2_phi_detector"

    def _inline_kv_v42(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        """Scan each inline label anchor independently, including joined labels on one line."""
        out: list[tuple[int, int, str]] = []
        for m in _INLINE_KV_V42.finditer(text):
            norm_key = normalize_key(m.group("key"))
            etype = _KEY_TO_TYPE.get(norm_key)
            if not etype or etype not in allowed:
                continue
            line_end = text.find("\n", m.end())
            if line_end == -1:
                line_end = len(text)
            rest = text[m.end():min(line_end, m.end() + 220)]
            value_m = _inline_value_for(m.group("key"), rest)
            if not value_m:
                continue
            value = value_m.group(0)
            if not self._valid_typed_value(etype, value):
                continue
            lead = len(rest) - len(rest.lstrip(" \t\"'"))
            start = m.end() + lead + value_m.start()
            end = start + len(value)
            out.append((start, end, etype))
        # Extracted DOCX tables put a key cell and value cell on consecutive lines
        # without a colon (e.g. "insurance_id\nPLAN-1234567"). Parse that layout.
        lines = text.splitlines(keepends=True)
        offset = 0
        line_spans: list[tuple[int, int, str]] = []
        for ln in lines:
            line_spans.append((offset, offset + len(ln), ln))
            offset += len(ln)
        for idx in range(len(line_spans) - 1):
            _s, _e, raw_line = line_spans[idx]
            raw_key = raw_line.strip().strip("|").strip()
            if not raw_key or len(raw_key) > 60:
                continue
            key_candidate = raw_key
            if normalize_key(key_candidate) not in _KEY_TO_TYPE and len(raw_key.split()) <= 6:
                # DOCX table extraction can join leading cells on the key row
                # ("field value insurance_id") before the value cell line.
                key_candidate = raw_key.split()[-1]
            etype = _KEY_TO_TYPE.get(normalize_key(key_candidate))
            if not etype or etype not in allowed:
                continue
            ns, ne, next_line = line_spans[idx + 1]
            raw_val = next_line.strip()
            if not raw_val or len(raw_val) > 80:
                continue
            value_m = _inline_value_for(key_candidate, raw_val)
            if not value_m:
                continue
            value = value_m.group(0)
            if not self._valid_typed_value(etype, value):
                continue
            lead = len(next_line) - len(next_line.lstrip())
            start = ns + lead + value_m.start()
            end = start + len(value)
            out.append((start, end, etype))
        return out

    def _narrative_names_v42(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        if "NAME" not in allowed:
            return []
        out: list[tuple[int, int, str]] = []
        blocked = self._STRICT_NON_NAMES | _NON_PERSON_TOKENS
        for m in _NARRATIVE_V42.finditer(text):
            pair = next(((gi, gi + 1) for gi in (1, 3) if m.group(gi)), None)
            if pair is None:
                continue
            g1, g2 = m.group(pair[0]), m.group(pair[1])
            if not g1 or not g2:
                continue
            if g1.lower() in blocked or g2.lower() in blocked:
                continue
            value = text[m.start(pair[0]):m.end(pair[1])]
            if self._valid_labeled_name(value):
                out.append((m.start(pair[0]), m.end(pair[1]), "NAME"))
        return out

    def _filter_generic_clinic_contacts(self, text: str, entities: list[PHIEntity]) -> list[PHIEntity]:
        """Drop explicitly generic clinic contacts; always keep patient contacts.

        Context is checked only on the entity's own line (plus a directly preceding
        facility-name line for an address). A nearby clinic line must never remove a
        patient phone or e-mail, because that would leave PHI in the redacted output.
        """
        if not entities:
            return entities
        kept: list[PHIEntity] = []
        for ent in entities:
            line_start = text.rfind("\n", 0, ent.start) + 1
            line_end = text.find("\n", ent.end)
            if line_end == -1:
                line_end = len(text)
            line = text[line_start:line_end]
            if ent.type == "ADDRESS":
                if _PATIENT_CONTACT_CONTEXT.search(line) or re.search(
                        r"\b(?:patient|client|home|residence|residential|mailing)\b", line, re.IGNORECASE):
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
                            and not _PATIENT_CONTACT_CONTEXT.search(prev_line)):
                        continue
                kept.append(ent)
                continue
            if ent.type not in ("PHONE", "EMAIL"):
                kept.append(ent)
                continue
            if _PATIENT_CONTACT_CONTEXT.search(line):
                kept.append(ent)
                continue
            context = _GENERIC_CONTACT_CONTEXT.search(line)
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

    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        base = super().detect(text)
        extras: list[tuple[int, int, str]] = []
        extras.extend(self._inline_kv_v42(text, allowed))
        extras.extend(self._narrative_names_v42(text, allowed))
        entities = list(base)
        for start, end, etype in extras:
            if any(start < e.end and e.start < end for e in entities):
                continue
            if self._valid_typed_value(etype, text[start:end]):
                entities.append(PHIEntity(etype, start, end, text[start:end]))
        entities.sort(key=lambda e: (e.start, e.end))
        return self._filter_generic_clinic_contacts(text, entities)
