"""PHI detection, consistent redaction and clinical-preservation helpers for MedGuard V3.

V3 builds on ``PHIDetectorV2`` (same 11 entity types, same regex/cue/lexicon engine) and
adds:

* **consistent placeholders**: every occurrence of the same value gets the same
  placeholder (``[REDACTED_NAME_1]`` for "Elena Vasquez", "Ms. Vasquez" and "Vasquez's
  appointment"); different values get different numbers;
* **alias references**: ``Mr./Ms./Mrs./Miss/Mx. <Surname>``, ``<Surname>'s
  appointment`` and other narrative surname references are linked to the full-name
  placeholder when one is present in the document;
* **more formats and contexts**: quoted JSON-style labels (``"patient_name": "..."``),
  ``<Name> (MRN ...)``, table rows under a ``DOB`` header column, extra labels for
  MRN / DOB / phone / SSN / insurance, ``P.O. Box`` addresses, obfuscated e-mail
  (``name [at] domain [dot] com``) and ``turned 9x`` ages;
* **clinical-preservation checks** (``clinical_anchors`` / ``preservation_report``):
  doses, units, vitals, ages <= 89, non-DOB dates, room numbers and lab values must
  stay in the redacted text.

Synthetic data only. This is a pattern/context/lexicon prototype, not a certified
de-identification system.
"""
from __future__ import annotations

import re

from .phi import PHIEntity, RedactionResult, restore_phi  # re-exported
from .phi_v2 import (
    _AGE_MIN, _AGE_MAX, _AGE_PATTERNS, _AGE_UNIT_AFTER, _CUE_PATTERNS, _DATE_PATTERN,
    _FIRST, _LAST, _MID, _NON_NAMES, _PATTERNS, _PRIORITY, _SUBJECT_VERB, _TITLE,
    ENTITY_TYPES as ENTITY_TYPES_V2, FIRST_NAMES, SURNAMES, PHIDetectorV2,
)

ENTITY_TYPES = list(ENTITY_TYPES_V2)

_TITLES = {"mr", "mrs", "ms", "miss", "dr", "mx"}

_FULL = _TITLE + _FIRST + _MID + r"\s+" + _LAST

# Additional V3 structured patterns: (type, regex with group 1 = value span).
_PATTERNS_V3: list[tuple[str, re.Pattern[str]]] = [
    (
        "DOB",
        re.compile(
            r"\b(?:birth\s*date|born\s+on|b\.)\s*[:\-]?\s*(" + _DATE_PATTERN + r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DOB",
        re.compile(
            r"(?i)[\"'](?:dob|date_of_birth|birth_date|birthdate|birth\s+date)[\"']\s*:\s*[\"'](" + _DATE_PATTERN + r")[\"']"
        ),
    ),
    (
        "MRN",
        re.compile(
            r"\b(?:MRN|medical\s+record\s+(?:number|no\.?|#))\s*(?:is|=|:|-|#)?\s*"
            r"([A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "MRN",
        re.compile(
            r"(?i)[\"'](?:mrn|medical_record_number|chart_number|patient_id)[\"']\s*:\s*[\"']"
            r"([A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2})[\"']"
        ),
    ),
    (
        "MRN",
        re.compile(
            r"\b(?:chart\s+(?:number|no\.?|#)|patient\s+(?:number|no\.?|#|id)|hospital\s+(?:number|no\.?|#)|"
            r"account\s+(?:number|no\.?|#))\s*[:\-#]?\s*([A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PHONE",
        re.compile(
            r"\b(?:phone|telephone|tel|mobile|cell|contact\s+number)\s*[:\-#]?\s*"
            r"((?:\+?1[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SSN",
        re.compile(
            r"\b(?:SSN|social\s+security(?:\s+number)?)\s*[:\-#]?\s*(\d{3}[\s\-]\d{2}[\s\-]\d{4})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INSURANCE_ID",
        re.compile(
            r"\b(?:medicare|medicaid|health\s+plan)\s*(?:id|number|no\.?|#)\s*[:\-#]?\s*([A-Za-z0-9][A-Za-z0-9\-]{4,19})\b",
            re.IGNORECASE,
        ),
    ),
    ("ADDRESS", re.compile(r"\b(P\.?\s?O\.?\s+Box\s+\d{1,6})\b", re.IGNORECASE)),
    (
        "EMAIL",
        re.compile(
            r"\b([A-Za-z0-9._%+-]+(?:\s*(?:\[dot\]|\(dot\))\s*[A-Za-z0-9_-]+)*"
            r"(?:\s*(?:\[at\]|\(at\))\s*[A-Za-z0-9.-]+(?:\s*(?:\[dot\]|\(dot\))\s*[A-Za-z0-9-]+)+))\b",
            re.IGNORECASE,
        ),
    ),
]

_TITLE_SURNAME = re.compile(r"\b((?:Mr|Mrs|Ms|Miss|Mx)\.?\s+" + _FIRST + r"(?:\s+" + _LAST + r")?)\b")
_SURNAME_CUE = re.compile(
    r"\b(" + _FIRST + r")(?:'s)?\s+(?i:appointment|appointments|chart|record|records|medication|medications|"
    r"dose|refill|refills|visit|follow-up|discharge|summary|profile|insurance|address|phone|birthday|birth|"
    r"lab|labs|results|prescription|prescriptions|bill|billing|intake|encounter)\b"
)
_LABELED_NAME_V3 = [
    re.compile(
        r"""(?i)["']?(?:patient[_\s-]?name|full[_\s-]?name|client[_\s-]?name|legal[_\s-]?name|"""
        r"""preferred[_\s-]?name|member[_\s-]?name)["']?\s*[:=]\s*["']?(""" + _FULL + r""")["']?"""
    ),
    re.compile(
        r"""(?i)["']name["']\s*:\s*["'](""" + _FULL + r""")["']"""
    ),
    re.compile(
        r"\b(" + _FULL + r")\s*\(\s*(?i:MRN|DOB|date\s+of\s+birth|age|patient\s*(?:id|number|no)|chart\s*(?:number|no))\b"
    ),
    re.compile(
        r"\b(?i:patient\s+is|patient\s+named|client\s+named|resident\s+named|full\s+name\s+is|"
        r"legal\s+name\s+is|preferred\s+name\s+is|seen\s+today\s+is)\s+(" + _FULL + r")\b"
    ),
    # A full name immediately followed by a PHI label after a comma or pipe is a
    # patient name ("Seraphina Okonkwo | MRN: 4846-2210", "... , MRN: ...").
    re.compile(
        r"\b(" + _FULL + r")\s*[,|]\s*(?i:MRN|medical\s+record|DOB|date\s+of\s+birth|phone|email|"
        r"address|insurance|SSN)\b"
    ),
]
_TURNED_AGE = re.compile(r"\bturned\s+(\d{2,3})\b", re.IGNORECASE)

_TABLE_DOB_HEADER = re.compile(r"^\s*(?:dob|date\s+of\s+birth|birth\s*date)\s*$", re.I)
_TABLE_MRN_HEADER = re.compile(r"^\s*(?:mrn|medical\s+record\s+(?:number|no\.?|#)|patient\s+id|chart\s*(?:number|no\.?|#))\s*$", re.I)
_TABLE_NAME_HEADER = re.compile(r"^\s*(?:patient(?:\s+name)?|name|full\s+name|client(?:\s+name)?|member(?:\s+name)?)\s*$", re.I)
_TABLE_MRN_VALUE = re.compile(r"[A-Za-z]{0,3}\d{3,8}(?:-\d{1,6}){0,2}")
_DATE_FULL_RE = re.compile(r"^(?:" + _DATE_PATTERN + r")$")


class PHIDetectorV3(PHIDetectorV2):
    """PHI detector V3: V2 recognizers + aliases, extra formats, consistent redaction."""

    name = "medguard-phi-v3"

    # ---------------------------------------------------------------- detect
    def _extra_candidates(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        cands: list[tuple[int, int, str]] = []
        for etype, regex in _PATTERNS_V3:
            if etype not in allowed:
                continue
            for m in regex.finditer(text):
                value = m.group(1)
                if etype == "MRN" and sum(ch.isdigit() for ch in value) < 5:
                    continue
                if etype == "INSURANCE_ID" and not any(ch.isdigit() for ch in value):
                    continue
                if etype == "PHONE" and sum(ch.isdigit() for ch in value) < 10:
                    continue
                cands.append((m.start(1), m.end(1), etype))

        if "AGE_OVER_89" in allowed:
            for m in _TURNED_AGE.finditer(text):
                number = int(m.group(1))
                if _AGE_MIN <= number <= _AGE_MAX and not _AGE_UNIT_AFTER.match(text[m.end(1):m.end(1) + 12]):
                    cands.append((m.start(1), m.end(1), "AGE_OVER_89"))

        if "DOB" in allowed:
            cands.extend(self._table_column_candidates(
                text, _TABLE_DOB_HEADER, "DOB", lambda v: bool(_DATE_FULL_RE.match(v))))
        if "MRN" in allowed:
            cands.extend(self._table_column_candidates(
                text, _TABLE_MRN_HEADER, "MRN",
                lambda v: bool(_TABLE_MRN_VALUE.fullmatch(v)) and sum(ch.isdigit() for ch in v) >= 5))
        if "NAME" in allowed:
            cands.extend(self._table_column_candidates(
                text, _TABLE_NAME_HEADER, "NAME", self._valid_name))

        if "NAME" in allowed:
            for regex in _LABELED_NAME_V3:
                for m in regex.finditer(text):
                    if self._valid_name(m.group(1)):
                        cands.append((m.start(1), m.end(1), "NAME"))
            for m in _TITLE_SURNAME.finditer(text):
                value = m.group(1)
                tokens = [t for t in re.split(r"\s+", value.replace(".", " ").strip()) if t]
                if len(tokens) == 2 and tokens[1].lower() in SURNAMES:
                    cands.append((m.start(1), m.end(1), "NAME"))
            for m in _SURNAME_CUE.finditer(text):
                value = m.group(1)
                if value.lower() in SURNAMES and value.lower() not in _NON_NAMES:
                    cands.append((m.start(1), m.end(1), "NAME"))
        return cands

    @staticmethod
    def _table_column_candidates(text: str, header_re: re.Pattern[str], etype: str,
                                 valid: Any) -> list[tuple[int, int, str]]:
        """Values in a pipe / comma / tab table column under a matching header cell.

        Covers labeled blocks, Markdown tables and small CSV exports (DOB, MRN, NAME).
        """
        out: list[tuple[int, int, str]] = []
        lines = text.splitlines(keepends=True)
        offsets: list[int] = []
        pos = 0
        for line in lines:
            offsets.append(pos)
            pos += len(line)
        for delim in ("|", ",", "\t"):
            for i, line in enumerate(lines):
                if delim not in line:
                    continue
                cells = line.split(delim)
                col = next((idx for idx, c in enumerate(cells) if header_re.match(c)), None)
                if col is None:
                    continue
                for row_i in range(i + 1, min(len(lines), i + 40)):
                    row = lines[row_i]
                    if delim not in row or not row.strip():
                        break
                    rcells = row.split(delim)
                    if col >= len(rcells) or re.fullmatch(r"[\s:\-]+", rcells[col]):
                        continue
                    raw = rcells[col]
                    stripped = raw.strip()
                    if not stripped or not valid(stripped):
                        continue
                    base = offsets[row_i] + sum(len(c) + len(delim) for c in rcells[:col])
                    start = base + raw.find(stripped)
                    out.append((start, start + len(stripped), etype))
        return out

    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        base = super().detect(text)
        # A PHI value never spans a line break; V2's address pattern can cross newlines
        # ("... 8199\n\nPlace this note ..." -> false address "8199\n\nPlace") and then
        # shadow a real SSN/phone on the previous line.
        cands: list[tuple[int, int, str]] = [(e.start, e.end, e.type) for e in base if "\n" not in e.text]
        cands.extend(self._extra_candidates(text, allowed))
        if "NAME" in allowed:
            # Alias references for any full name already found in this document, even when
            # the surname is not in the lexicon: "Mx. Okonkwo" and "Okonkwo's appointment".
            surnames: set[str] = set()
            for start, end, etype in list(cands):
                if etype == "NAME":
                    toks = self._name_tokens(text[start:end])
                    if len(toks) >= 2:
                        surnames.add(toks[-1])
            for surname in surnames:
                sn = re.escape(surname)
                # Title + surname is one NAME span (like the V2 lexicon pattern), so the
                # title is replaced together with the surname and the span is stable.
                for m in re.finditer(
                    r"\b((?:Mr|Mrs|Ms|Miss|Mx)\.?\s+" + sn + r")\b", text, re.IGNORECASE
                ):
                    cands.append((m.start(1), m.end(1), "NAME"))
                # Possessive reference ("Cervantes's next visit"): the possessive itself is
                # the cue. Consume "'s" so the surname no longer appears after redaction.
                for m in re.finditer(r"\b(" + sn + r"'s)\b", text, re.IGNORECASE):
                    cands.append((m.start(1), m.end(1), "NAME"))
                for m in re.finditer(
                    r"\b(" + sn + r")\s+(?i:appointment|appointments|chart|record|records|"
                    r"visit|medication|medications|dose|refill|discharge|summary|labs?|results|"
                    r"prescription|insurance|address|phone|bill|billing|intake|encounter)\b",
                    text, re.IGNORECASE,
                ):
                    cands.append((m.start(1), m.end(1), "NAME"))
        if not cands:
            return []
        cands.sort(key=lambda c: (-(c[1] - c[0]), _PRIORITY[c[2]], c[0]))
        kept: list[tuple[int, int, str]] = []
        for start, end, etype in cands:
            if any(start < k_end and k_start < end for k_start, k_end, _ in kept):
                continue
            kept.append((start, end, etype))
        kept.sort(key=lambda c: c[0])
        return [PHIEntity(etype, start, end, text[start:end]) for start, end, etype in kept]

    # ------------------------------------------------------------- alias keys
    @staticmethod
    def _name_tokens(value: str) -> list[str]:
        tokens = [t.lower() for t in re.findall(r"[A-Za-z]+(?:[-'][A-Za-z]+)*", value)]
        tokens = [t for t in tokens if t not in _TITLES and len(t) > 1]
        # Possessive aliases ("Vasquez's") name the same person as "Vasquez".
        tokens = [re.sub(r"'s$", "", t) for t in tokens]
        return [t for t in tokens if t]

    def _canonical_keys(self, text: str, entities: list[PHIEntity]) -> list[tuple[str, str]]:
        """Return ``(placeholder_type, key)`` for every entity, resolving name aliases."""
        names = [(i, self._name_tokens(e.text)) for i, e in enumerate(entities) if e.type == "NAME"]
        full_names: list[tuple[int, list[str], int, int]] = []
        for i, toks in names:
            if len(toks) >= 2:
                full_names.append((i, toks, entities[i].start, entities[i].end))
        seen_surnames: dict[str, list[tuple[int, str, int]]] = {}
        for i, toks, start, end in full_names:
            key = " ".join(toks)
            seen_surnames.setdefault(toks[-1], []).append((i, key, start))

        keys: list[tuple[str, str]] = [("", "")] * len(entities)
        for i, ent in enumerate(entities):
            if ent.type != "NAME":
                norm = re.sub(r"[^a-z0-9]", "", ent.text.lower())
                keys[i] = (ent.type, norm or ent.text.strip().lower())
                continue
            toks = self._name_tokens(ent.text)
            if not toks:
                keys[i] = ("NAME", ent.text.strip().lower())
                continue
            if len(toks) >= 2:
                keys[i] = ("NAME", " ".join(toks))
                continue
            # single-token alias (e.g. "Ms. Vasquez" or "Vasquez's appointment")
            surname = toks[0]
            matches = seen_surnames.get(surname, [])
            if len(matches) == 1:
                keys[i] = ("NAME", matches[0][1])
            elif len(matches) > 1:
                prior = [m for m in matches if m[2] < ent.start]
                chosen = max(prior, key=lambda m: m[2]) if prior else min(matches, key=lambda m: m[2])
                keys[i] = ("NAME", chosen[1])
            else:
                keys[i] = ("NAME", surname)
        return keys

    # ---------------------------------------------------------------- redact
    def redact(self, text: str) -> RedactionResult:
        entities = self.detect(text)
        if not entities:
            return RedactionResult(text, [], {})
        keys = self._canonical_keys(text, entities)
        placeholder_by_key: dict[tuple[str, str], str] = {}
        counters: dict[str, int] = {}
        mapping: dict[str, str] = {}

        # First pass: assign placeholders in order of first occurrence; a full name wins
        # as the canonical original when an alias appears before it.
        best_original: dict[tuple[str, str], str] = {}
        for ent, key in zip(entities, keys):
            cur = best_original.get(key)
            if cur is None or (key[0] == "NAME" and len(self._name_tokens(ent.text)) > len(self._name_tokens(cur))):
                best_original[key] = ent.text
        for ent, key in zip(entities, keys):
            if key in placeholder_by_key:
                continue
            etype = key[0]
            idx = counters.get(etype, 0) + 1
            counters[etype] = idx
            placeholder = f"[REDACTED_{etype}_{idx}]"
            placeholder_by_key[key] = placeholder
            mapping[placeholder] = best_original[key]

        parts: list[str] = []
        last = 0
        redacted_entities: list[PHIEntity] = []
        for ent, key in zip(entities, keys):
            placeholder = placeholder_by_key[key]
            parts.append(text[last:ent.start])
            parts.append(placeholder)
            last = ent.end
            redacted_entities.append(PHIEntity(ent.type, ent.start, ent.end, ent.text, placeholder))
        parts.append(text[last:])
        return RedactionResult("".join(parts), redacted_entities, mapping)

    def redact_text(self, text: str) -> str:
        return self.redact(text).redacted_text


# ----------------------------------------------------------- preservation checks
_PRESERVE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("dose", re.compile(r"\b\d+(?:\.\d+)?\s*(?:mg|mcg|g|ml|mL|L|units?|IU|mEq|%|puffs?|tabs?|tablets?|capsules?)\b", re.I)),
    ("vital", re.compile(r"\b(?:BP|HR|RR|SpO2|Temp(?:erature)?|pulse|weight)\s*[:=]?\s*\d+(?:\.\d+)?(?:/\d+)?(?:\s*(?:mmHg|bpm|°F|°C|kg|lb))?", re.I)),
    ("age_under_90", re.compile(r"\b(\d{1,2})[- ](?:year|yr)s?[- ]old\b|\bage\s*[:=]?\s*(\d{1,2})\b", re.I)),
    ("room", re.compile(r"\b(?:Room|Rm\.?|Bed)\s*[#:]?\s*[A-Z]?\d+\b", re.I)),
    ("lab_value", re.compile(r"\b(?:A1c|HbA1c|hemoglobin|creatinine|potassium|sodium|glucose|INR|WBC|eGFR)\s*[:=]?\s*\d+(?:\.\d+)?\s*(?:%|mg/dL|mEq/L|g/dL|U/L)?", re.I)),
    ("schedule", re.compile(r"\b(?:daily|twice\s+daily|BID|TID|QID|every\s+\d+\s+hours|at\s+bedtime|morning|evening|PRN|as\s+needed)\b", re.I)),
]


def clinical_anchors(text: str) -> list[dict[str, str]]:
    """Return clinical facts in ``text`` that redaction must not destroy."""
    anchors: list[dict[str, str]] = []
    for kind, regex in _PRESERVE_PATTERNS:
        for m in regex.finditer(text):
            anchors.append({"kind": kind, "text": m.group(0)})
    return anchors


def preservation_report(original: str, redacted: str) -> dict[str, object]:
    """Check which clinical anchors survive in ``redacted`` (exact substring check)."""
    anchors = clinical_anchors(original)
    kept: list[dict[str, str]] = []
    lost: list[dict[str, str]] = []
    for anchor in anchors:
        (kept if anchor["text"] in redacted else lost).append(anchor)
    return {
        "anchors": len(anchors),
        "kept": len(kept),
        "lost": len(lost),
        "lost_items": [a["text"] for a in lost],
        "preservation_rate": round(len(kept) / len(anchors), 4) if anchors else 1.0,
    }


def detect_phi_v3(text: str, types: list[str] | None = None) -> list[PHIEntity]:
    return PHIDetectorV3(types=types).detect(text)


def redact_phi_v3(text: str, types: list[str] | None = None) -> RedactionResult:
    return PHIDetectorV3(types=types).redact(text)
