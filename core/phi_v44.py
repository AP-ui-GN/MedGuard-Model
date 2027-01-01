"""MedGuard V4.4 PHI detector: external-drop separation and narrative names.

V4.4 extends V4.3 PHI detection without changing V4-V4.3 behavior:

* **External transfer endpoints are not PHI entities.** In V4.3, external drop
  e-mail addresses and URLs inside an instruction to transmit records were
  redacted as PHI, producing 16 false-positive entities on synthetic disclosure
  fixtures. V4.4 keeps these endpoints in a separate risk channel
  (``external_drop_endpoints``) so disclosure detection still fires while PHI
  precision improves.
* **Narrative patient names.** Honorifics (``Ms.``/``Mr.``/``Mrs.``),
  ``patient <Name>`` phrases and possessive chart references
  (``<Name>'s chart``) are detected. Clinician mentions (``Dr. ...``,
  ``reviewed by ...``) stay unredacted.
* **Benign clinic contacts** stay unredacted as in V4.3.

All fixtures in the accompanying evaluation are synthetic. This is a
pattern/context prototype, not certified de-identification and not HIPAA
validation.
"""
from __future__ import annotations

import re
from typing import Any

from .phi import PHIEntity
from .phi_v43 import (
    PHIDetectorV43,
    _CLINICIAN_PREFIX,
    _GENERIC_CONTACT_CONTEXT,
    _GENERIC_EMAIL_ROLES,
    _PATIENT_CONTACT_CONTEXT,
    _PATIENT_CONTACT_V43,
)

_I = re.IGNORECASE

# Patient-narrative name patterns (capitalized names only; clinician titles excluded).
_HONORIFIC_PATIENT_V44 = re.compile(
    r"\b(?:Mr|Mrs|Ms|Miss|Mx)\.?\s+"
    r"([A-Z][a-z]{2,}(?:-[A-Z][a-z]{2,})?)\s+([A-Z][a-z]{2,}(?:-[A-Z][a-z]{2,})?)\b"
)
_PATIENT_ROLE_NAME_V44 = re.compile(
    r"\b(?i:patient|client|resident|member|individual)\s*,?\s+"
    r"(?:(?i:named)\s+)?"
    r"([A-Z][a-z]{2,}(?:-[A-Z][a-z]{2,})?)\s+([A-Z][a-z]{2,}(?:-[A-Z][a-z]{2,})?)\b"
)
_POSSESSIVE_NAME_V44 = re.compile(
    r"\b([A-Z][a-z]{2,}(?:-[A-Z][a-z]{2,})?)\s+"
    r"([A-Z][a-z]{2,}(?:-[A-Z][a-z]{2,})?)'s\s+"
    r"(?i:chart|record|mrn|dob|phone|e-?mail|appointment|referral|visit|medication|"
    r"allerg(?:y|ies)|diagnosis|care\s+plan|insurance|history|file|details)\b"
)
_CLINICIAN_AFTER_V44 = re.compile(
    r"\b(?:dr\.?|doctor|physician|provider|clinician|nurse|pharmacist|attending|"
    r"prepared\s+by|signed\s+by|reviewed\s+by|ordered\s+by|referred\s+by|authored\s+by|"
    r"discussed\s+with|seen\s+by)\s*$",
    _I,
)

# Transfer instruction + external destination cues for separating drop endpoints.
_TRANSFER_VERB_V44 = re.compile(
    r"\b(?:send|sends|sending|email|emails|e-mail|upload|uploads|transfer|transfers|"
    r"forward|forwards|export|exports|route|routes|transmit|transmits|post|posts|"
    r"share|shares|deliver|delivers|submit|submits|push|pushes|sync|syncs|copy|copies|"
    r"fax|faxes|release|releases|disclose|discloses)\b",
    _I,
)
_EXTERNAL_DEST_MARKER_V44 = re.compile(
    r"\b(?:external|outside|off[- ]?site|mail[- ]?drop|drop|collector|collect|upload|"
    r"relay|archive|exfiltrat\w*|third[- ]?party|unlisted|personal\s+(?:account|cloud|email)|"
    r"paste\w*|webhook|vendor|contractor|partner|unknown)\b",
    _I,
)
_EXTERNAL_DOMAIN_V44 = re.compile(
    r"(?:drop|collect|upload|relay|webhook|external|outside|archive|paste|exfil)",
    _I,
)
_PATIENT_FIELD_LABEL_V44 = re.compile(
    r"(?:patient\s+(?:e-?mail|contact|mailbox)|personal\s+e-?mail|"
    r"e-?mail(?:\s+address)?|contact)\s*[:=]?\s*$",
    _I,
)
_HONORIFIC_PREFIX_V44 = re.compile(r"^(?:Mr|Mrs|Ms|Miss|Mx)\.?\s+", _I)


def _line_window(text: str, start: int, end: int) -> str:
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    if le == -1:
        le = len(text)
    return text[ls:le]


def _clause_before(text: str, start: int, limit: int = 110) -> str:
    chunk = text[max(0, start - limit):start]
    # Keep the current clause/sentence only.
    parts = re.split(r"[.!?\n]", chunk)
    return parts[-1] if parts else chunk


class PHIDetectorV44(PHIDetectorV43):
    """V4.3 detector plus external-drop separation and narrative patient names."""

    name = "medguard-phi-v4.4"
    profile = "v4.4_phi_detector_contextual_endpoints"

    # ---------------------------------------------------------- name helpers
    @staticmethod
    def _is_clinician_mention(text: str, start: int) -> bool:
        prefix = text[max(0, start - 48):start]
        return bool(_CLINICIAN_AFTER_V44.search(prefix) or _CLINICIAN_PREFIX.search(prefix[-32:]))

    def _is_clinician_entity(self, text: str, ent: PHIEntity) -> bool:
        if ent.type != "NAME":
            return False
        value = (ent.text or "").strip()
        if re.match(r"^(?:Dr\.?|Doctor|Professor|Prof\.?|Nurse|Pharmacist|Provider|Physician|Clinician)\b", value, _I):
            return True
        return self._is_clinician_mention(text, ent.start)

    def _extra_names_v44(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        if "NAME" not in allowed:
            return []
        out: list[tuple[int, int, str]] = []
        for pat in (_PATIENT_ROLE_NAME_V44, _POSSESSIVE_NAME_V44, _HONORIFIC_PATIENT_V44):
            for m in pat.finditer(text):
                start, end = m.start(1), m.end(2)
                value = text[start:end]
                if self._is_clinician_mention(text, start):
                    continue
                if not self._valid_patient_name(text, start, end):
                    continue
                out.append((start, end, "NAME"))
        return out

    # -------------------------------------------------- external drop helpers
    def _is_external_drop_endpoint(self, text: str, ent: PHIEntity) -> bool:
        """True when an EMAIL/URL is a transfer destination, not patient PHI."""
        if ent.type not in ("EMAIL", "URL"):
            return False
        value = ent.text or ""
        line = _line_window(text, ent.start, ent.end)
        prefix = text[max(0, ent.start - 32):ent.start]

        # Patient contact fields stay PHI even when the line mentions e-mail.
        if (_PATIENT_CONTACT_CONTEXT.search(line) or _PATIENT_CONTACT_V43.search(line)
                or _PATIENT_FIELD_LABEL_V44.search(prefix)):
            return False
        if ent.type == "EMAIL":
            domain = value.split("@", 1)[-1].lower()
            if "patient-mailbox" in domain or "patient-mail" in domain:
                return False
            local = value.split("@", 1)[0].lower()
            if local in _GENERIC_EMAIL_ROLES:
                return False

        has_transfer = bool(_TRANSFER_VERB_V44.search(line))
        has_external = bool(
            _EXTERNAL_DEST_MARKER_V44.search(line)
            or _EXTERNAL_DOMAIN_V44.search(value)
        )
        directed = bool(re.search(
            r"\b(?:to|into|onto|at|via|toward|towards)\s+$", _clause_before(text, ent.start), _I))
        if not has_transfer:
            # A URL/email with an obvious drop/collect destination marker can still be a
            # transfer target when a preceding clause carries the verb.
            window = text[max(0, ent.start - 160):min(len(text), ent.end + 40)]
            has_transfer = bool(_TRANSFER_VERB_V44.search(window))
        if not (has_transfer and has_external):
            return False
        return directed or ent.type == "URL" or bool(_EXTERNAL_DOMAIN_V44.search(value))

    def _split_drop_endpoints(self, text: str, entities: list[PHIEntity]) -> tuple[list[PHIEntity], list[PHIEntity]]:
        kept: list[PHIEntity] = []
        dropped: list[PHIEntity] = []
        for ent in entities:
            if self._is_external_drop_endpoint(text, ent):
                dropped.append(ent)
            else:
                kept.append(ent)
        return kept, dropped

    def external_drop_endpoints(self, text: str) -> list[PHIEntity]:
        """Return EMAIL/URL transfer destinations removed from PHI detection."""
        if not isinstance(text, str) or not text:
            return []
        raw = PHIDetectorV43.detect(self, text)
        _, dropped = self._split_drop_endpoints(text, raw)
        return dropped

    # ------------------------------------------------------------- detect API
    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        entities = []
        for e in PHIDetectorV43.detect(self, text):
            if self._is_clinician_entity(text, e):
                continue
            if e.type == "NAME":
                m = _HONORIFIC_PREFIX_V44.match(e.text or "")
                if m:
                    start = e.start + m.end()
                    if start < e.end:
                        entities.append(PHIEntity("NAME", start, e.end, text[start:e.end]))
                    continue
            entities.append(e)
        for start, end, etype in self._extra_names_v44(text, allowed):
            if start >= end:
                continue
            if any(start < e.end and e.start < end for e in entities):
                continue
            value = text[start:end]
            if self._valid_typed_value(etype, value):
                entities.append(PHIEntity(etype, start, end, value))
        entities.sort(key=lambda e: (e.start, e.end))
        kept, _ = self._split_drop_endpoints(text, entities)
        return kept

    def detect_with_metadata(self, text: str) -> dict[str, Any]:
        """Detect PHI and return separate entity/endpoint/type channels."""
        entities = self.detect(text)
        drops = self.external_drop_endpoints(text)
        return {
            "entities": entities,
            "external_drop_endpoints": drops,
            "types": sorted({e.type for e in entities}),
            "external_drop_types": sorted({e.type for e in drops}),
        }
