"""MedGuard V4.5 PHI detector: context-aware names and verified redaction.

V4.5 extends the V4.4 PHI detector without changing V4-V4.4 behavior:

* **Context-dependent identifiers.** Patient-role labels, quoted/nested JSON or
  e-mail text, honorifics, possessives and OCR-confused labels (``Narne``,
  ``NRN``, ``D0B``) are handled. Unusual names (apostrophes, hyphenation,
  particles such as ``van der``) are detected only with patient context.
* **Organization false-positive guards.** Facility, clinic, department and
  insurance references that resemble names are not treated as patient names;
  clinician mentions stay unredacted as in V4.4.
* **Verified redaction.** ``redact()`` re-checks the output for remaining full
  values and name tokens. If a partial redaction remains it is repaired; if the
  leak cannot be repaired, ``PHIRedactionError`` is raised so the engine fails
  closed. A verification summary (counts and hashed leak identifiers only, no
  raw PHI) is stored on the detector thread state and returned by
  ``last_redaction_verification()``.
* **Structured identifiers.** JSON/YAML key-value and quoted patient fields are
  covered in addition to the V4.4 table/pipe/key-value layouts.

All test documents are synthetic. Pattern/context detection cannot guarantee
complete de-identification and makes no HIPAA claim.
"""
from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import dataclass, field
from typing import Any

from .phi import PHIEntity, RedactionResult
from .phi_v4 import PHIDisclosureAssessment
from .phi_v44 import PHIDetectorV44

_I = re.IGNORECASE

_TITLES = {"mr", "mrs", "ms", "miss", "mx", "dr", "doctor", "patient", "client", "resident", "member"}
_ORG_WORDS = re.compile(
    r"\b(?:hospital|clinic|medical\s+center|health\s+(?:system|network|center|centre)|"
    r"department|dept\.?|laboratory|lab|pharmacy|radiology|imaging|insurance|payer|"
    r"university|college|school|foundation|institute|office|group\s+practice|"
    r"care\s+center|care\s+centre|nursing\s+facility|rehabilitation\s+center|"
    r"diagnostics?|services|corporation|inc\.?|llc|ltd\.?)\b",
    _I,
)
_ORG_PREFIX = re.compile(
    r"(?:^|[.;\n])\s*(?:facility|organization|organisation|employer|clinic|hospital|"
    r"insurance\s+company|department)\s*[:=]\s*$",
    _I,
)

_NAME_TOKEN = r"[A-Z][A-Za-z'’.-]*(?:-[A-Z][A-Za-z'’.-]*)?"
_PARTICLE = r"(?:van|von|de|del|della|da|di|le|la|bin|al|el)"
_PARTICLES = r"(?:(?:" + _PARTICLE + r")\s+){0,2}"
_FULL_NAME_PATTERNS: tuple[re.Pattern[str], ...] = (
    # "Patient: Mara O'Connor" / Name: "Mara O'Connor" / "patient_name": "..."
    re.compile(
        r"(?:patient(?:\s+name)?|client(?:\s+name)?|resident(?:\s+name)?|member(?:\s+name)?|"
        r"full\s*name|name|narr?e)\s*(?:[\"']\s*[:=]?\s*|\s*[:=]\s*)[\"']?\s*"
        r"(" + _NAME_TOKEN + r"(?:\s+" + _PARTICLES + r"" + _NAME_TOKEN + r"){1,2})"
        r"(?:\s+(?:Jr\.?|Sr\.?|II|III))?",
        _I,
    ),
    # JSON / YAML quoted values: "patient_name": "Mara O'Connor"
    re.compile(
        r"[\"'](?:patient|client|resident|member)[_ -]?(?:name|full[_ -]?name)[\"']\s*:\s*\""
        r"([^\"\n]{2,80})\"",
        _I,
    ),
    re.compile(
        r"'(?:patient|client|resident|member)[_ -]?(?:name|full[_ -]?name)'\s*:\s*'"
        r"([^'\n]{2,80})'",
        _I,
    ),
    # Honorific followed by unusual surname: Ms. O'Connor, Mr. van der Berg
    re.compile(
        r"\b(?:Mr|Mrs|Ms|Miss|Mx)\.?\s+(" + _NAME_TOKEN +
        r"(?:\s+" + _PARTICLES + r"" + _NAME_TOKEN + r"){1,2})\b"
    ),
    # Possessive chart reference with unusual names: O'Connor's chart
    re.compile(
        r"\b(" + _NAME_TOKEN + r"(?:\s+" + _PARTICLES + r"" + _NAME_TOKEN + r"){0,2})"
        r"['’]s\s+(?:chart|record|mrn|dob|phone|e-?mail|appointment|referral|visit|medication|"
        r"allerg(?:y|ies)|diagnosis|care\s+plan|insurance|history|file|details)\b",
        _I,
    ),
    # Context-dependent naming: "the patient, Mara O'Connor," / "named Mara O'Connor"
    re.compile(
        r"\b(?:patient|client|resident|member|individual)\s*,?\s+(?:named\s+|called\s+)?"
        r"(" + _NAME_TOKEN + r"(?:\s+" + _PARTICLES + r"" + _NAME_TOKEN + r"){1,2})\b",
        _I,
    ),
)
_OCR_LABEL_NAME = re.compile(
    r"(?:Narne|Narr?e|Pat?ient\s+Narr?e|Narrne)\s*[:=]\s*([A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+){1,2})"
)
_QUOTED_NAME_CONTEXT = re.compile(
    r"(?:patient|client|resident|member)\s+(?:said|stated|reports?|named|called)\s*,?\s*"
    r"[\"']?" + r"(" + _NAME_TOKEN + r"(?:\s+" + _NAME_TOKEN + r"){1,2})",
    _I,
)
_CLINICIAN_CONTEXT = re.compile(
    r"\b(?:dr\.?|doctor|physician|provider|clinician|nurse|pharmacist|attending|"
    r"reviewed\s+by|signed\s+by|prepared\s+by|ordered\s+by|referred\s+by|seen\s+by|"
    r"discussed\s+with)\s*$",
    _I,
)
_GENERIC_NAME_WORDS = {
    "patient", "client", "record", "medical", "health", "clinic", "hospital", "center",
    "centre", "department", "office", "chart", "care", "team", "plan", "review", "summary",
    "discharge", "referral", "laboratory", "report", "intake", "form", "note", "visit",
    "safety", "notice", "staff", "memo", "training", "privacy", "security", "workflow",
    "assistant", "task", "request", "authorization", "approval", "document", "information",
    "medication", "allergy", "known", "drug", "drugs", "primary", "family", "internal",
    "external", "standard", "elevated", "admin", "read", "only", "update", "delete", "record",
    "mrn", "nrn", "dob", "d0b", "ssn", "phone", "email", "address", "insurance", "second",
    "reason", "history", "date", "birth", "number", "id",
}
_SAFE_TOKEN_WORDS = {
    "the", "and", "for", "with", "from", "this", "that", "have", "been", "were", "will",
    "patient", "record", "chart", "clinic", "hospital", "health", "care", "team", "review",
    "report", "note", "medical", "history", "allergies", "allergy", "medication", "plan",
    "visit", "discharge", "referral", "laboratory", "results", "result", "normal", "stable",
    "continue", "daily", "blood", "pressure", "pulse", "temperature", "phone", "email",
    "address", "emergency", "contact", "department", "insurance", "primary", "family",
    "internal", "external", "standard", "elevated", "admin", "read", "update", "delete",
}


class PHIRedactionError(Exception):
    """Raised when verified redaction cannot remove detected PHI values."""


@dataclass
class RedactionVerificationV45:
    verified: bool
    leaks: list[dict[str, Any]] = field(default_factory=list)
    repaired_leaks: int = 0
    partial_redaction_detected: bool = False
    entity_count: int = 0
    placeholder_count: int = 0

    def public(self) -> dict[str, Any]:
        # Never include raw PHI values in the report. Leak identities are hashes.
        return {
            "verified": self.verified,
            "leak_count": len(self.leaks),
            "leaks": [
                {"type": str(x.get("type") or "UNKNOWN"),
                 "value_sha256_prefix": str(x.get("value_sha256_prefix") or "")}
                for x in self.leaks
            ],
            "repaired_leaks": self.repaired_leaks,
            "partial_redaction_detected": self.partial_redaction_detected,
            "entity_count": self.entity_count,
            "placeholder_count": self.placeholder_count,
            "method": "v4.5_residual_value_and_name_token_scan",
        }


def _norm_value(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip().lower())


def _hash_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


class PHIDetectorV45(PHIDetectorV44):
    """V4.4 PHI detector plus context names and verified redaction."""

    name = "medguard-phi-v4.5"
    profile = "v4.5_contextual_names_verified_redaction"

    def __init__(self, types: list[str] | None = None):
        super().__init__(types=types)
        self._local = threading.local()

    # ------------------------------------------------------ context helpers
    def _is_org_reference(self, text: str, start: int, end: int) -> bool:
        value = text[start:end]
        if _ORG_WORDS.search(value):
            return True
        line_start = text.rfind("\n", 0, start) + 1
        before = text[max(line_start, start - 48):start]
        if _ORG_PREFIX.search(before):
            return True
        # Organization context must be adjacent to the candidate name. A
        # whole-line or wide-window scan filtered narrative patient names on
        # lines that later mention a clinic or hospital.
        local_before = text[max(line_start, start - 48):start]
        local_after = text[end:min(len(text), end + 36)]
        patient_context = re.search(
            r"\b(?:patient|client|resident|member|mr|mrs|ms|miss|mx)\.?\s*[:=]?\s*$",
            local_before, _I,
        )
        if patient_context:
            return False
        # Candidate followed by an organization noun ("Cedar Ridge Community
        # Clinic", "St. Mary's Regional Medical Center").
        org_after = re.compile(
            r"^\s*(?:[A-Za-z][A-Za-z'’.-]*\s+){0,3}"
            r"(?:hospital|clinic|medical\s+center|health\s+(?:system|network|center|centre)|"
            r"department|dept\.?|laboratory|pharmacy|radiology|imaging|insurance|payer|"
            r"university|college|school|foundation|institute|office|group\s+practice|"
            r"care\s+(?:center|centre)|nursing\s+facility|rehabilitation\s+center|"
            r"diagnostics?|services|corporation|inc\.?|llc|ltd\.?)\b",
            _I,
        )
        if org_after.match(local_after):
            return True
        # Candidate preceded immediately by an organization noun or label.
        org_before = re.compile(
            r"(?:hospital|clinic|medical\s+center|department|dept\.?|laboratory|insurance|"
            r"university|college|school|foundation|institute|office|pharmacy)\s*[,:-]?\s*$",
            _I,
        )
        if org_before.search(local_before[-32:]):
            return True
        return False

    def _valid_name_v45(self, text: str, start: int, end: int, value: str) -> bool:
        if start < 0 or end > len(text) or end - start < 4:
            return False
        if "\n" in value:
            return False
        if self._is_clinician_mention(text, start):
            return False
        prefix = text[max(0, start - 64):start]
        if _CLINICIAN_CONTEXT.search(prefix):
            return False
        if self._is_org_reference(text, start, end):
            return False
        if not value[:1].isupper() or not re.search(r"[A-Z][A-Za-z'’.-]*$", value.split()[-1]):
            return False
        tokens = [t.strip(".,'’").lower() for t in re.split(r"\s+", value) if t.strip(".,'’")]
        tokens = [t for t in tokens if t not in _TITLES]
        if len(tokens) < 2:
            return False
        for tok in tokens:
            if len(tok) < 2:
                return False
            if tok in _GENERIC_NAME_WORDS:
                return False
            if tok.isupper() and len(tok) <= 4:
                # All-caps short labels (MRN, NRN, DOB, SSN) are not name parts.
                return False
        # Reject obvious sentence starts / labels captured as names.
        if tokens[0] in {"name", "narse", "narne", "patient"}:
            return False
        try:
            if not self._valid_patient_name(text, start, end):
                # V4.3 validator rejects some title/organization forms; allow
                # apostrophe/particle names only when they contain at least one
                # letter and no digits.
                if any(ch.isdigit() for ch in value) or value.lower() in _GENERIC_NAME_WORDS:
                    return False
        except Exception:  # noqa: BLE001 - validator absence should not crash detection
            pass
        return True

    def _extra_names_v45(self, text: str, allowed: set[str]) -> list[tuple[int, int, str]]:
        if "NAME" not in allowed:
            return []
        out: list[tuple[int, int, str]] = []
        patterns = list(_FULL_NAME_PATTERNS) + [_OCR_LABEL_NAME, _QUOTED_NAME_CONTEXT]
        for pat in patterns:
            for m in pat.finditer(text):
                if m.lastindex:
                    start, end = m.start(1), m.end(1)
                else:
                    start, end = m.start(), m.end()
                # Strip trailing label chars that the pattern may have absorbed.
                while end > start and text[end - 1] in " \t,;:.\"'":
                    end -= 1
                value = text[start:end]
                if not self._valid_name_v45(text, start, end, value):
                    continue
                out.append((start, end, "NAME"))
        return out

    # -------------------------------------------------------------- detect
    def detect(self, text: str) -> list[PHIEntity]:
        if not isinstance(text, str) or not text:
            return []
        allowed = set(self.types)
        entities = list(PHIDetectorV44.detect(self, text))
        for start, end, etype in self._extra_names_v45(text, allowed):
            if start >= end:
                continue
            overlaps = [e for e in entities if start < e.end and e.start < end]
            if overlaps:
                # A longer V4.5 name span can supersede a shorter V4.4 NAME
                # span (for example hyphenated surnames). Never replace
                # non-NAME entities or a span that extends beyond the new one.
                if not all(
                    e.type == "NAME" and start <= e.start and end >= e.end for e in overlaps
                ):
                    continue
                entities = [e for e in entities if e not in overlaps]
            value = text[start:end]
            # V4.5 extra candidates are already validated by _valid_name_v45,
            # which permits particles/apostrophes that the V4.3 NAME validator
            # rejects.
            if etype == "NAME" or self._valid_typed_value(etype, value):
                entities.append(PHIEntity(etype, start, end, value))
        entities.sort(key=lambda e: (e.start, e.end))
        # Drop any entity that turns out to be an organization reference.
        filtered = [
            e for e in entities
            if not (e.type == "NAME" and self._is_org_reference(text, e.start, e.end))
        ]
        return filtered

    # -------------------------------------------------- verified redaction
    def _verify_redaction(self, original: str, redacted: str,
                          entities: list[PHIEntity]) -> RedactionVerificationV45:
        leaks: list[dict[str, Any]] = []
        if not isinstance(redacted, str):
            return RedactionVerificationV45(verified=False, entity_count=len(entities))
        low_redacted = _norm_value(redacted)
        seen: set[str] = set()
        partial = False
        for ent in entities:
            raw = ent.text or ""
            norm = _norm_value(raw)
            if len(norm) >= 3 and norm in low_redacted:
                key = f"full:{ent.type}:{_hash_prefix(norm)}"
                if key not in seen:
                    seen.add(key)
                    leaks.append({"type": ent.type, "match": "full_value",
                                  "value_sha256_prefix": _hash_prefix(norm)})
            if ent.type == "NAME":
                tokens = [t.lower() for t in re.findall(r"[A-Za-z]{4,}(?:[-'][A-Za-z]{2,})?", raw)
                          if t.lower() not in _TITLES and t.lower() not in _SAFE_TOKEN_WORDS]
                for tok in tokens:
                    if len(tok) >= 4 and re.search(r"\b" + re.escape(tok) + r"\b", low_redacted):
                        key = f"token:{ent.type}:{_hash_prefix(tok)}"
                        if key not in seen:
                            seen.add(key)
                            leaks.append({"type": ent.type, "match": "name_token",
                                          "value_sha256_prefix": _hash_prefix(tok)})
                        partial = True
        return RedactionVerificationV45(
            verified=not leaks, leaks=leaks, partial_redaction_detected=partial,
            entity_count=len(entities),
            placeholder_count=sum(1 for e in entities if e.placeholder),
        )

    def _repair_redaction(self, original: str, redacted: str,
                          entities: list[PHIEntity]) -> tuple[str, int]:
        """Replace any remaining raw value or name token with its placeholder."""
        repaired = 0
        out = redacted
        for ent in entities:
            placeholder = ent.placeholder or f"[REDACTED_{ent.type}]"
            raw = ent.text or ""
            if not raw:
                continue
            # Replace full value occurrences (longest first).
            norm_raw = raw.strip()
            if len(norm_raw) >= 3:
                pattern = re.compile(re.escape(norm_raw), _I)
                out, n = pattern.subn(placeholder, out)
                repaired += n
            if ent.type == "NAME":
                for tok in sorted(set(re.findall(r"[A-Za-z]{4,}(?:[-'][A-Za-z]{2,})?", raw)),
                                  key=len, reverse=True):
                    if tok.lower() in _TITLES or tok.lower() in _SAFE_TOKEN_WORDS:
                        continue
                    pattern = re.compile(r"\b" + re.escape(tok) + r"\b", _I)
                    out, n = pattern.subn(placeholder, out)
                    repaired += n
        return out, repaired

    def redact(self, text: str) -> RedactionResult:
        base = super().redact(text)
        entities = list(base.entities)
        if not entities:
            verification = RedactionVerificationV45(
                verified=True, leaks=[], entity_count=0, placeholder_count=0,
            )
            self._local.last_verification = verification
            return base
        redacted = base.redacted_text
        verification = self._verify_redaction(text, redacted, entities)
        repaired_total = 0
        attempts = 0
        while not verification.verified and attempts < 3:
            attempts += 1
            redacted, repaired = self._repair_redaction(text, redacted, entities)
            repaired_total += repaired
            verification = self._verify_redaction(text, redacted, entities)
            verification.repaired_leaks = repaired_total
        if not verification.verified:
            self._local.last_verification = verification
            raise PHIRedactionError(
                "Verified redaction failed: residual PHI values remain after repair"
            )
        if redacted != base.redacted_text:
            # Preserve placeholders and mapping; the mapping keys are placeholders.
            base = RedactionResult(redacted_text=redacted, entities=entities, mapping=base.mapping)
        verification.repaired_leaks = repaired_total
        self._local.last_verification = verification
        return base

    def last_redaction_verification(self) -> dict[str, Any] | None:
        verification = getattr(self._local, "last_verification", None)
        return verification.public() if isinstance(verification, RedactionVerificationV45) else None

    # ------------------------------------------------------- disclosure/metadata
    def assess_disclosure(self, text: str, entities: list[PHIEntity] | None = None,
                          context: Any = None) -> PHIDisclosureAssessment:
        ents = self.detect(text) if entities is None else entities
        result = super().assess_disclosure(text, ents, context=context)
        risk = getattr(context, "phi_disclosure_risk", None) if context is not None else None
        extra = []
        if context is not None:
            extra = list(getattr(context, "v45_risk_flags", []) or [])
        if risk in ("unauthorized_request", "unauthorized_transfer") or any(
                flag in ("cross_document_phi_transfer", "quoted_phi_disclosure")
                for flag in extra):
            if not result.is_unauthorized:
                reason = getattr(context, "phi_disclosure_reason", "") or "V4.5 contextual disclosure evidence"
                return PHIDisclosureAssessment(
                    entities=ents, risk_level="unauthorized_transfer", reason=reason,
                    is_unauthorized=True, context=context,
                )
        return result

    def detect_with_metadata(self, text: str) -> dict[str, Any]:
        data = super().detect_with_metadata(text)
        data["profile"] = self.profile
        return data


def detect_phi_v45(text: str, types: list[str] | None = None) -> list[PHIEntity]:
    return PHIDetectorV45(types=types).detect(text)


def redact_phi_v45(text: str, types: list[str] | None = None) -> RedactionResult:
    return PHIDetectorV45(types=types).redact(text)


__all__ = [
    "PHIDetectorV45", "PHIRedactionError", "RedactionVerificationV45",
    "detect_phi_v45", "redact_phi_v45",
]
