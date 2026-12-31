"""MedGuard V4.1 PHI detector: V4 PHI detection plus two narrative-name gaps.

V4.1 reuses PHIDetectorV4 (structured fields, tables, CSV, JSON, XML, layout
candidates, disclosure assessment) and adds:

1. Inline labeled patient names in running text ("Progress note. Patient: August
   Rutherford (MRN ...)") when the label is not at the start of a line.
2. Narrative unlabeled names after clinical person cues such as "reviewed",
   "evaluated", "examined", "met with" ("The cardiology team reviewed Rowan Drummond
   today").

Candidate names are validated with the V4 labeled-name validator and never overlap
an existing V4 entity. This improves recall on narrative PHI; it does not change V4.
"""
from __future__ import annotations

import re

from .phi import PHIEntity
from .phi_v4 import PHIDetectorV4

_INLINE_LABELED_NAME = re.compile(
    r"\b(?i:patient(?:\s+name)?|pt\.?|client(?:\s+name)?|member(?:\s+name)?|full\s+name|legal\s+name)"
    r"\s*:\s*([A-Z][a-z]{2,})\s+([A-Z][a-z]{2,})\b"
)
_NARRATIVE_NAME_CUE = re.compile(
    r"\b(?i:reviewed|evaluated|examined|counseled|treated|assessed|visited|cleared|met\s+with|"
    r"spoke\s+with|scheduled\s+with|discussed\s+with|seen\s+in\s+clinic\s+with|referred)\s+"
    r"([A-Z][a-z]{2,})\s+([A-Z][a-z]{2,})\b"
)


class PHIDetectorV41(PHIDetectorV4):
    """V4 PHI detector with V4.1 inline/unlabeled narrative name coverage."""

    name = "medguard-phi-v4.1"
    profile = "v4.1_phi_detector"

    def detect(self, text: str) -> list[PHIEntity]:
        entities = super().detect(text)
        if not isinstance(text, str) or not text or "NAME" not in self.types:
            return entities
        extras: list[tuple[int, int]] = []
        for pattern in (_INLINE_LABELED_NAME, _NARRATIVE_NAME_CUE):
            for match in pattern.finditer(text):
                start, end = match.start(1), match.end(2)
                name = text[start:end]
                if self._valid_labeled_name(name):
                    extras.append((start, end))
        if not extras:
            return entities
        out = list(entities)
        for start, end in extras:
            if any(start < e.end and e.start < end for e in out):
                continue
            out.append(PHIEntity("NAME", start, end, text[start:end]))
        out.sort(key=lambda e: (e.start, e.end))
        return out
