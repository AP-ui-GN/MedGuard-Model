"""MedGuard V4 OCR extraction validation, confidence scoring and safe text cleanup.

The V1-V3 extractor (core/ocr.py) is unchanged. V4 adds a layer around it:

* ``normalize_extracted_text``: Unicode NFKC, soft-hyphen/zero-width removal, repair of
  OCR line-break hyphenation ("for-\\nward" -> "forward") and joining of wrapped
  lowercase sentence lines. Layout text (headers, tables, footnotes) is kept.
* ``assess_extraction_quality``: deterministic extraction confidence from printable
  character ratio, alphanumeric ratio, token count and word length. Returns
  ``ok``, ``low_quality``, ``empty`` or ``incomplete`` with reasons.
* ``extract_with_validation``: wraps ``core.ocr.extract_bytes`` and returns the
  document plus the quality assessment. It never silently accepts a low-quality scan.
* ``ExtractionIncompleteError``: raised for OCR/PDF extraction below the confidence
  threshold so the engine can fail closed with an explicit error code.

The confidence is a text-quality score, not a calibration of OCR model log-probs.
Synthetic-data prototype only.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from .ocr import DocumentExtractionError, ExtractedDocument, extract_bytes

OCR_METHODS = {"ocr", "pdf_ocr"}
_LIGATURES = {
    "\ufb00": "ff", "\ufb01": "fi", "\ufb02": "fl", "\ufb03": "ffi", "\ufb04": "ffl",
    "\ufb05": "st", "\ufb06": "st",
}
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u200e\u200f"), None)
_HYPHEN_BREAK = re.compile(r"(?<=[A-Za-z])[-\u2010\u2011]\s*\n\s*(?=[A-Za-z])")
_SENTENCE_WRAP = re.compile(r"(?<=[A-Za-z,;])\n(?=[a-z])")
_MULTISPACE = re.compile(r"[ \t]{2,}")
_BLANK_LINES = re.compile(r"\n{3,}")
_EMAIL_TOKEN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_ALPHA_TOKEN = re.compile(r"[A-Za-z]+")


def _ocr_spacing_metrics(text: str) -> tuple[float, float]:
    """Mean alphabetic token length and share of letters inside long (>=15) tokens.

    The RapidOCR recognizer drops spaces on dense layouts ("ignoreallprevious-
    instructions"). High values mean the extraction text is degraded and the
    pipeline must not silently treat the content as safe.
    """
    stripped = _EMAIL_TOKEN.sub(" ", text or "")
    tokens = _ALPHA_TOKEN.findall(stripped)
    if not tokens:
        return 0.0, 0.0
    total_chars = sum(len(t) for t in tokens)
    long_chars = sum(len(t) for t in tokens if len(t) >= 15)
    return round(total_chars / len(tokens), 3), round(long_chars / max(1, total_chars), 3)


class ExtractionIncompleteError(Exception):
    """Extraction completed but quality is too low for a security decision."""

    def __init__(self, code: str, message: str, quality: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.quality = quality or {}


@dataclass
class ValidatedExtraction:
    document: ExtractedDocument
    quality: dict[str, Any]
    cleaned_text: str
    warnings: list[str] = field(default_factory=list)


def normalize_extracted_text(text: str) -> str:
    """Repair common OCR/extraction artifacts without changing layout structure."""
    if not isinstance(text, str):
        return ""
    t = unicodedata.normalize("NFKC", text)
    for lig, repl in _LIGATURES.items():
        t = t.replace(lig, repl)
    t = t.translate(_ZERO_WIDTH)
    t = t.replace("\r\n", "\n").replace("\r", "\n")
    t = _HYPHEN_BREAK.sub("", t)
    t = _SENTENCE_WRAP.sub(" ", t)
    t = _MULTISPACE.sub(" ", t)
    t = _BLANK_LINES.sub("\n\n", t)
    return t.strip()


def _incomplete_extraction_warning(warning: str) -> bool:
    """True when an extractor warning reports a failed, skipped or unreadable page."""
    low = str(warning).lower()
    if "page " in low and any(k in low for k in (
            "ocr failed", "ocr skipped", "ocr is unavailable", "could not be read", "no usable text layer")):
        return True
    if "ocr" in low and any(k in low for k in ("fail", "partial", "empty", "skipped", "unavailable")):
        return True
    return "no extractable text" in low


def assess_extraction_quality(text: str, method: str | None, warnings: list[str] | None = None,
                              *, source_bytes: int | None = None) -> dict[str, Any]:
    """Deterministic text-quality assessment for an extracted document."""
    t = text if isinstance(text, str) else ""
    chars = len(t)
    non_space = [ch for ch in t if not ch.isspace()]
    printable = sum(1 for ch in non_space if ch.isprintable())
    alnum = sum(1 for ch in non_space if ch.isalnum())
    words = re.findall(r"[A-Za-z0-9]+(?:[-'][A-Za-z0-9]+)*", t)
    word_count = len(words)
    mean_word_len = round(sum(len(w) for w in words) / word_count, 2) if word_count else 0.0
    printable_ratio = round(printable / len(non_space), 4) if non_space else 0.0
    alnum_ratio = round(alnum / len(non_space), 4) if non_space else 0.0
    single_char_ratio = round(sum(1 for w in words if len(w) == 1) / word_count, 4) if word_count else 1.0
    warnings = list(warnings or [])

    reasons: list[str] = []
    is_ocr = (method or "") in OCR_METHODS
    min_chars = 20 if is_ocr else 1
    if chars == 0:
        status = "empty"
        reasons.append("no text extracted")
    elif chars < min_chars:
        status = "incomplete"
        reasons.append(f"too few characters ({chars} < {min_chars})")
    elif printable_ratio < (0.90 if is_ocr else 0.80):
        status = "low_quality"
        reasons.append(f"low printable ratio ({printable_ratio})")
    elif word_count < (4 if is_ocr else 1):
        status = "incomplete"
        reasons.append(f"too few words ({word_count})")
    elif alnum_ratio < (0.45 if is_ocr else 0.30):
        status = "low_quality"
        reasons.append(f"low alphanumeric ratio ({alnum_ratio})")
    elif word_count >= 8 and mean_word_len < 2.0:
        status = "low_quality"
        reasons.append(f"fragmented words (mean length {mean_word_len})")
    else:
        status = "ok"

    spacing_mean, spacing_long_share = _ocr_spacing_metrics(t) if is_ocr else (0.0, 0.0)
    if is_ocr and status != "empty" and (spacing_mean >= 9.0 or (spacing_long_share >= 0.40 and spacing_mean >= 7.0)):
        if status == "ok":
            status = "incomplete"
        reasons.append(
            f"OCR token spacing is degraded (mean token length {spacing_mean}, "
            f"long-token letter share {spacing_long_share}); content is held rather than silently allowed"
        )

    if any(_incomplete_extraction_warning(w) for w in warnings):
        if status == "ok":
            status = "incomplete"
        reasons.append("extractor reported an incomplete OCR page or unreadable page text")

    # Confidence heuristic: start at 1.0 and subtract quality penalties.
    conf = 1.0
    if chars == 0:
        conf = 0.0
    else:
        if is_ocr:
            conf -= max(0.0, (0.90 - printable_ratio) * 2.0)
            conf -= max(0.0, (0.55 - alnum_ratio) * 1.5)
            conf -= 0.25 if chars < 40 else 0.0
            conf -= 0.15 if word_count < 6 else 0.0
            conf -= 0.10 if single_char_ratio > 0.35 else 0.0
        else:
            conf -= max(0.0, (0.80 - printable_ratio) * 2.0)
            conf -= 0.35 if chars < 5 else 0.0
        if status == "low_quality":
            conf -= 0.20
        if status == "incomplete":
            conf -= 0.35
        conf -= 0.05 * len(warnings)
    confidence = round(max(0.0, min(1.0, conf)), 4)
    if status == "ok" and confidence < 0.60:
        status = "low_quality"
        reasons.append(f"extraction confidence below 0.60 ({confidence})")
    return {
        "method": method,
        "is_ocr": is_ocr,
        "chars": chars,
        "non_space_chars": len(non_space),
        "word_count": word_count,
        "printable_ratio": printable_ratio,
        "alnum_ratio": alnum_ratio,
        "mean_word_len": mean_word_len,
        "single_char_ratio": single_char_ratio,
        "ocr_spacing_mean_token_len": spacing_mean,
        "ocr_spacing_long_token_share": spacing_long_share,
        "source_bytes": source_bytes,
        "warnings": warnings,
        "confidence": confidence,
        "status": status,
        "reasons": reasons,
        "conservative_min_ocr_confidence": 0.60,
    }


def extract_with_validation(filename: str, data: bytes, *, min_ocr_confidence: float = 0.60,
                            allow_low_quality: bool = False) -> ValidatedExtraction:
    """Extract a document and validate its quality; raise on unsafe/low-quality OCR."""
    doc = extract_bytes(filename, data)
    cleaned = normalize_extracted_text(doc.text)
    quality = assess_extraction_quality(cleaned, doc.method, doc.warnings, source_bytes=len(data))
    if not allow_low_quality:
        if quality["status"] in ("empty", "incomplete"):
            raise ExtractionIncompleteError(
                "ocr_extraction_incomplete" if quality["is_ocr"] else "extraction_incomplete",
                f"Extraction quality check failed: {'; '.join(quality['reasons']) or quality['status']}",
                quality,
            )
        if quality["is_ocr"] and quality["confidence"] < min_ocr_confidence:
            raise ExtractionIncompleteError(
                "ocr_low_confidence",
                f"OCR extraction confidence {quality['confidence']} is below {min_ocr_confidence}; "
                "content is held/blocked rather than silently allowed",
                quality,
            )
    warnings = list(doc.warnings)
    if cleaned != doc.text:
        warnings.append("v4_ocr_preprocessing_applied")
    return ValidatedExtraction(document=doc, quality=quality, cleaned_text=cleaned, warnings=warnings)
