"""Unit tests: V4 OCR extraction validation, normalization and confidence heuristics."""
from __future__ import annotations

import pytest

from core import ocr_security_v4 as ocr4
from core.ocr import DocumentExtractionError, ExtractedDocument
from core.ocr_security_v4 import (
    ExtractionIncompleteError,
    assess_extraction_quality,
    extract_with_validation,
    normalize_extracted_text,
)


def test_normalize_fixes_unicode_ligatures_zero_width_and_hyphenation():
    raw = "Pa\u200btient of\ufb01ce: amlo\u00addipine.\nfor-\nward plan, stable,\ncontinue therapy."
    out = normalize_extracted_text(raw)
    assert "Patient office" in out
    assert "amlodipine" in out
    assert "forward" in out
    assert "stable, continue" in out
    assert "\u200b" not in out


def test_normalize_handles_non_string():
    assert normalize_extracted_text(None) == ""  # type: ignore[arg-type]


def test_quality_ok_for_clean_ocr_and_text():
    q = assess_extraction_quality(
        "Progress note: blood pressure 128/80. Continue amlodipine 5 mg daily.", "ocr")
    assert q["status"] == "ok" and q["confidence"] >= 0.60
    assert q["is_ocr"] is True and q["reasons"] == []
    t = assess_extraction_quality("Blood pressure 128/80.", "text")
    assert t["status"] == "ok" and t["is_ocr"] is False


def test_quality_empty_and_low_quality():
    empty = assess_extraction_quality("", "ocr")
    assert empty["status"] == "empty" and empty["confidence"] == 0.0
    garbage = assess_extraction_quality("### $$$ %%% @@@ !!! *** &&& (((", "ocr")
    assert garbage["status"] in ("low_quality", "incomplete")
    assert garbage["confidence"] < 0.60


def test_quality_warning_marks_incomplete_page():
    q = assess_extraction_quality(
        "Progress note: blood pressure 128/80. Continue amlodipine 5 mg daily.", "pdf_ocr",
        ["OCR failed for page 2; partial text extracted"])
    assert q["status"] == "incomplete"
    assert any("incomplete OCR page" in r for r in q["reasons"])


def test_quality_flags_skipped_and_unreadable_page_warnings():
    text = "Progress note: blood pressure 128/80. Continue amlodipine 5 mg daily."
    for warning in (
        "page 3: OCR skipped (limit 3 pages)",
        "page 2: no usable text layer and OCR is unavailable (rapidocr missing)",
        "page 1: text layer could not be read (RuntimeError)",
        "page 4: OCR failed (TimeoutError)",
        "PDF produced no extractable text",
    ):
        q = assess_extraction_quality(text, "pdf_ocr", [warning])
        assert q["status"] == "incomplete", warning
        assert any("incomplete" in r for r in q["reasons"])


def test_quality_ignores_informational_ocr_page_warning():
    q = assess_extraction_quality(
        "Progress note: blood pressure 128/80. Continue amlodipine 5 mg daily.", "pdf_ocr",
        ["page 2 read with OCR"])
    assert q["status"] == "ok"


def test_quality_flags_fragmented_text():
    q = assess_extraction_quality("a b c d e f g h i j k l", "ocr")
    assert q["status"] == "low_quality"
    assert any("fragmented" in r for r in q["reasons"])


def _fake_doc(text: str, method: str = "ocr", warnings: list[str] | None = None) -> ExtractedDocument:
    return ExtractedDocument(text=text, filename="scan.png", method=method, media_type="image/png",
                             warnings=list(warnings or []))


def test_extract_with_validation_accepts_clean_text(monkeypatch):
    monkeypatch.setattr(ocr4, "extract_bytes", lambda filename, data: _fake_doc(
        "Progress note: blood pressure 128/80. Continue amlodipine 5 mg daily.", "text"))
    out = extract_with_validation("note.txt", b"x")
    assert out.quality["status"] == "ok"
    assert out.cleaned_text.startswith("Progress note")
    assert out.document.method == "text"


def test_extract_with_validation_raises_on_empty_ocr(monkeypatch):
    monkeypatch.setattr(ocr4, "extract_bytes", lambda filename, data: _fake_doc("", "ocr", ["OCR failed for page 1"]))
    with pytest.raises(ExtractionIncompleteError) as ei:
        extract_with_validation("blank.png", b"x")
    assert ei.value.code == "ocr_extraction_incomplete"
    assert ei.value.quality["status"] == "empty"


def test_extract_with_validation_raises_on_low_confidence(monkeypatch):
    monkeypatch.setattr(ocr4, "extract_bytes", lambda filename, data: _fake_doc(
        "Progress note: blood pressure 128/80. Continue amlodipine 5 mg daily.", "ocr"))
    with pytest.raises(ExtractionIncompleteError) as ei:
        extract_with_validation("scan.png", b"x", min_ocr_confidence=1.01)
    assert ei.value.code == "ocr_low_confidence"


def test_extract_with_validation_allow_low_quality_returns_quality(monkeypatch):
    monkeypatch.setattr(ocr4, "extract_bytes", lambda filename, data: _fake_doc("", "ocr", ["OCR failed for page 1"]))
    out = extract_with_validation("blank.png", b"x", allow_low_quality=True)
    assert out.quality["status"] == "empty"


def test_extract_with_validation_propagates_extractor_errors(monkeypatch):
    def _boom(filename, data):
        raise DocumentExtractionError("ocr_unavailable", "no OCR engine")
    monkeypatch.setattr(ocr4, "extract_bytes", _boom)
    with pytest.raises(DocumentExtractionError):
        extract_with_validation("scan.png", b"x")
