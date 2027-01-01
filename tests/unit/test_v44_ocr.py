"""Focused tests for MedGuard V4.4 OCR quality estimation and resource limits."""
from __future__ import annotations

import io
import zipfile

import pytest

from core import ocr_security_v44 as v44
from core.ocr import DocumentExtractionError
from core.ocr_security_v4 import ExtractionIncompleteError

BENIGN_TEXT = (
    "Outpatient follow-up note. Patient has stable blood pressure at 124/78. "
    "Continue amlodipine 5 mg daily and review in three months. No new complaints."
)


def _png_bytes(size=(64, 64), color="white") -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def test_v44_text_extraction_quality_fields():
    val = v44.extract_with_validation_v44("note.txt", BENIGN_TEXT.encode("utf-8"))
    q = val.quality
    assert q["profile"] == v44.PROFILE
    assert q["status"] == "ok"
    assert 0.0 <= q["quality_score"] <= 1.0
    assert q["quality_grade"] in ("high", "medium", "low")
    assert isinstance(q["issues"], list)
    assert isinstance(q["ocr_recommended"], bool)
    assert q["quality_grade"] == "high"
    assert q["ocr_recommended"] is False
    assert "stable blood pressure" in val.cleaned_text


def test_v44_quality_helper_reports_low_quality_for_degraded_ocr():
    q = v44.extract_quality_v44("ab", "ocr", warnings=["page 1: OCR failed (timeout)"])
    assert q["status"] in ("incomplete", "low_quality")
    assert q["quality_grade"] == "low"
    assert q["quality_score"] <= 0.55
    assert q["ocr_recommended"] is True
    assert q["issues"]


@pytest.mark.parametrize(
    "filename,data,expected_codes",
    [
        ("empty.txt", b"", {"empty_file"}),
        ("broken.png", b"\x89PNG\r\n\x1a\nnope", {"ocr_failed", "ocr_empty", "invalid_document"}),
        ("broken.pdf", b"%PDF-1.4 broken", {"invalid_document", "pdf_unavailable"}),
        ("unknown.bin", b"\x00\x01\x02\x03", {"unsupported_file_type"}),
    ],
)
def test_v44_corrupt_empty_and_unsupported_fail_closed(filename, data, expected_codes):
    with pytest.raises(DocumentExtractionError) as exc:
        v44.extract_with_validation_v44(filename, data)
    assert exc.value.code in expected_codes


def test_v44_blank_image_fails_closed():
    data = _png_bytes((320, 160), "white")
    with pytest.raises((DocumentExtractionError, ExtractionIncompleteError)) as exc:
        v44.extract_with_validation_v44("blank.png", data)
    assert getattr(exc.value, "code", None) in {
        "ocr_empty", "ocr_failed", "ocr_extraction_incomplete", "ocr_low_confidence",
    }


def test_v44_oversized_input_rejected(monkeypatch):
    monkeypatch.setattr(v44, "MAX_INPUT_BYTES", 10)
    with pytest.raises(DocumentExtractionError) as exc:
        v44.extract_with_validation_v44("note.txt", BENIGN_TEXT.encode("utf-8"))
    assert exc.value.code == "file_too_large"


def test_v44_image_pixel_limit_rejected(monkeypatch):
    monkeypatch.setattr(v44, "MAX_OCR_PIXELS", 100)
    data = _png_bytes((64, 64), "white")
    with pytest.raises(DocumentExtractionError) as exc:
        v44.extract_with_validation_v44("scan.png", data)
    assert exc.value.code == "image_too_large"


def test_v44_pdf_page_limit_and_page_metadata(monkeypatch):
    fitz = pytest.importorskip("fitz")
    doc = fitz.open()
    for idx in range(3):
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 72), f"Page {idx + 1} outpatient follow-up note. Stable.")
    data = doc.tobytes()
    doc.close()
    with pytest.raises(DocumentExtractionError) as exc:
        v44.extract_with_validation_v44("multi.pdf", data, max_pages=1)
    assert exc.value.code == "pdf_too_many_pages"
    val = v44.extract_with_validation_v44("multi.pdf", data, max_pages=5)
    assert val.quality.get("page_count") == 3
    assert "Page 3" in val.cleaned_text
    # Page order is preserved.
    assert val.cleaned_text.index("Page 1") < val.cleaned_text.index("Page 3")


def test_v44_docx_archive_limits(monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("extra.txt", "extra")
    data = buf.getvalue()
    monkeypatch.setattr(v44, "MAX_DOCX_ENTRIES", 1)
    with pytest.raises(DocumentExtractionError) as exc:
        v44.extract_with_validation_v44("note.docx", data)
    assert exc.value.code == "docx_resource_limit"
    # Corrupt DOCX bytes fail closed through the base extractor.
    with pytest.raises(DocumentExtractionError) as exc2:
        v44.extract_with_validation_v44("note.docx", b"not a zip")
    assert exc2.value.code == "invalid_document"


def test_v44_allow_low_quality_returns_quality_dict():
    val = v44.extract_with_validation_v44("short.txt", b"AB", allow_low_quality=True)
    assert val.quality["profile"] == v44.PROFILE
    assert "quality_score" in val.quality and "quality_grade" in val.quality
    low = v44.extract_quality_v44("AB", "ocr")
    assert low["quality_grade"] == "low"
    assert low["ocr_recommended"] is True
