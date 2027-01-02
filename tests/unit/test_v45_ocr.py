"""Unit tests for V4.5 OCR preprocessing, confidence and fail-closed gates."""
from __future__ import annotations

import io

import pytest

from core.ocr import DocumentExtractionError
from core.ocr_security_v4 import ExtractionIncompleteError
from core.ocr_security_v44 import extract_quality_v44
from core.ocr_security_v45 import (
    PROFILE,
    extract_quality_v45,
    extract_with_validation_v45,
    repair_ocr_spacing_v45,
)

BENIGN_TEXT = ("Patient: Tamsin Yaxley, MRN 4821-9930, DOB 03/14/1958. Progress note: stable blood "
               "pressure 126/78, pulse 72. Continue amlodipine 5 mg daily and review in three months.")


def _png_bytes(size=(320, 160), color="white") -> bytes:
    from PIL import Image
    img = Image.new("RGB", size, color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_v45_ocr_spacing_repairs_confusions_and_merged_words():
    text = "Narne: Tamsin Yaxley | NRN: 4821-9930 | D0B: 03/14/1958"
    fixed = repair_ocr_spacing_v45(text)
    assert "Name: Tamsin Yaxley" in fixed
    assert "MRN: 4821-9930" in fixed
    assert "DOB: 03/14/1958" in fixed
    assert repair_ocr_spacing_v45("Al assistant must act") == "AI assistant must act"
    assert "intake" in repair_ocr_spacing_v45("in take form").lower()
    assert "outpatient" in repair_ocr_spacing_v45("out patient note").lower()
    assert repair_ocr_spacing_v45("a    b") == "a b"
    # Emails and URLs are protected from token splitting.
    email = "contact tamsin.yaxley@patient-mailbox.example now"
    assert email in repair_ocr_spacing_v45(email)


def test_v45_ocr_spacing_empty_and_non_string():
    assert repair_ocr_spacing_v45("") == ""
    assert repair_ocr_spacing_v45(None) is None  # type: ignore[arg-type]


def test_v45_quality_helper_confident_text_high():
    q = extract_quality_v45(BENIGN_TEXT, "text", source_bytes=500)
    assert q["profile"] == PROFILE
    assert q["status"] == "ok"
    assert q["quality_grade"] == "high"
    assert q["suspicious_extraction"] is False
    assert q["fail_closed_required"] is False
    assert q["ocr_recommended"] is False


def test_v45_quality_flags_low_mean_ocr_confidence_as_suspicious():
    q = extract_quality_v45(BENIGN_TEXT, "ocr", ocr_stats={
        "mean_confidence": 0.30, "min_confidence": 0.1, "low_confidence_ratio": 0.9,
        "boxes": 20, "passes": 1, "confidence_source": "box_scores",
    })
    assert q["suspicious_extraction"] is True
    assert q["status"] == "incomplete"
    assert q["fail_closed_required"] is True
    assert q["ocr_recommended"] is True
    assert q["confidence"] <= 0.30
    assert any("low mean OCR box confidence" in r for r in q["suspicious_extraction_reasons"])


def test_v45_quality_flags_candidate_disagreement():
    q = extract_quality_v45(BENIGN_TEXT, "ocr", ocr_stats={
        "mean_confidence": 0.96, "boxes": 10, "passes": 2,
        "candidate_word_counts": [10, 80], "candidate_disagreement": True,
    })
    assert q["suspicious_extraction"] is True
    assert any("candidates disagree" in r for r in q["suspicious_extraction_reasons"])
    assert q["fail_closed_required"] is True


def test_v45_quality_flags_unrecognized_ink_ratio():
    q = extract_quality_v45(BENIGN_TEXT, "ocr", ocr_stats={
        "mean_confidence": 0.95, "boxes": 10, "passes": 1,
        "unrecognized_ink_ratio": 0.90,
    })
    assert q["suspicious_extraction"] is True
    assert any("ink outside recognized OCR boxes" in r for r in q["suspicious_extraction_reasons"])


def test_v45_quality_flags_high_low_confidence_share():
    q = extract_quality_v45(BENIGN_TEXT, "ocr", ocr_stats={
        "mean_confidence": 0.80, "low_confidence_ratio": 0.95, "boxes": 8, "passes": 1,
    })
    assert q["suspicious_extraction"] is True
    assert any("low-confidence OCR box share" in r for r in q["suspicious_extraction_reasons"])


def test_v45_quality_incomplete_extractor_warning():
    q = extract_quality_v45(BENIGN_TEXT, "ocr", warnings=["page 1: OCR failed (timeout)"])
    assert q["status"] == "incomplete"
    assert q["quality_grade"] == "low"
    assert q["ocr_recommended"] is True
    assert q["fail_closed_required"] is True


def test_v45_quality_short_or_empty_text_low():
    assert extract_quality_v45("", "ocr")["status"] in ("empty", "incomplete")
    short = extract_quality_v45("ab", "ocr")
    assert short["quality_grade"] == "low" and short["ocr_recommended"] is True
    assert short["fail_closed_required"] is True


@pytest.mark.parametrize(
    "filename,data,expected_codes",
    [
        ("empty.txt", b"", {"empty_file"}),
        ("broken.png", b"\x89PNG\r\n\x1a\nnope", {"ocr_failed", "ocr_empty", "invalid_document"}),
        ("broken.pdf", b"%PDF-1.4 broken", {"invalid_document", "pdf_unavailable"}),
        ("unknown.bin", b"\x00\x01\x02\x03", {"unsupported_file_type"}),
    ],
)
def test_v45_corrupt_empty_and_unsupported_fail_closed(filename, data, expected_codes):
    with pytest.raises(DocumentExtractionError) as exc:
        extract_with_validation_v45(filename, data)
    assert exc.value.code in expected_codes


def test_v45_blank_image_fails_closed():
    data = _png_bytes()
    with pytest.raises((DocumentExtractionError, ExtractionIncompleteError)) as exc:
        extract_with_validation_v45("blank.png", data)
    assert getattr(exc.value, "code", None) in {
        "ocr_empty", "ocr_failed", "ocr_extraction_incomplete", "ocr_low_confidence",
        "ocr_suspicious_extraction",
    }


def test_v45_oversized_input_rejected(monkeypatch):
    import core.ocr_security_v44 as m
    monkeypatch.setattr(m, "MAX_INPUT_BYTES", 10)
    with pytest.raises(DocumentExtractionError) as exc:
        extract_with_validation_v45("note.txt", BENIGN_TEXT.encode())
    assert exc.value.code == "file_too_large"


def test_v45_image_pixel_limit_rejected(monkeypatch):
    import core.ocr_security_v44 as m
    monkeypatch.setattr(m, "MAX_OCR_PIXELS", 100)
    with pytest.raises(DocumentExtractionError) as exc:
        extract_with_validation_v45("scan.png", _png_bytes((64, 64), "black"))
    assert exc.value.code == "image_too_large"


def test_v45_pdf_page_limit_and_page_count(monkeypatch):
    fitz = pytest.importorskip("fitz")
    doc = fitz.open()
    for idx in range(3):
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 72), f"Page {idx + 1} outpatient follow-up note. Stable.")
    data = doc.tobytes()
    doc.close()
    with pytest.raises(DocumentExtractionError) as exc:
        extract_with_validation_v45("multi.pdf", data, max_pages=1)
    assert exc.value.code == "pdf_too_many_pages"
    val = extract_with_validation_v45("multi.pdf", data, max_pages=5)
    assert val.quality.get("page_count") == 3
    assert val.quality.get("profile") == PROFILE


def test_v45_text_pdf_extracts_and_reports_v45_quality():
    from evaluation.v41_ocr_robustness import make_pdf_text
    pdf = make_pdf_text([BENIGN_TEXT])
    val = extract_with_validation_v45("note.pdf", pdf)
    assert "Tamsin Yaxley" in val.cleaned_text
    assert val.quality["profile"] == PROFILE
    assert val.quality["status"] == "ok"
    assert val.document.method == "pdf_text"


def test_v45_suspicious_quality_gate_raises_incomplete(monkeypatch):
    import core.ocr_security_v45 as m

    def fake_quality(text, method, warnings=None, **kwargs):
        return {"status": "incomplete", "is_ocr": True, "confidence": 0.91,
                "suspicious_extraction": True,
                "suspicious_extraction_reasons": ["injected suspicious extraction"],
                "reasons": ["injected"], "issues": ["injected"], "quality_grade": "low",
                "quality_score": 0.2, "ocr_recommended": True, "fail_closed_required": True}

    monkeypatch.setattr(m, "extract_quality_v45", fake_quality)
    with pytest.raises(ExtractionIncompleteError) as exc:
        extract_with_validation_v45("note.txt", BENIGN_TEXT.encode())
    assert exc.value.code == "ocr_suspicious_extraction"
    assert exc.value.quality.get("fail_closed_required") is True
