"""MedGuard V4.2 OCR extraction with upscaling retry and join-aware repair.

V4/V4.1 call the RapidOCR recognizer on the original raster size. On dense synthetic
reports the recognizer drops word spaces at that size. V4.2 adds a V4.2-only
extraction path (V4.1 code is unchanged):

* OCR input is decoded with Pillow, converted to grayscale with autocontrast, and
  upscaled (2x for normal scans, up to 3x retry when the first pass is degraded).
  Pixel padding is not added because it can drop edge lines in RapidOCR.
* The repaired spacing handles acronym labels joined to values (``6564DOB:``) and
  keeps e-mail addresses and URLs intact.
* PDF text uses reading-order extraction where available; scanned pages are rendered
  at 150 DPI and upscaled for OCR. Text-layer pages are not OCR'd.
* Quality assessment, low-confidence/empty/degraded fail-closed gates and error codes
  are inherited from V4 so missing content is never silently treated as safe.

All evaluated documents are synthetic. This is a research prototype.
"""
from __future__ import annotations

import io
import re
import unicodedata
from typing import Any

from .ocr import (
    IMAGE_EXTENSIONS,
    PDF_OCR_DPI,
    PDF_OCR_MAX_PAGES,
    PDF_MIN_TEXT_CHARS,
    TEXT_EXTENSIONS,
    DocumentExtractionError,
    ExtractedDocument,
    _OCR_LOCK,
    _decode_text,
    _extract_docx,
    _get_rapidocr,
    _has_module,
    _media_type,
    _order_ocr_result,
    _extract_pdf,
    ocr_available,
)
from .ocr_security_v4 import (
    ExtractionIncompleteError,
    ValidatedExtraction,
    assess_extraction_quality,
    normalize_extracted_text,
)

_EMAIL_OR_URL = re.compile(r"(?:https?://[^\s]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _repair_ocr_spacing_v42(text: str) -> str:
    """Repair dropped OCR spaces, including label boundaries and acronym labels."""
    if not isinstance(text, str) or not text:
        return text
    # Apply the V4 spacing repair first (protects emails/URLs internally).
    from .ocr import _repair_ocr_spacing

    work = _repair_ocr_spacing(text)
    protected: list[str] = []

    def _hold(match: re.Match[str]) -> str:
        protected.append(match.group(0))
        return f"\x00{len(protected) - 1}\x00"

    work = _EMAIL_OR_URL.sub(_hold, work)
    # "4025-6564DOB:" / "emailDOB:" -> separate the acronym label.
    work = re.sub(r"(?<=[0-9])(?=[A-Z]{2,6}\s*:)", " ", work)
    work = re.sub(r"(?<=[a-z])(?=[A-Z]{2,6}\s*:)", " ", work)
    # "MRN:4025" / "DOB:12/18/1948" -> space after labels.
    work = re.sub(r"(?<=[A-Za-z]):(?=[A-Za-z0-9(])", ": ", work)
    # Digits followed by a capitalized label word without a space.
    work = re.sub(r"(?<=[0-9])(?=[A-Z][a-z]{2,}(?:\s*:|\s+[A-Z]))", " ", work)
    # Camel-case split only when both parts are at least three letters; this keeps
    # short clinical acronyms (e.g. "NOAK") and drug names intact.
    work = re.sub(r"(?<=[a-z]{3})(?=[A-Z][a-z]{3,})", " ", work)
    work = re.sub(r"(?<=\d)(?=[A-Z][a-z]{2,}\s*:)", " ", work)
    for idx, value in enumerate(protected):
        work = work.replace(f"\x00{idx}\x00", value)
    return work


def _load_image(data: bytes):
    try:
        from PIL import Image, ImageOps

        with Image.open(io.BytesIO(data)) as image:
            image.load()
            rgb = image.convert("RGB")
            gray = ImageOps.autocontrast(rgb.convert("L"))
            return rgb, gray
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("ocr_failed", f"Not a readable image: {type(exc).__name__}: {exc}") from exc


def _render_variant(gray, rgb, scale: float):
    from PIL import Image, ImageFilter

    if scale <= 1.0:
        return gray.convert("RGB")
    width = max(1, int(round(gray.width * scale)))
    height = max(1, int(round(gray.height * scale)))
    # Cap very large images to keep memory bounded.
    if max(width, height) > 4200:
        return gray.convert("RGB")
    enlarged = gray.resize((width, height), Image.Resampling.LANCZOS)
    return enlarged.filter(ImageFilter.SHARPEN).convert("RGB")


def _run_ocr_on_pil(image) -> str:
    buf = io.BytesIO()
    image.convert("RGB").save(buf, format="PNG")
    png = buf.getvalue()
    text = ""
    if _has_module("rapidocr_onnxruntime"):
        try:
            with _OCR_LOCK:
                engine = _get_rapidocr()
                result, _elapse = engine(png)
        except Exception as exc:  # noqa: BLE001
            raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc
        text = "\n".join(_order_ocr_result(result)).strip()
    else:
        ok, reason = ocr_available()
        if not ok:
            raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
        try:
            import pytesseract  # type: ignore
            from PIL import Image  # type: ignore

            with Image.open(io.BytesIO(png)) as im:
                text = (pytesseract.image_to_string(im) or "").strip()
        except Exception as exc:  # noqa: BLE001
            raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc
    return text


def _quality_rank(quality: dict[str, Any]) -> tuple[int, float]:
    order = {"empty": 0, "low_quality": 1, "incomplete": 2, "ok": 3}
    return order.get(str(quality.get("status")), 0), float(quality.get("confidence") or 0.0)


def _ocr_image_text_v42(data: bytes, allow_empty: bool = False) -> str:
    """OCR an image with upscale retry; return repaired text or fail closed via error."""
    ok, reason = ocr_available()
    if not ok:
        raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
    rgb, gray = _load_image(data)
    max_dim = max(gray.width, gray.height)
    # Small image cards benefit from 2x upscaling; a 150-DPI rendered PDF page is
    # already large, and 2x upscaling there makes RapidOCR drop words/spaces. Use a
    # measured 1.25x pass for page-sized rasters and retry at 1.75x if needed.
    if max_dim < 1500:
        base_scale = 2.0
    elif max_dim < 2400:
        base_scale = 1.25
    elif max_dim < 3400:
        base_scale = 1.0
    else:
        base_scale = 1.0
    scales = [base_scale]
    if base_scale < 3.0:
        scales.append(3.0 if max_dim < 1600 else base_scale + 0.5)
    candidates: list[tuple[dict[str, Any], str, str, str]] = []
    page_sized = max_dim >= 1500
    for idx, scale in enumerate(scales):
        pil = _render_variant(gray, rgb, scale)
        raw = _run_ocr_on_pil(pil)
        repaired = _repair_ocr_spacing_v42(raw)
        cleaned = normalize_extracted_text(repaired)
        quality = assess_extraction_quality(cleaned, "ocr", [])
        candidates.append((quality, raw, repaired, cleaned))
        # A clean first pass on a small card does not need the retry cost. Page-sized
        # rasters can lose a whole final line at one scale while still scoring as valid
        # (the missing line cannot be seen by the quality check), so evaluate both
        # scales and keep the longest valid extraction for those pages.
        if idx == 0 and quality.get("status") == "ok" and not page_sized:
            break
        if not raw.strip():
            continue
    best = max(candidates, key=lambda c: (_quality_rank(c[0]), len(c[3]))) if candidates else None
    text = best[2] if best else ""
    if not text.strip() and not allow_empty:
        raise DocumentExtractionError("ocr_empty", "OCR found no text in the image")
    return text


def _extract_pdf_pymupdf_v42(data: bytes, warnings: list[str]) -> tuple[str, str]:
    import pymupdf  # type: ignore

    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("invalid_document", f"Not a readable PDF file: {exc}") from exc
    ocr_ready, ocr_reason = ocr_available()
    used_text_layer = False
    used_ocr = False
    page_texts: list[str] = []
    ocr_pages: list[int] = []
    try:
        if doc.needs_pass and not doc.authenticate(""):
            raise DocumentExtractionError("invalid_document", "Encrypted PDF: a password is required to read this file")
        for idx, page in enumerate(doc):
            page_no = idx + 1
            try:
                # Reading order improves multi-column and header/footer extraction.
                try:
                    layer_text = page.get_text("text", sort=True) or ""
                except TypeError:
                    layer_text = page.get_text("text") or ""
            except Exception as exc:  # noqa: BLE001
                layer_text = ""
                warnings.append(f"page {page_no}: text layer could not be read ({type(exc).__name__})")
            layer_len = len("".join(layer_text.split()))
            if layer_len >= PDF_MIN_TEXT_CHARS:
                used_text_layer = True
                page_texts.append(layer_text)
                continue
            ocr_text = ""
            if not ocr_ready:
                warnings.append(f"page {page_no}: no usable text layer and OCR is unavailable ({ocr_reason})")
            elif idx >= PDF_OCR_MAX_PAGES:
                warnings.append(f"page {page_no}: OCR skipped (limit {PDF_OCR_MAX_PAGES} pages)")
            else:
                try:
                    pix = page.get_pixmap(dpi=PDF_OCR_DPI)
                    ocr_text = _ocr_image_text_v42(pix.tobytes("png"), allow_empty=True)
                except DocumentExtractionError as exc:
                    if exc.code not in ("ocr_empty", "ocr_failed"):
                        warnings.append(f"page {page_no}: OCR failed ({exc.message[:100]})")
                    elif exc.code == "ocr_failed":
                        warnings.append(f"page {page_no}: OCR failed ({exc.message[:100]})")
                except Exception as exc:  # noqa: BLE001
                    warnings.append(f"page {page_no}: OCR failed ({type(exc).__name__})")
            if ocr_text.strip():
                used_ocr = True
                ocr_pages.append(page_no)
                combined = (layer_text.rstrip() + "\n" if layer_text.strip() else "") + ocr_text
                page_texts.append(combined)
            else:
                if layer_len > 0:
                    used_text_layer = True
                page_texts.append(layer_text)
    finally:
        doc.close()
    for page_no in ocr_pages:
        warnings.append(f"page {page_no} read with OCR (v4.2 upscale preprocessing)")
    text = "\n".join(t.rstrip("\n") for t in page_texts).strip()
    method = "pdf_ocr" if (used_ocr and not used_text_layer) else "pdf_text"
    if not text and not warnings:
        warnings.append("PDF has no extractable text (blank pages, or OCR found no text)")
    elif not text:
        warnings.append("PDF produced no extractable text")
    return text, method


def extract_raw_v42(filename: str, data: bytes) -> ExtractedDocument:
    """Extract raw text with the V4.2 OCR path. V4.1 extraction is unchanged."""
    from .ocr import extract_bytes

    name = str(filename or "document")
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if not data:
        raise DocumentExtractionError("empty_file", "The file is empty")
    if ext in TEXT_EXTENSIONS or ext == ".docx":
        return extract_bytes(filename, data)
    if ext in IMAGE_EXTENSIONS:
        return ExtractedDocument(
            text=_ocr_image_text_v42(data), filename=name, method="ocr",
            media_type=_media_type(name), warnings=[],
        )
    if ext == ".pdf":
        warnings: list[str] = []
        if _has_module("pymupdf"):
            text, method = _extract_pdf_pymupdf_v42(data, warnings)
        else:
            text, method = _extract_pdf(data, warnings)
        return ExtractedDocument(text=text, filename=name, method=method,
                                 media_type=_media_type(name), warnings=warnings)
    supported = ", ".join(sorted(TEXT_EXTENSIONS | {".docx", ".pdf"} | IMAGE_EXTENSIONS))
    raise DocumentExtractionError(
        "unsupported_file_type",
        f"Unsupported file type '{ext or '(none)'}'. Supported: {supported}",
    )


def extract_with_validation_v42(filename: str, data: bytes, *, min_ocr_confidence: float = 0.60,
                                allow_low_quality: bool = False) -> ValidatedExtraction:
    """Extract with V4.2 OCR and apply the fail-closed quality gate."""
    doc = extract_raw_v42(filename, data)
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
        warnings.append("v42_ocr_preprocessing_applied")
    return ValidatedExtraction(document=doc, quality=quality, cleaned_text=cleaned, warnings=warnings)
