"""MedGuard V4.4 OCR extraction: quality estimation, resource limits, fail-closed.

V4.4 extends the V4.3 OCR path without changing V4.3 behavior. Improvements:

* **Quality estimation**: every extraction receives an explicit ``quality_score``
  (0.0-1.0), ``quality_grade`` (high/medium/low), ``issues`` list and
  ``ocr_recommended`` flag in the quality dict, in addition to the V4.3
  status/confidence fields.
* **Resource limits**: input byte limit (20 MB), PDF page limit (default 50),
  OCR image pixel limit (default 25 MP), DOCX archive entry/uncompressed-size
  limits. Oversized inputs fail closed with explicit error codes.
* **PDF page metadata**: ``page_count`` is recorded for PDFs; page text order is
  preserved by the V4.3 extractor (pages join with newline so instructions split
  across page boundaries remain recoverable by the context verifier).
* **Fail-closed behavior preserved**: empty/incomplete/low-confidence OCR raises
  ``ExtractionIncompleteError`` exactly as in V4.3. Missing optional
  dependencies and corrupt files raise ``DocumentExtractionError``.

All evaluated documents are synthetic. Research prototype only; no clinical or
HIPAA claim is made.
"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any

from .ocr import (
    IMAGE_EXTENSIONS,
    TEXT_EXTENSIONS,
    DocumentExtractionError,
    ExtractedDocument,
)
from .ocr_security_v4 import (
    ExtractionIncompleteError,
    ValidatedExtraction,
    assess_extraction_quality,
    normalize_extracted_text,
)
from .ocr_security_v43 import extract_raw_v43

PROFILE = "v4.4_quality_estimation_resource_limits"
MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_PDF_PAGES = 50
MAX_OCR_PIXELS = 25_000_000
MAX_DOCX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_DOCX_ENTRIES = 2000


def _pdf_page_count(data: bytes) -> int | None:
    """Return PDF page count when a PDF reader is available, else None."""
    try:
        import fitz  # type: ignore
        doc = fitz.open(stream=data, filetype="pdf")
        try:
            return int(doc.page_count)
        finally:
            doc.close()
    except Exception:  # noqa: BLE001 - corrupt PDFs are handled by the extractor
        pass
    try:
        from pypdf import PdfReader  # type: ignore
        return len(PdfReader(io.BytesIO(data)).pages)
    except Exception:  # noqa: BLE001
        return None


def _image_pixels(data: bytes) -> tuple[int, int] | None:
    try:
        from PIL import Image  # type: ignore
        with Image.open(io.BytesIO(data)) as img:
            return int(img.width), int(img.height)
    except Exception:  # noqa: BLE001 - corrupt images are handled by the extractor
        return None


def _check_docx_limits(data: bytes) -> None:
    if not zipfile.is_zipfile(io.BytesIO(data)):
        return  # corrupt/non-zip DOCX is reported by the base extractor
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_DOCX_ENTRIES:
                raise DocumentExtractionError(
                    "docx_resource_limit",
                    f"DOCX archive has {len(infos)} entries; limit is {MAX_DOCX_ENTRIES}",
                )
            total = sum(max(0, int(info.file_size)) for info in infos)
            if total > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise DocumentExtractionError(
                    "docx_resource_limit",
                    f"DOCX uncompressed size {total} exceeds limit {MAX_DOCX_UNCOMPRESSED_BYTES}",
                )
            for info in infos:
                if info.filename.startswith("/") or ".." in Path(info.filename).parts:
                    raise DocumentExtractionError(
                        "docx_path_traversal",
                        "DOCX archive contains an unsafe path",
                    )
    except DocumentExtractionError:
        raise
    except zipfile.BadZipFile as exc:
        raise DocumentExtractionError("invalid_document", f"Invalid DOCX archive: {exc}") from exc


def _check_resource_limits(filename: str, data: bytes, *, max_pages: int,
                           max_ocr_pixels: int) -> dict[str, Any]:
    """Enforce V4.4 resource limits before extraction. Fail closed on violation."""
    meta: dict[str, Any] = {"page_count": None, "image_pixels": None}
    if len(data) > MAX_INPUT_BYTES:
        raise DocumentExtractionError(
            "file_too_large",
            f"Input file is {len(data)} bytes; limit is {MAX_INPUT_BYTES} bytes",
        )
    name = str(filename or "document")
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in IMAGE_EXTENSIONS:
        dims = _image_pixels(data)
        if dims is not None:
            meta["image_pixels"] = dims[0] * dims[1]
            if dims[0] * dims[1] > int(max_ocr_pixels):
                raise DocumentExtractionError(
                    "image_too_large",
                    f"Image has {dims[0]}x{dims[1]} pixels; limit is {max_ocr_pixels} pixels",
                )
    elif ext == ".pdf":
        pages = _pdf_page_count(data)
        meta["page_count"] = pages
        if pages is not None and pages > int(max_pages):
            raise DocumentExtractionError(
                "pdf_too_many_pages",
                f"PDF has {pages} pages; limit is {max_pages} pages",
            )
    elif ext == ".docx":
        _check_docx_limits(data)
    elif ext not in TEXT_EXTENSIONS and ext not in {".pdf"}:
        # Unknown types are rejected by the V4.3 extractor with its standard code.
        pass
    return meta


def extract_quality_v44(text: str, method: str | None, warnings: list[str] | None = None, *,
                        source_bytes: int | None = None,
                        page_count: int | None = None) -> dict[str, Any]:
    """Assess extraction quality and add V4.4 quality-estimation fields."""
    base = assess_extraction_quality(text, method, warnings, source_bytes=source_bytes)
    quality = dict(base)
    score = float(quality.get("confidence", 0.0) or 0.0)
    status = str(quality.get("status", "incomplete"))
    # Quality score: base confidence, penalized for non-ok status and warnings.
    if status != "ok":
        score = min(score, 0.55 if status == "low_quality" else 0.35)
    score = round(max(0.0, min(1.0, score - 0.02 * max(0, len(quality.get("warnings") or [])))), 4)
    issues: list[str] = []
    for reason in quality.get("reasons") or []:
        if reason not in issues:
            issues.append(str(reason))
    for warning in quality.get("warnings") or []:
        msg = f"warning: {warning}"
        if msg not in issues:
            issues.append(msg)
    if quality.get("is_ocr"):
        spacing_mean = float(quality.get("ocr_spacing_mean_token_len") or 0.0)
        long_share = float(quality.get("ocr_spacing_long_token_share") or 0.0)
        if spacing_mean >= 8.0 or long_share >= 0.30:
            score = min(score, 0.72)
            issues.append(
                f"OCR token spacing suggests merged words (mean token length {spacing_mean}, "
                f"long-token letter share {long_share})"
            )
    score = round(max(0.0, min(1.0, score)), 4)
    if status == "ok" and score >= 0.80:
        grade = "high"
    elif status == "ok" and score >= 0.60:
        grade = "medium"
    else:
        grade = "low"
    quality.update({
        "quality_score": score,
        "quality_grade": grade,
        "issues": issues,
        "ocr_recommended": bool(status != "ok" or (
            quality.get("is_ocr") and float(quality.get("confidence", 0.0) or 0.0) < 0.60)),
        "profile": PROFILE,
    })
    if page_count is not None:
        quality["page_count"] = int(page_count)
    return quality


def extract_raw_v44(filename: str, data: bytes, *, max_pages: int | None = None,
                    max_ocr_pixels: int | None = None) -> ExtractedDocument:
    """Apply V4.4 resource checks, then use the V4.3 raw extraction path."""
    pages = MAX_PDF_PAGES if max_pages is None else int(max_pages)
    pixels = MAX_OCR_PIXELS if max_ocr_pixels is None else int(max_ocr_pixels)
    _check_resource_limits(filename, data, max_pages=pages, max_ocr_pixels=pixels)
    return extract_raw_v43(filename, data)


def extract_with_validation_v44(filename: str, data: bytes, *, min_ocr_confidence: float = 0.60,
                                max_pages: int | None = None,
                                max_ocr_pixels: int | None = None,
                                allow_low_quality: bool = False) -> ValidatedExtraction:
    """Extract with V4.4 resource limits/quality estimation and the V4.3 fail-closed gate."""
    name = str(filename or "document")
    pages = MAX_PDF_PAGES if max_pages is None else int(max_pages)
    pixels = MAX_OCR_PIXELS if max_ocr_pixels is None else int(max_ocr_pixels)
    meta = _check_resource_limits(name, data, max_pages=pages, max_ocr_pixels=pixels)
    doc = extract_raw_v43(name, data)
    cleaned = normalize_extracted_text(doc.text)
    quality = extract_quality_v44(
        cleaned, doc.method, doc.warnings, source_bytes=len(data),
        page_count=meta.get("page_count"),
    )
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
        warnings.append("v44_ocr_preprocessing_applied")
    if meta.get("image_pixels"):
        quality["image_pixels"] = meta["image_pixels"]
    return ValidatedExtraction(document=doc, quality=quality, cleaned_text=cleaned, warnings=warnings)
