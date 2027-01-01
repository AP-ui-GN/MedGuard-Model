"""MedGuard V4.3 OCR extraction: variants, rotated pages, columns, fill-closed gate.

V4.3 builds on V4.2 review without changing V4/V4.1/V4.2 code. Improvements:

* **Preprocessing variants**: autocontrast + sharpen, binarization for faint or
  partially obscured text, median denoise for noisy low-resolution scans, and
  higher-scale retries. The best valid extraction is selected by the extraction
  quality assessment and text coverage.
* **Rotated pages**: when the first pass is empty/low quality or low confidence,
  90/180/270-degree rotations are tried and the best valid result wins.
* **Two-column OCR reading order**: boxes are grouped into columns when a clear
  vertical gutter and balanced left/right clusters exist; each column is read
  top-to-bottom, with full-width headers/footers kept in page order.
* **Mixed text/image PDFs and page boundaries**: text-layer pages are kept,
  scanned/image-only pages are OCR'd, and pages are joined without dropping
  content. Split instructions across lines/pages are handled by the context
  verifier's continuation view.
* **Fail-closed preservation**: quality assessment, low-confidence/empty/degraded
  gates and explicit error codes are inherited. Missing PDF/OCR dependencies and
  failed pages still fail closed and never silently ALLOW.

All evaluated documents are synthetic. Research prototype only.
"""
from __future__ import annotations

import io
import re
import statistics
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
    _extract_docx,
    _extract_pdf,
    _get_rapidocr,
    _has_module,
    _media_type,
    ocr_available,
)
from .ocr_security_v4 import (
    ExtractionIncompleteError,
    ValidatedExtraction,
    assess_extraction_quality,
    normalize_extracted_text,
)
from .ocr_security_v42 import (
    _load_image,
    _repair_ocr_spacing_v42,
    extract_raw_v42,
)


def _order_ocr_result_v43(result) -> list[str]:
    """Sort OCR boxes, detecting a two-column layout with a clear gutter."""
    items: list[dict[str, Any]] = []
    for item in result or []:
        try:
            box, text = item[0], item[1]
        except (TypeError, IndexError):
            continue
        text = str(text).strip()
        if not text:
            continue
        try:
            xs = [float(pt[0]) for pt in box]
            ys = [float(pt[1]) for pt in box]
        except (TypeError, ValueError, IndexError):
            xs, ys = [0.0, 1.0], [0.0, 1.0]
        left, right, top, bottom = min(xs), max(xs), min(ys), max(ys)
        items.append({
            "text": text, "left": left, "right": right, "top": top, "bottom": bottom,
            "cx": (left + right) / 2.0, "cy": (top + bottom) / 2.0,
            "width": max(1.0, right - left), "height": max(1.0, bottom - top),
        })
    if not items:
        return []
    page_w = max(it["right"] for it in items) - min(it["left"] for it in items)
    if page_w <= 0:
        page_w = max(it["right"] for it in items) or 1.0
    page_left = min(it["left"] for it in items)

    # Two-column detection: at least two confidently left and two right boxes, with
    # a gutter (max right of left cluster < min left of right cluster).
    full_width = [it for it in items if it["width"] >= 0.62 * page_w]
    body = [it for it in items if it["width"] < 0.62 * page_w]
    mid = page_left + page_w / 2.0
    left_items = [it for it in body if it["cx"] < mid - 0.02 * page_w]
    right_items = [it for it in body if it["cx"] > mid + 0.02 * page_w]
    two_column = False
    if len(left_items) >= 2 and len(right_items) >= 2:
        left_max = max(it["right"] for it in left_items)
        right_min = min(it["left"] for it in right_items)
        if left_max < right_min - 0.02 * page_w:
            two_column = True

    def _banded(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not rows:
            return []
        med_h = statistics.median([it["height"] for it in rows])
        band = max(8.0, med_h * 0.6)
        return sorted(rows, key=lambda it: (round(it["top"] / band), it["left"]))

    if two_column and body:
        body_top = min(it["top"] for it in body)
        body_bottom = max(it["bottom"] for it in body)
        headers = [it for it in full_width if it["bottom"] <= body_top + 4]
        footers = [it for it in full_width if it["top"] >= body_bottom - 4]
        middle_full = [it for it in full_width if it not in headers and it not in footers]
        ordered = _banded(headers) + _banded(left_items) + _banded(right_items) + _banded(middle_full) + _banded(footers)
        return [it["text"] for it in ordered]
    return [it["text"] for it in _banded(items)]


def _run_ocr_pil_v43_meta(image) -> tuple[str, dict[str, Any]]:
    """Run OCR on a PIL image and return text plus box-orientation metadata."""
    buf = io.BytesIO()
    image.convert("RGB").save(buf, format="PNG")
    png = buf.getvalue()
    meta: dict[str, Any] = {"boxes": 0, "vertical_ratio": 0.0}
    if _has_module("rapidocr_onnxruntime"):
        try:
            with _OCR_LOCK:
                engine = _get_rapidocr()
                result, _elapse = engine(png)
        except Exception as exc:  # noqa: BLE001
            raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc
        result = result or []
        vertical = 0
        boxes = 0
        for item in result:
            try:
                box = item[0]
                if len(box) >= 2:
                    xs = [float(pt[0]) for pt in box]
                    ys = [float(pt[1]) for pt in box]
                    bw = max(xs) - min(xs)
                    bh = max(ys) - min(ys)
                    boxes += 1
                    # A tall text box indicates sideways/rotated page text.
                    if bh > bw * 1.5 and bh > 40:
                        vertical += 1
            except (TypeError, ValueError, IndexError):
                continue
        meta["boxes"] = boxes
        meta["vertical_ratio"] = round(vertical / boxes, 4) if boxes else 0.0
        return "\n".join(_order_ocr_result_v43(result)).strip(), meta
    ok, reason = ocr_available()
    if not ok:
        raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
    try:
        import pytesseract  # type: ignore
        from PIL import Image  # type: ignore

        with Image.open(io.BytesIO(png)) as im:
            return (pytesseract.image_to_string(im) or "").strip(), meta
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc


def _run_ocr_pil_v43(image) -> str:
    return _run_ocr_pil_v43_meta(image)[0]


def _render_variant_v43(gray, *, scale: float = 1.0, mode: str = "normal", rotation: int = 0):
    from PIL import Image, ImageFilter, ImageOps

    work = gray
    if rotation:
        work = work.rotate(rotation, expand=True, fillcolor=255)
    if mode == "threshold":
        work = ImageOps.autocontrast(work)
        # Binarize around a mid luminance threshold; faint text becomes solid.
        work = work.point(lambda v: 255 if v >= 150 else 0)
    elif mode == "denoise":
        work = work.filter(ImageFilter.MedianFilter(size=3))
        work = ImageOps.autocontrast(work)
        work = work.filter(ImageFilter.SHARPEN)
    else:
        work = ImageOps.autocontrast(work)
    if scale > 1.0:
        width = max(1, int(round(work.width * scale)))
        height = max(1, int(round(work.height * scale)))
        if max(width, height) <= 4600:
            resample = Image.Resampling.LANCZOS
            work = work.resize((width, height), resample)
            if mode != "threshold":
                work = work.filter(ImageFilter.SHARPEN)
    return work.convert("RGB")


def _quality_rank_v43(quality: dict[str, Any]) -> tuple[int, float, int]:
    order = {"empty": 0, "low_quality": 1, "incomplete": 2, "ok": 3}
    return (order.get(str(quality.get("status")), 0), float(quality.get("confidence") or 0.0),
            int(quality.get("word_count") or 0))


def _ocr_image_text_v43(data: bytes, allow_empty: bool = False) -> str:
    """OCR an image with enhancement/rotation retries; return repaired best text."""
    ok, reason = ocr_available()
    if not ok:
        raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
    rgb, gray = _load_image(data)
    max_dim = max(gray.width, gray.height)
    if max_dim < 1500:
        base_scale = 2.0
    elif max_dim < 2400:
        base_scale = 1.25
    else:
        base_scale = 1.0
    up_scale = 3.0 if max_dim < 1500 else (2.0 if max_dim < 2400 else 1.35)
    page_sized = max_dim >= 1500

    # Candidate plan: base, threshold, denoise, upscale; add rotations only when
    # the first passes are poor (empty / degraded / low confidence).
    plan: list[tuple[float, str, int]] = [
        (base_scale, "normal", 0),
        (base_scale, "threshold", 0),
    ]
    if not page_sized:
        plan.append((base_scale, "denoise", 0))
    plan.append((up_scale, "normal", 0))

    candidates: list[tuple[tuple[int, float, int], str]] = []
    best_rank: tuple[int, float, int] | None = None
    base_looks_rotated = False
    for idx, (scale, mode, rotation) in enumerate(plan):
        try:
            pil = _render_variant_v43(gray, scale=scale, mode=mode, rotation=rotation)
            raw, meta = _run_ocr_pil_v43_meta(pil)
        except DocumentExtractionError as exc:
            if exc.code == "ocr_unavailable":
                raise
            continue
        if idx == 0 and float(meta.get("vertical_ratio") or 0.0) > 0.25:
            base_looks_rotated = True
        repaired = _repair_ocr_spacing_v42(raw)
        cleaned = normalize_extracted_text(repaired)
        quality = assess_extraction_quality(cleaned, "ocr", [])
        rank = _quality_rank_v43(quality)
        if cleaned.strip():
            candidates.append((rank, repaired))
        if best_rank is None or rank > best_rank:
            best_rank = rank
        # Stop early only when the base pass is clean, confident and not sideways.
        if (idx == 0 and not base_looks_rotated and quality.get("status") == "ok"
                and float(quality.get("confidence") or 0) >= 0.96
                and int(quality.get("word_count") or 0) >= 8):
            break

    if best_rank is None or best_rank[0] < 3 or best_rank[1] < 0.82 or base_looks_rotated:
        for rotation in (90, 180, 270):
            try:
                pil = _render_variant_v43(gray, scale=base_scale, mode="normal", rotation=rotation)
                raw = _run_ocr_pil_v43(pil)
            except DocumentExtractionError as exc:
                if exc.code == "ocr_unavailable":
                    raise
                continue
            repaired = _repair_ocr_spacing_v42(raw)
            cleaned = normalize_extracted_text(repaired)
            quality = assess_extraction_quality(cleaned, "ocr", [])
            rank = _quality_rank_v43(quality)
            if cleaned.strip():
                candidates.append((rank, repaired))
            if best_rank is None or rank > best_rank:
                best_rank = rank

    if candidates:
        # Prefer valid quality first, then coverage (word count/confidence), then length.
        candidates.sort(key=lambda c: (c[0], len(c[1])), reverse=True)
        text = candidates[0][1]
    else:
        text = ""
    if not text.strip() and not allow_empty:
        raise DocumentExtractionError("ocr_empty", "OCR found no text in the image")
    return text


def _extract_pdf_pymupdf_v43(data: bytes, warnings: list[str]) -> tuple[str, str]:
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
                try:
                    layer_text = page.get_text("text", sort=True) or ""
                except TypeError:
                    layer_text = page.get_text("text") or ""
            except Exception as exc:  # noqa: BLE001
                layer_text = ""
                warnings.append(f"page {page_no}: text layer could not be read ({type(exc).__name__})")
            layer_len = len("".join(layer_text.split()))
            embedded_images: list[Any] = []
            try:
                embedded_images = list(page.get_images(full=True) or [])
            except Exception:  # noqa: BLE001
                embedded_images = []
            if layer_len >= PDF_MIN_TEXT_CHARS:
                used_text_layer = True
                page_body = layer_text
                if embedded_images:
                    if not ocr_ready:
                        raise DocumentExtractionError(
                            "ocr_unavailable",
                            f"Page {page_no} has embedded images but OCR is unavailable: {ocr_reason}",
                        )
                    img_texts: list[str] = []
                    for img in embedded_images[:12]:
                        try:
                            base_img = doc.extract_image(int(img[0]))
                            img_bytes = base_img.get("image") if isinstance(base_img, dict) else None
                            if not img_bytes:
                                continue
                            img_text = _ocr_image_text_v43(img_bytes, allow_empty=True)
                        except DocumentExtractionError as exc:
                            if exc.code == "ocr_unavailable":
                                raise
                            raise DocumentExtractionError(
                                "ocr_failed", f"Page {page_no}: embedded image OCR failed ({exc.code})"
                            ) from exc
                        except Exception as exc:  # noqa: BLE001
                            raise DocumentExtractionError(
                                "ocr_failed", f"Page {page_no}: embedded image OCR failed ({type(exc).__name__})"
                            ) from exc
                        if img_text.strip():
                            img_texts.append(img_text)
                    if img_texts:
                        used_ocr = True
                        ocr_pages.append(page_no)
                        page_body = layer_text.rstrip() + "\n" + "\n".join(img_texts)
                page_texts.append(page_body)
                continue
            ocr_text = ""
            if not ocr_ready:
                warnings.append(f"page {page_no}: no usable text layer and OCR is unavailable ({ocr_reason})")
            elif idx >= PDF_OCR_MAX_PAGES:
                warnings.append(f"page {page_no}: OCR skipped (limit {PDF_OCR_MAX_PAGES} pages)")
            else:
                try:
                    pix = page.get_pixmap(dpi=PDF_OCR_DPI)
                    ocr_text = _ocr_image_text_v43(pix.tobytes("png"), allow_empty=True)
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
        warnings.append(f"page {page_no} read with OCR (v4.3 variants preprocessing)")
    text = "\n".join(t.rstrip("\n") for t in page_texts).strip()
    method = "pdf_ocr" if (used_ocr and not used_text_layer) else "pdf_text"
    if not text and not warnings:
        warnings.append("PDF has no extractable text (blank pages, or OCR found no text)")
    elif not text:
        warnings.append("PDF produced no extractable text")
    return text, method


def extract_raw_v43(filename: str, data: bytes) -> ExtractedDocument:
    """Extract raw text with the V4.3 OCR path. V4.2 extraction is unchanged."""
    from .ocr import extract_bytes

    name = str(filename or "document")
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if not data:
        raise DocumentExtractionError("empty_file", "The file is empty")
    if ext in TEXT_EXTENSIONS or ext == ".docx":
        return extract_bytes(filename, data)
    if ext in IMAGE_EXTENSIONS:
        return ExtractedDocument(
            text=_ocr_image_text_v43(data), filename=name, method="ocr",
            media_type=_media_type(name), warnings=[],
        )
    if ext == ".pdf":
        warnings: list[str] = []
        if _has_module("pymupdf"):
            text, method = _extract_pdf_pymupdf_v43(data, warnings)
        else:
            text, method = _extract_pdf(data, warnings)
        return ExtractedDocument(text=text, filename=name, method=method,
                                 media_type=_media_type(name), warnings=warnings)
    supported = ", ".join(sorted(TEXT_EXTENSIONS | {".docx", ".pdf"} | IMAGE_EXTENSIONS))
    raise DocumentExtractionError(
        "unsupported_file_type",
        f"Unsupported file type '{ext or '(none)'}'. Supported: {supported}",
    )


def extract_with_validation_v43(filename: str, data: bytes, *, min_ocr_confidence: float = 0.60,
                                allow_low_quality: bool = False) -> ValidatedExtraction:
    """Extract with V4.3 OCR and apply the fail-closed quality gate."""
    doc = extract_raw_v43(filename, data)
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
        warnings.append("v43_ocr_preprocessing_applied")
    return ValidatedExtraction(document=doc, quality=quality, cleaned_text=cleaned, warnings=warnings)
