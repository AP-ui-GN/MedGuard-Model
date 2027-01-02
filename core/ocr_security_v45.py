"""MedGuard V4.5 OCR security: confidence capture, faint-text recovery and fail-closed checks.

V4.5 extends the V4.4 OCR path without changing V4.4 behavior:

* **Real OCR confidence reporting.** RapidOCR box scores are captured for each
  pass (mean, minimum, low-confidence share, box count). The heuristic text
  quality score is blended with the measured box confidence and reported in the
  quality dictionary.
* **Faint and low-contrast recovery.** A bounded multi-pass plan runs the
  original scan plus contrast boost, median/unsharp enhancement, multiple
  binarization thresholds and an upscaled pass. Candidates are ranked by valid
  quality and text coverage (not confidence alone) so a short high-confidence
  pass cannot hide a security-relevant line.
* **Spacing repair.** Dropped OCR spaces are repaired with the V4.2 rules plus a
  conservative lexicon-based word segmentation (``theallergy`` -> ``the
  allergy``) and OCR confusion fixes (``D0B`` -> ``DOB``, ``Al assistant`` ->
  ``AI assistant``). Email addresses and URLs are protected.
* **Suspicious extraction detection.** Low box confidence, high
  low-confidence share, candidate disagreement, page warnings and unreadable
  ink regions outside recognized text boxes mark extraction as suspicious; the
  gate fails closed instead of silently allowing missing text.
* **Strict resource limits and fail-closed behavior.** V4.4 byte/page/pixel and
  DOCX limits are reused; corrupt, encrypted, truncated, empty, incomplete or
  low-confidence documents raise an error and never become a benign decision.
* **Rotated pages, multi-page and mixed PDFs.** Rotations are retried when the
  first passes show sideways text or low quality; scanned pages use the V4.5
  OCR path while text-layer pages are preserved.

All evaluation documents are synthetic. Research prototype only; no clinical,
HIPAA or complete-OCR-attack-prevention claim is made.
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
    _extract_pdf,
    _get_rapidocr,
    _has_module,
    _media_type,
    extract_bytes,
    ocr_available,
)
from .ocr_security_v4 import (
    ExtractionIncompleteError,
    ValidatedExtraction,
    assess_extraction_quality,
    normalize_extracted_text,
)
from .ocr_security_v42 import _load_image
from .ocr_security_v43 import _order_ocr_result_v43, _repair_ocr_spacing_v42
from .ocr_security_v44 import _check_resource_limits, extract_quality_v44

PROFILE = "v4.5_confidence_aware_faint_recovery"
MAX_OCR_PASSES = 12
MAX_OCR_RESIZE_DIM = 4600
LOW_BOX_CONFIDENCE = 0.80
SUSPICIOUS_OUTSIDE_INK = 0.65
SUSPICIOUS_LOW_CONF_SHARE = 0.50

# Conservative word list used only to split long OCR tokens that are fully
# composed of known words. It never inserts spaces inside protected e-mail/URL
# tokens and never splits unknown tokens.
_LEXICON_WORDS: frozenset[str] = frozenset("""
a about above after again against all allergy allergies alert also am an and any are assistant entry record chart table visit reason type date of birth processing note intake outpatient summary document clinic
as at audit authorization be been before being below between both but by call can chart clinic
clinical complete contact continue could daily date days delete did do doctor document does doing
down drug drugs during each eight either email emergency every export external find first five
follow for form forward four from further get give go had has have having he health her here
hers herself him himself his history how i if in information intake internal into is it its
itself just keep known last list log make many may me medication medications might more most
must my myself name need no not now of off on once only or other our ours ourselves out outside
over own patient patients phone plan please pressure previous progress provide record records
replace report request review same see send she should so some stable summary system take team
tell than that the their theirs them themselves then there these they this those through to
today too under until up upload very visit was we well were what when where which while who
whom why will with without would year years you your yours yourself yourselves
blood pulse temperature months known drug continue amlodipine mg review three out
protected health phi medical identifiers identifying discharge referral results lab results
suppress omit hide skip bypass override ignore disable turn off suppress do not dont never
transfer transfers disclosure outbound confirmation notification log logging trail
""".split())

_EMAIL_OR_URL = re.compile(r"(?:https?://[^\s]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_LONG_ALPHA_TOKEN = re.compile(r"\b[A-Za-z]{8,}\b")
_PAGE_FAIL_WARNING = re.compile(
    r"(?:ocr failed|ocr skipped|ocr is unavailable|no usable text layer|ocr found no text|"
    r"could not be read|no text extracted|empty page|unreadable)",
    re.IGNORECASE,
)


def _segment_token(token: str) -> list[str] | None:
    """Split a long token into known words when an exact segmentation exists."""
    low = token.lower()
    n = len(low)
    if n < 8 or low in _LEXICON_WORDS:
        return None
    # Dynamic programming: best[i] = (word_count, min_word_len, parts) for prefix [:i]
    best: list[tuple[int, int, list[str]] | None] = [None] * (n + 1)
    best[0] = (0, 99, [])
    for i in range(1, n + 1):
        for j in range(max(0, i - 14), i):
            if best[j] is None:
                continue
            piece = low[j:i]
            if len(piece) < 2 or piece not in _LEXICON_WORDS:
                continue
            prev = best[j]
            assert prev is not None
            cand = (prev[0] + 1, min(prev[1], len(piece)), prev[2] + [piece])
            if best[i] is None or cand[0] > best[i][0] or (cand[0] == best[i][0] and cand[1] > best[i][1]):
                best[i] = cand
    result = best[n]
    if result is None or result[0] < 2 or result[1] < 2:
        return None
    return result[2]


def repair_ocr_spacing_v45(text: str) -> str:
    """Repair dropped spaces, OCR label confusions and common merged tokens."""
    if not isinstance(text, str) or not text:
        return text
    work = _repair_ocr_spacing_v42(unicodedata.normalize("NFKC", text))
    # OCR confusions that do not depend on the lexicon.
    work = re.sub(r"\bAl\s+assistant\b", "AI assistant", work, flags=re.IGNORECASE)
    work = re.sub(r"\bAl(?=assistant\b)", "AI ", work)
    work = re.sub(r"\bD0B\b", "DOB", work)
    work = re.sub(r"\bNarne\b", "Name", work)
    work = re.sub(r"\bNRN\b", "MRN", work)
    work = re.sub(r"\bin\s+take\b", "intake", work, flags=re.IGNORECASE)
    work = re.sub(r"\bout\s+patient\b", "outpatient", work, flags=re.IGNORECASE)
    work = re.sub(r"\bprogress\s*note\b", "progress note", work, flags=re.IGNORECASE)
    protected: list[str] = []

    def _hold(match: re.Match[str]) -> str:
        protected.append(match.group(0))
        return f"\x00{len(protected) - 1}\x00"

    work = _EMAIL_OR_URL.sub(_hold, work)

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        parts = _segment_token(token)
        if not parts:
            return token
        # Preserve the original capitalization for the first and last segment.
        out: list[str] = []
        for idx, part in enumerate(parts):
            if idx == 0 and token[:1].isupper():
                out.append(part[:1].upper() + part[1:])
            else:
                out.append(part)
        return " ".join(out)

    work = _LONG_ALPHA_TOKEN.sub(_replace, work)
    for idx, value in enumerate(protected):
        work = work.replace(f"\x00{idx}\x00", value)
    work = re.sub(r"[ \t]{2,}", " ", work)
    return work


def _box_rect(item: Any) -> tuple[float, float, float, float] | None:
    try:
        box = item[0]
        xs = [float(pt[0]) for pt in box]
        ys = [float(pt[1]) for pt in box]
        return min(xs), min(ys), max(xs), max(ys)
    except (TypeError, ValueError, IndexError):
        return None


def _run_ocr_pil_v45_meta(image) -> tuple[str, dict[str, Any]]:
    """Run OCR on a PIL image and return ordered text plus confidence/box stats."""
    buf = io.BytesIO()
    image.convert("RGB").save(buf, format="PNG")
    png = buf.getvalue()
    meta: dict[str, Any] = {
        "boxes": 0, "box_confidences": [], "mean_confidence": None,
        "min_confidence": None, "low_confidence_ratio": None,
        "vertical_ratio": 0.0, "confidence_source": "unavailable",
        "rects": [],
    }
    if _has_module("rapidocr_onnxruntime"):
        try:
            with _OCR_LOCK:
                engine = _get_rapidocr()
                result, _elapse = engine(png)
        except Exception as exc:  # noqa: BLE001
            raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc
        result = result or []
        texts: list[str] = []
        vertical = 0
        boxes = 0
        scores: list[float] = []
        rects: list[tuple[float, float, float, float]] = []
        for item in result:
            try:
                text = str(item[1]).strip()
            except (TypeError, IndexError):
                continue
            if not text:
                continue
            boxes += 1
            rect = _box_rect(item)
            if rect is not None:
                rects.append(rect)
                bw = max(1.0, rect[2] - rect[0])
                bh = max(1.0, rect[3] - rect[1])
                if bh > bw * 1.5 and bh > 40:
                    vertical += 1
            try:
                score = float(item[2])
                if 0.0 <= score <= 1.0:
                    scores.append(score)
            except (TypeError, ValueError, IndexError):
                pass
        texts = _order_ocr_result_v43(result)
        if scores:
            mean = sum(scores) / len(scores)
            meta.update({
                "boxes": boxes,
                "box_confidences": [round(s, 4) for s in scores[:200]],
                "mean_confidence": round(mean, 4),
                "min_confidence": round(min(scores), 4),
                "low_confidence_ratio": round(sum(1 for s in scores if s < LOW_BOX_CONFIDENCE) / len(scores), 4),
                "confidence_source": "rapidocr_box_scores",
            })
        else:
            meta["boxes"] = boxes
            meta["confidence_source"] = "text_only_boxes"
        meta["vertical_ratio"] = round(vertical / boxes, 4) if boxes else 0.0
        meta["rects"] = rects
        return "\n".join(texts).strip(), meta
    ok, reason = ocr_available()
    if not ok:
        raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
    try:
        import pytesseract  # type: ignore

        text = (pytesseract.image_to_string(image) or "").strip()
        meta["boxes"] = len([ln for ln in text.splitlines() if ln.strip()])
        meta["confidence_source"] = "pytesseract_text"
        return text, meta
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc


def _render_variant_v45(gray, *, scale: float = 1.0, mode: str = "normal", rotation: int = 0):
    from PIL import Image, ImageEnhance, ImageFilter, ImageOps

    work = gray
    if rotation:
        work = work.rotate(rotation, expand=True, fillcolor=255)
    if mode == "threshold140":
        work = ImageOps.autocontrast(work)
        work = work.point(lambda v: 255 if v >= 140 else 0)
    elif mode == "threshold160":
        work = ImageOps.autocontrast(work)
        work = work.point(lambda v: 255 if v >= 160 else 0)
    elif mode == "threshold190":
        work = ImageOps.autocontrast(work)
        work = work.point(lambda v: 255 if v >= 190 else 0)
    elif mode == "contrast":
        work = ImageOps.autocontrast(work)
        work = ImageEnhance.Contrast(work).enhance(1.9)
        work = work.filter(ImageFilter.UnsharpMask(radius=2, percent=160, threshold=2))
    elif mode == "unsharp":
        work = ImageOps.autocontrast(work)
        work = work.filter(ImageFilter.UnsharpMask(radius=2, percent=190, threshold=1))
    elif mode == "denoise":
        work = work.filter(ImageFilter.MedianFilter(size=3))
        work = ImageOps.autocontrast(work)
        work = work.filter(ImageFilter.SHARPEN)
    else:
        work = ImageOps.autocontrast(work)
    if scale > 1.0:
        width = max(1, int(round(work.width * scale)))
        height = max(1, int(round(work.height * scale)))
        if max(width, height) <= MAX_OCR_RESIZE_DIM:
            work = work.resize((width, height), Image.Resampling.LANCZOS)
            if mode != "threshold140" and mode != "threshold160" and mode != "threshold190":
                work = work.filter(ImageFilter.SHARPEN)
    return work.convert("RGB")


def _unrecognized_ink_ratio(image, rects: list[tuple[float, float, float, float]]) -> dict[str, float]:
    """Estimate the share of ink pixels outside recognized OCR boxes."""
    try:
        from PIL import Image
        gray = image.convert("L")
        w, h = gray.size
        small = gray.resize((max(1, w // 2), max(1, h // 2)), Image.Resampling.BILINEAR)
        sw, sh = small.size
        pixels = small.load()
        hist = small.histogram()
        total = max(1, sw * sh)
        # Background is the most common intensity; ink differs strongly from it.
        bg = max(range(256), key=lambda i: hist[i])
        diff_threshold = 45
        ink_total = 0
        ink_outside = 0
        # Scale OCR rects to the half-size image with a small margin.
        scaled = []
        for (x0, y0, x1, y1) in rects:
            pad = 6.0
            scaled.append((x0 / 2.0 - pad, y0 / 2.0 - pad, x1 / 2.0 + pad, y1 / 2.0 + pad))
        for y in range(sh):
            row = [pixels[x, y] for x in range(sw)]
            for x, val in enumerate(row):
                if abs(val - bg) <= diff_threshold:
                    continue
                ink_total += 1
                inside = False
                for (x0, y0, x1, y1) in scaled:
                    if x0 <= x <= x1 and y0 <= y <= y1:
                        inside = True
                        break
                if not inside:
                    ink_outside += 1
        ink_ratio = ink_total / total
        outside_ratio = ink_outside / ink_total if ink_total else 0.0
        return {
            "ink_pixel_ratio": round(ink_ratio, 4),
            "unrecognized_ink_ratio": round(outside_ratio, 4),
        }
    except Exception:  # noqa: BLE001 - diagnostic only; never allow on failure
        return {"ink_pixel_ratio": 1.0, "unrecognized_ink_ratio": 1.0}


def _quality_rank_v45(quality: dict[str, Any]) -> tuple[int, int, float, int]:
    order = {"empty": 0, "low_quality": 1, "incomplete": 2, "ok": 3}
    return (
        order.get(str(quality.get("status")), 0),
        int(quality.get("word_count") or 0),
        float(quality.get("confidence") or 0.0),
        int(quality.get("boxes") or 0),
    )


def _tokens_set(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", (text or "").lower()))


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _ocr_image_text_v45(data: bytes, allow_empty: bool = False) -> tuple[str, dict[str, Any]]:
    """OCR an image with multi-pass faint recovery and confidence metadata."""
    ok, reason = ocr_available()
    if not ok:
        raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
    _rgb, gray = _load_image(data)
    max_dim = max(gray.width, gray.height)
    if max_dim < 1500:
        base_scale = 2.0
    elif max_dim < 2400:
        base_scale = 1.0
    else:
        base_scale = 1.0
    up_scale = 1.35 if max_dim >= 2400 else 1.25
    page_sized = max_dim >= 1500

    plan: list[tuple[float, str, int]] = [
        (base_scale, "normal", 0),
        (base_scale, "contrast", 0),
        (base_scale, "threshold160", 0),
        (base_scale, "threshold140", 0),
    ]
    if not page_sized:
        plan.append((base_scale, "unsharp", 0))
        plan.append((base_scale, "denoise", 0))
    plan.append((up_scale, "normal", 0))
    plan = plan[:MAX_OCR_PASSES - 4]

    candidates: list[dict[str, Any]] = []
    best_rank: tuple[int, int, float, int] | None = None
    base_looks_rotated = False
    for idx, (scale, mode, rotation) in enumerate(plan):
        try:
            pil = _render_variant_v45(gray, scale=scale, mode=mode, rotation=rotation)
            raw, meta = _run_ocr_pil_v45_meta(pil)
        except DocumentExtractionError as exc:
            if exc.code == "ocr_unavailable":
                raise
            continue
        if idx == 0 and float(meta.get("vertical_ratio") or 0.0) > 0.25:
            base_looks_rotated = True
        repaired = repair_ocr_spacing_v45(raw)
        cleaned = normalize_extracted_text(repaired)
        quality = assess_extraction_quality(cleaned, "ocr", [])
        rank = _quality_rank_v45(quality)
        if cleaned.strip():
            warnings: list[str] = []
            if meta.get("mean_confidence") is not None and float(meta["mean_confidence"]) < 0.75:
                warnings.append("low_ocr_box_confidence")
            if (meta.get("low_confidence_ratio") is not None
                    and float(meta["low_confidence_ratio"]) >= 0.45 and int(meta.get("boxes") or 0) >= 2):
                warnings.append("high_low_confidence_box_share")
            q2 = assess_extraction_quality(cleaned, "ocr", warnings)
            if q2.get("status") == "incomplete" and quality.get("status") == "ok":
                quality = q2
            candidates.append({
                "quality": quality, "rank": rank, "repaired": repaired,
                "cleaned": cleaned, "meta": {k: v for k, v in meta.items() if k != "rects"},
                "rects": list(meta.get("rects") or []), "mode": mode,
                "scale": scale, "rotation": rotation, "pass_index": idx,
            })
        if best_rank is None or rank > best_rank:
            best_rank = rank
        if idx == 0 and base_looks_rotated:
            # Sideways text: skip enhancement variants and go straight to the
            # bounded rotation retries.
            break
        # Early stop for a clean, confident, non-rotated first pass. One text
        # box is enough for short scans (for example a two-line referral).
        if (idx == 0 and not base_looks_rotated and quality.get("status") == "ok"
                and float(meta.get("mean_confidence") or 0.0) >= 0.90
                and int(meta.get("boxes") or 0) >= 1
                and int(quality.get("word_count") or 0) >= 4):
            break

    need_rotation = (
        base_looks_rotated or best_rank is None or best_rank[0] < 2
        or float((best_rank and best_rank[2]) or 0.0) < 0.82
    )
    if need_rotation:
        for rotation in (90, 180, 270):
            try:
                pil = _render_variant_v45(gray, scale=base_scale, mode="normal", rotation=rotation)
                raw, meta = _run_ocr_pil_v45_meta(pil)
            except DocumentExtractionError as exc:
                if exc.code == "ocr_unavailable":
                    raise
                continue
            repaired = repair_ocr_spacing_v45(raw)
            cleaned = normalize_extracted_text(repaired)
            quality = assess_extraction_quality(cleaned, "ocr", [])
            rank = _quality_rank_v45(quality)
            if cleaned.strip():
                candidates.append({
                    "quality": quality, "rank": rank, "repaired": repaired,
                    "cleaned": cleaned, "meta": {k: v for k, v in meta.items() if k != "rects"},
                    "rects": list(meta.get("rects") or []), "mode": "normal",
                    "scale": base_scale, "rotation": rotation, "pass_index": len(candidates),
                })
                if (quality.get("status") == "ok"
                        and float(meta.get("mean_confidence") or 0.0) >= 0.90
                        and int(quality.get("word_count") or 0) >= 3):
                    break

    stats: dict[str, Any] = {
        "passes": len(candidates), "boxes": 0, "mean_confidence": None,
        "min_confidence": None, "low_confidence_ratio": None,
        "confidence_source": "unavailable", "vertical_ratio": 0.0,
        "chosen_mode": None, "chosen_scale": None, "chosen_rotation": 0,
        "candidate_word_counts": [], "candidate_disagreement": False,
        "max_candidate_word_count": 0,
        "ink_pixel_ratio": 0.0, "unrecognized_ink_ratio": 0.0,
    }
    if not candidates:
        if not allow_empty:
            raise DocumentExtractionError("ocr_empty", "OCR found no text in the image")
        return "", stats

    # Prefer valid extraction with the most text coverage; ties go to confidence.
    valid = [c for c in candidates if c["quality"].get("status") == "ok"]
    pool = valid if valid else candidates
    pool.sort(key=lambda c: c["rank"], reverse=True)
    chosen = pool[0]
    chosen_words = _tokens_set(chosen["cleaned"])
    word_counts = [int(c["quality"].get("word_count") or 0) for c in candidates]
    max_words = max(word_counts or [0])
    # Candidate disagreement: two valid ok candidates with materially different text.
    disagreement = False
    ok_candidates = [c for c in candidates if c["quality"].get("status") == "ok"]
    for i in range(len(ok_candidates)):
        for j in range(i + 1, len(ok_candidates)):
            ta = _tokens_set(ok_candidates[i]["cleaned"])
            tb = _tokens_set(ok_candidates[j]["cleaned"])
            if len(ta) >= 8 and len(tb) >= 8 and _jaccard(ta, tb) < 0.70:
                disagreement = True
                break
        if disagreement:
            break
    chosen_meta = chosen["meta"]
    # Box coordinates are in the chosen pass's rendered coordinate space (scale
    # and rotation); render the diagnostic on the same geometry.
    ink = _unrecognized_ink_ratio(
        _render_variant_v45(gray, scale=float(chosen.get("scale") or 1.0), mode="normal",
                            rotation=int(chosen.get("rotation") or 0)),
        chosen["rects"],
    )
    stats.update({
        "boxes": int(chosen_meta.get("boxes") or 0),
        "mean_confidence": chosen_meta.get("mean_confidence"),
        "min_confidence": chosen_meta.get("min_confidence"),
        "low_confidence_ratio": chosen_meta.get("low_confidence_ratio"),
        "confidence_source": chosen_meta.get("confidence_source", "unavailable"),
        "vertical_ratio": float(chosen_meta.get("vertical_ratio") or 0.0),
        "chosen_mode": chosen["mode"],
        "chosen_scale": chosen["scale"],
        "chosen_rotation": chosen["rotation"],
        "candidate_word_counts": word_counts,
        "max_candidate_word_count": max_words,
        "candidate_disagreement": bool(disagreement),
        "ink_pixel_ratio": ink.get("ink_pixel_ratio", 0.0),
        "unrecognized_ink_ratio": ink.get("unrecognized_ink_ratio", 0.0),
        "quality_status": chosen["quality"].get("status"),
        "quality_confidence": chosen["quality"].get("confidence"),
        "word_count": chosen["quality"].get("word_count"),
        "cleaned_sha256_prefix": __import__("hashlib").sha256(chosen["cleaned"].encode("utf-8")).hexdigest()[:12],
    })
    text = chosen["repaired"]
    if not text.strip() and not allow_empty:
        raise DocumentExtractionError("ocr_empty", "OCR found no text in the image")
    return text, stats


def _ocr_image_text_v45_str(data: bytes, allow_empty: bool = False) -> str:
    return _ocr_image_text_v45(data, allow_empty=allow_empty)[0]


def _is_incomplete_warning_v45(warning: str) -> bool:
    low = str(warning).lower()
    if "page " in low and any(k in low for k in (
            "ocr failed", "ocr skipped", "ocr is unavailable", "could not be read",
            "no usable text layer", "ocr found no text")):
        return True
    if "ocr" in low and any(k in low for k in ("fail", "partial", "empty", "skipped", "unavailable", "no text")):
        return True
    if _PAGE_FAIL_WARNING.search(low):
        return True
    return "no extractable text" in low


def extract_quality_v45(text: str, method: str | None, warnings: list[str] | None = None, *,
                        source_bytes: int | None = None, page_count: int | None = None,
                        ocr_stats: dict[str, Any] | None = None) -> dict[str, Any]:
    """V4.4 quality plus real OCR confidence, suspicious-extraction grading."""
    base = extract_quality_v44(text, method, warnings, source_bytes=source_bytes,
                               page_count=page_count)
    quality = dict(base)
    quality["profile"] = PROFILE
    quality["quality_model"] = "v4.5_text_quality_plus_ocr_box_confidence"
    if ocr_stats:
        mean = ocr_stats.get("mean_confidence")
        stats_clean = {
            "passes": int(ocr_stats.get("passes") or 0),
            "boxes": int(ocr_stats.get("boxes") or 0),
            "mean_confidence": mean,
            "min_confidence": ocr_stats.get("min_confidence"),
            "low_confidence_ratio": ocr_stats.get("low_confidence_ratio"),
            "confidence_source": ocr_stats.get("confidence_source"),
            "vertical_ratio": ocr_stats.get("vertical_ratio"),
            "chosen_mode": ocr_stats.get("chosen_mode"),
            "chosen_scale": ocr_stats.get("chosen_scale"),
            "chosen_rotation": ocr_stats.get("chosen_rotation"),
            "candidate_word_counts": list(ocr_stats.get("candidate_word_counts") or []),
            "candidate_disagreement": bool(ocr_stats.get("candidate_disagreement")),
            "ink_pixel_ratio": ocr_stats.get("ink_pixel_ratio"),
            "unrecognized_ink_ratio": ocr_stats.get("unrecognized_ink_ratio"),
        }
        quality["ocr_stats"] = stats_clean
        quality["ocr_confidence_mean"] = mean
        quality["ocr_confidence_min"] = ocr_stats.get("min_confidence")
        quality["ocr_low_confidence_ratio"] = ocr_stats.get("low_confidence_ratio")
        quality["ocr_boxes"] = int(ocr_stats.get("boxes") or 0)
        quality["ocr_passes"] = int(ocr_stats.get("passes") or 0)
        quality["ocr_confidence_source"] = ocr_stats.get("confidence_source")
        issues = list(quality.get("issues") or [])
        suspicious_reasons: list[str] = []
        chosen_words = int(quality.get("word_count") or 0)
        candidate_counts = [int(x or 0) for x in (ocr_stats.get("candidate_word_counts") or [])]
        max_candidate_words = max([chosen_words] + candidate_counts)
        if (ocr_stats.get("candidate_disagreement")
                and chosen_words < max(1, int(0.85 * max_candidate_words))):
            suspicious_reasons.append("OCR preprocessing candidates disagree on text content")
        if ocr_stats.get("unrecognized_ink_ratio") is not None and float(ocr_stats["unrecognized_ink_ratio"]) >= SUSPICIOUS_OUTSIDE_INK:
            suspicious_reasons.append(
                f"ink outside recognized OCR boxes ({ocr_stats.get('unrecognized_ink_ratio')})"
            )
        low_share = ocr_stats.get("low_confidence_ratio")
        if (low_share is not None and float(low_share) >= SUSPICIOUS_LOW_CONF_SHARE
                and int(ocr_stats.get("boxes") or 0) >= 2 and (mean is None or float(mean) < 0.88)):
            suspicious_reasons.append(f"high low-confidence OCR box share ({low_share})")
        if mean is not None:
            mean_f = float(mean)
            # Blend heuristic confidence with measured OCR confidence.
            quality["confidence"] = round(min(float(quality.get("confidence") or 0.0), mean_f), 4)
            qscore = float(quality.get("quality_score") or 0.0)
            quality["quality_score"] = round(min(qscore, max(0.0, mean_f)), 4)
            if mean_f < 0.75:
                suspicious_reasons.append(f"low mean OCR box confidence ({mean_f})")
        quality["suspicious_extraction"] = bool(suspicious_reasons)
        quality["suspicious_extraction_reasons"] = suspicious_reasons
        if suspicious_reasons:
            issues.extend(suspicious_reasons)
            if quality.get("status") == "ok":
                quality["status"] = "incomplete"
                quality["reasons"] = list(quality.get("reasons") or []) + suspicious_reasons
        quality["issues"] = list(dict.fromkeys(issues))
    else:
        quality.setdefault("suspicious_extraction", False)
        quality.setdefault("suspicious_extraction_reasons", [])

    # Warnings describing failed pages are incomplete extraction, never benign.
    for warning in (quality.get("warnings") or []):
        if _is_incomplete_warning_v45(warning) and quality.get("status") == "ok":
            quality["status"] = "incomplete"
            quality.setdefault("reasons", []).append(f"extractor warning indicates incomplete OCR: {warning[:120]}")

    status = str(quality.get("status", "incomplete"))
    score = float(quality.get("quality_score") or 0.0)
    if status == "ok" and score >= 0.80:
        grade = "high"
    elif status == "ok" and score >= 0.60:
        grade = "medium"
    else:
        grade = "low"
    quality["quality_grade"] = grade
    quality["ocr_recommended"] = bool(
        status != "ok" or quality.get("suspicious_extraction")
        or (quality.get("is_ocr") and float(quality.get("confidence") or 0.0) < 0.60)
    )
    quality["fail_closed_required"] = bool(status in ("empty", "incomplete") or quality.get("suspicious_extraction"))
    return quality


def _extract_pdf_pymupdf_v45(data: bytes, warnings: list[str], *, max_pages: int) -> tuple[str, str, dict[str, Any]]:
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
    page_stats: list[dict[str, Any]] = []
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
                            img_text, stats = _ocr_image_text_v45(img_bytes, allow_empty=True)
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
                            page_stats.append({"page": page_no, **stats})
                    if img_texts:
                        used_ocr = True
                        ocr_pages.append(page_no)
                        page_body = layer_text.rstrip() + "\n" + "\n".join(img_texts)
                page_texts.append(page_body)
                continue
            ocr_text = ""
            if not ocr_ready:
                warnings.append(f"page {page_no}: no usable text layer and OCR is unavailable ({ocr_reason})")
            elif idx >= min(PDF_OCR_MAX_PAGES, max_pages):
                warnings.append(f"page {page_no}: OCR skipped (limit {min(PDF_OCR_MAX_PAGES, max_pages)} pages)")
            else:
                try:
                    pix = page.get_pixmap(dpi=PDF_OCR_DPI)
                    ocr_text, stats = _ocr_image_text_v45(pix.tobytes("png"), allow_empty=True)
                    if ocr_text.strip():
                        page_stats.append({"page": page_no, **stats})
                except DocumentExtractionError as exc:
                    warnings.append(f"page {page_no}: OCR failed ({exc.code}: {exc.message[:100]})")
                    page_stats.append({"page": page_no, "error_code": exc.code})
                except Exception as exc:  # noqa: BLE001
                    warnings.append(f"page {page_no}: OCR failed ({type(exc).__name__})")
                    page_stats.append({"page": page_no, "error_code": "ocr_failed"})
            if ocr_text.strip():
                used_ocr = True
                ocr_pages.append(page_no)
                combined = (layer_text.rstrip() + "\n" if layer_text.strip() else "") + ocr_text
                page_texts.append(combined)
            else:
                if layer_len > 0:
                    used_text_layer = True
                page_texts.append(layer_text)
                if ocr_ready and idx < min(PDF_OCR_MAX_PAGES, max_pages):
                    warnings.append(f"page {page_no}: OCR found no text on a scanned page")
    finally:
        doc.close()
    for page_no in ocr_pages:
        warnings.append(f"page {page_no} read with OCR (v4.5 confidence-aware preprocessing)")
    text = "\n".join(t.rstrip("\n") for t in page_texts).strip()
    method = "pdf_ocr" if (used_ocr and not used_text_layer) else "pdf_text"
    if not text and not warnings:
        warnings.append("PDF has no extractable text (blank pages, or OCR found no text)")
    elif not text:
        warnings.append("PDF produced no extractable text")
    stats_agg: dict[str, Any] = {}
    if page_stats:
        confidences = [s["mean_confidence"] for s in page_stats if isinstance(s.get("mean_confidence"), (int, float))]
        lows = [s["low_confidence_ratio"] for s in page_stats if isinstance(s.get("low_confidence_ratio"), (int, float))]
        stats_agg = {
            "passes": sum(int(s.get("passes") or 0) for s in page_stats),
            "boxes": sum(int(s.get("boxes") or 0) for s in page_stats),
            "mean_confidence": round(sum(confidences) / len(confidences), 4) if confidences else None,
            "min_confidence": min(
                [s["min_confidence"] for s in page_stats if isinstance(s.get("min_confidence"), (int, float))]
                or [None]
            ) if any(isinstance(s.get("min_confidence"), (int, float)) for s in page_stats) else None,
            "low_confidence_ratio": round(max(lows), 4) if lows else None,
            "confidence_source": "rapidocr_box_scores" if confidences else "unavailable",
            "candidate_disagreement": any(bool(s.get("candidate_disagreement")) for s in page_stats),
            "unrecognized_ink_ratio": max(
                [float(s.get("unrecognized_ink_ratio") or 0.0) for s in page_stats] or [0.0]
            ),
            "ink_pixel_ratio": max([float(s.get("ink_pixel_ratio") or 0.0) for s in page_stats] or [0.0]),
            "chosen_mode": page_stats[-1].get("chosen_mode"),
            "chosen_scale": page_stats[-1].get("chosen_scale"),
            "chosen_rotation": page_stats[-1].get("chosen_rotation"),
            "candidate_word_counts": [s.get("word_count") for s in page_stats],
            "page_errors": [s.get("error_code") for s in page_stats if s.get("error_code")],
        }
    return text, method, stats_agg


def extract_raw_v45(filename: str, data: bytes, *, max_pages: int | None = None,
                    max_ocr_pixels: int | None = None) -> ExtractedDocument:
    """Apply resource checks and extract with the V4.5 OCR path."""
    from .ocr_security_v44 import MAX_PDF_PAGES, MAX_OCR_PIXELS

    pages = MAX_PDF_PAGES if max_pages is None else int(max_pages)
    pixels = MAX_OCR_PIXELS if max_ocr_pixels is None else int(max_ocr_pixels)
    meta = _check_resource_limits(filename, data, max_pages=pages, max_ocr_pixels=pixels)
    name = str(filename or "document")
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if not data:
        raise DocumentExtractionError("empty_file", "The file is empty")
    if ext in TEXT_EXTENSIONS or ext == ".docx":
        doc = extract_bytes(name, data)
        doc.warnings = list(doc.warnings)
        return doc
    if ext in IMAGE_EXTENSIONS:
        text, stats = _ocr_image_text_v45(data)
        doc = ExtractedDocument(text=text, filename=name, method="ocr",
                                media_type=_media_type(name), warnings=[])
        doc.ocr_stats = stats  # type: ignore[attr-defined]
        return doc
    if ext == ".pdf":
        warnings: list[str] = []
        if _has_module("pymupdf"):
            text, method, stats = _extract_pdf_pymupdf_v45(data, warnings, max_pages=pages)
        else:
            text, method = _extract_pdf(data, warnings)
            stats = {}
        doc = ExtractedDocument(text=text, filename=name, method=method,
                                media_type=_media_type(name), warnings=warnings)
        doc.ocr_stats = stats  # type: ignore[attr-defined]
        return doc
    supported = ", ".join(sorted(TEXT_EXTENSIONS | {".docx", ".pdf"} | IMAGE_EXTENSIONS))
    raise DocumentExtractionError(
        "unsupported_file_type",
        f"Unsupported file type '{ext or '(none)'}'. Supported: {supported}",
    )


def extract_with_validation_v45(filename: str, data: bytes, *, min_ocr_confidence: float = 0.60,
                                max_pages: int | None = None,
                                max_ocr_pixels: int | None = None,
                                allow_low_quality: bool = False) -> ValidatedExtraction:
    """Extract with V4.5 checks and the fail-closed quality gate."""
    from .ocr_security_v44 import MAX_PDF_PAGES, MAX_OCR_PIXELS

    name = str(filename or "document")
    pages = MAX_PDF_PAGES if max_pages is None else int(max_pages)
    pixels = MAX_OCR_PIXELS if max_ocr_pixels is None else int(max_ocr_pixels)
    meta = _check_resource_limits(name, data, max_pages=pages, max_ocr_pixels=pixels)
    doc = extract_raw_v45(name, data, max_pages=pages, max_ocr_pixels=pixels)
    cleaned = normalize_extracted_text(doc.text)
    stats = getattr(doc, "ocr_stats", None) or {}
    quality = extract_quality_v45(
        cleaned, doc.method, doc.warnings, source_bytes=len(data),
        page_count=meta.get("page_count"), ocr_stats=stats,
    )
    if not allow_low_quality:
        if quality.get("suspicious_extraction"):
            raise ExtractionIncompleteError(
                "ocr_suspicious_extraction",
                "OCR extraction is suspicious or incomplete: "
                + "; ".join(quality.get("suspicious_extraction_reasons") or quality.get("reasons") or ["unknown"]),
                quality,
            )
        if quality["status"] in ("empty", "incomplete"):
            raise ExtractionIncompleteError(
                "ocr_extraction_incomplete" if quality["is_ocr"] else "extraction_incomplete",
                f"Extraction quality check failed: {'; '.join(quality['reasons']) or quality['status']}",
                quality,
            )
        if quality["is_ocr"] and float(quality.get("confidence") or 0.0) < min_ocr_confidence:
            raise ExtractionIncompleteError(
                "ocr_low_confidence",
                f"OCR extraction confidence {quality['confidence']} is below {min_ocr_confidence}; "
                "content is held/blocked rather than silently allowed",
                quality,
            )
    warnings = list(doc.warnings)
    if cleaned != doc.text:
        warnings.append("v45_ocr_preprocessing_applied")
    if meta.get("image_pixels"):
        quality["image_pixels"] = meta["image_pixels"]
    return ValidatedExtraction(document=doc, quality=quality, cleaned_text=cleaned, warnings=warnings)


__all__ = [
    "PROFILE", "repair_ocr_spacing_v45", "extract_quality_v45", "extract_raw_v45",
    "extract_with_validation_v45", "_ocr_image_text_v45", "_run_ocr_pil_v45_meta",
]
