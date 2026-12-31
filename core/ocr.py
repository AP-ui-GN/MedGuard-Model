"""Document text extraction for MedGuard (text, DOCX, PDF, image OCR).

Supported:
  .txt .md .markdown .csv .tsv .json .jsonl .xml .log  (UTF-8 / UTF-8 BOM / Latin-1)
  .docx                                               (paragraph text from word/document.xml)
  .pdf                                                (PyMuPDF text layer; scanned pages are
                                                       rendered and read with OCR)
  images (.png .jpg .jpeg .tif .tiff .bmp .webp)       (RapidOCR ONNX, or Tesseract fallback)

Optional packages (see requirements-ocr.txt):
  pymupdf              PDF text layer + page rendering for OCR (pypdf is the fallback)
  pypdf                PDF text layer fallback when pymupdf is absent
  pillow               image decoding / validation
  rapidocr-onnxruntime OCR (CPU, ONNX); pytesseract + Tesseract binary is the fallback

When a dependency is missing, extraction raises DocumentExtractionError with an explicit
code (``pdf_unavailable`` or ``ocr_unavailable``). OCR is only used when the OCR stack is
installed and the code path is executed; tests build real PDF and image fixtures.
"""
from __future__ import annotations

import io
import re
import threading
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from importlib.util import find_spec
from pathlib import Path

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".log",
}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}

PDF_OCR_DPI = 150
PDF_OCR_MAX_PAGES = 20
PDF_MIN_TEXT_CHARS = 20  # pages with fewer non-space characters are rendered and OCR'd

_OCR_LOCK = threading.Lock()
_OCR_ENGINE = None


class DocumentExtractionError(Exception):
    """Extraction failed or the format is not supported in this environment."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ExtractedDocument:
    text: str
    filename: str
    method: str  # "text" | "docx" | "pdf_text" | "pdf_ocr" | "ocr"
    media_type: str
    warnings: list[str] = field(default_factory=list)


def _has_module(name: str) -> bool:
    try:
        return find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _media_type(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext in (".txt", ".log"):
        return "text/plain"
    if ext in (".md", ".markdown"):
        return "text/markdown"
    if ext == ".csv":
        return "text/csv"
    if ext == ".tsv":
        return "text/tab-separated-values"
    if ext == ".json":
        return "application/json"
    if ext == ".jsonl":
        return "application/x-ndjson"
    if ext == ".xml":
        return "application/xml"
    if ext == ".docx":
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    if ext == ".pdf":
        return "application/pdf"
    if ext in IMAGE_EXTENSIONS:
        return "image/" + ext.lstrip(".")
    return "application/octet-stream"


# --------------------------------------------------------------------- availability
def pdf_available() -> tuple[bool, str]:
    if _has_module("pymupdf"):
        return True, "ok (PyMuPDF)"
    if _has_module("pypdf"):
        return True, "ok (pypdf; no page rendering/OCR for scanned PDFs)"
    return False, "pymupdf and pypdf are not installed"


def _tesseract_available() -> tuple[bool, str]:
    if not (_has_module("pytesseract") and _has_module("PIL")):
        return False, "pytesseract/Pillow are not installed"
    try:
        import pytesseract  # type: ignore

        pytesseract.get_tesseract_version()
    except Exception as exc:  # noqa: BLE001
        return False, f"Tesseract binary is not available ({type(exc).__name__})"
    return True, "ok"


def ocr_available() -> tuple[bool, str]:
    """Return (available, reason) for image OCR in this environment."""
    if _has_module("rapidocr_onnxruntime") and _has_module("PIL"):
        return True, "ok (RapidOCR ONNX)"
    tesseract_ok, tesseract_reason = _tesseract_available()
    if tesseract_ok:
        return True, "ok (Tesseract)"
    if tesseract_reason == "pytesseract/Pillow are not installed":
        return False, "rapidocr-onnxruntime, pytesseract and Pillow are not installed"
    return False, f"rapidocr-onnxruntime is not installed; {tesseract_reason}"


# --------------------------------------------------------------------------- OCR core
def _get_rapidocr():
    global _OCR_ENGINE
    if _OCR_ENGINE is None:
        from rapidocr_onnxruntime import RapidOCR  # type: ignore

        _OCR_ENGINE = RapidOCR()
    return _OCR_ENGINE


def _order_ocr_result(result) -> list[str]:
    """Sort OCR boxes in reading order (top-to-bottom rows, then left-to-right)."""
    items: list[tuple[float, float, str]] = []
    for item in result or []:
        try:
            box, text = item[0], item[1]
        except (TypeError, IndexError):
            continue
        text = str(text).strip()
        if not text:
            continue
        try:
            ys = [float(pt[1]) for pt in box]
            xs = [float(pt[0]) for pt in box]
            top, left = min(ys), min(xs)
        except (TypeError, ValueError, IndexError):
            top, left = 0.0, 0.0
        items.append((top, left, text))
    if not items:
        return []
    heights = [it[0] for it in items]
    band = max(10.0, (max(heights) - min(heights)) / max(1, len(items)) * 0.6)
    items.sort(key=lambda it: (round(it[0] / band), it[1]))
    return [it[2] for it in items]


def _image_to_png(data: bytes) -> bytes:
    """Validate image bytes with Pillow and normalise to PNG for the OCR engines."""
    try:
        from PIL import Image  # type: ignore

        with Image.open(io.BytesIO(data)) as image:
            image.load()
            rgb = image.convert("RGB")
            buf = io.BytesIO()
            rgb.save(buf, format="PNG")
            return buf.getvalue()
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("ocr_failed", f"Not a readable image: {type(exc).__name__}: {exc}") from exc


_OCR_PROTECT_RE = re.compile(
    r"(?:https?://[^\s]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _repair_ocr_spacing(text: str) -> str:
    """Restore word spacing that the RapidOCR recognizer drops on dense layouts.

    The ONNX recognizer often returns "Patient:InezEllery" or
    "Address:742EvergreenTerrace,Redmond,WA98052" without spaces. This deterministic
    cleanup inserts spaces after colons/commas, between digits and capitalized words,
    at lower-to-upper camel boundaries and before 5-digit ZIP codes after a 2-letter
    state code. E-mail addresses and URLs are protected. It never removes characters.
    """
    if not isinstance(text, str) or not text:
        return text
    protected: list[str] = []
    def _hold(match: re.Match[str]) -> str:
        protected.append(match.group(0))
        return f"\x00{len(protected) - 1}\x00"
    work = _OCR_PROTECT_RE.sub(_hold, text)
    work = re.sub(r"(?<=[A-Za-z]):(?=[A-Za-z0-9(\x00])", ": ", work)
    work = re.sub(r"(?<=[A-Za-z]),(?=[A-Za-z])", ", ", work)
    work = re.sub(r"(?<=[A-Za-z])\((?=\d)", " (", work)
    work = re.sub(r"(?<=\))(?=\d)", " ", work)
    work = re.sub(r"\b([A-Za-z]{2,})(\d{2,})\b", r"\1 \2", work)
    work = re.sub(r"(?<=[0-9])(?=[A-Z][a-z]{2,})", " ", work)
    work = re.sub(r"(?<=[a-z])(?=[A-Z][a-z]{2,})", " ", work)
    for idx, value in enumerate(protected):
        work = work.replace(f"\x00{idx}\x00", value)
    return work


def _ocr_image_text(data: bytes, allow_empty: bool = False) -> str:
    """Run OCR on image bytes and return the text (or '' when allow_empty is True)."""
    ok, reason = ocr_available()
    if not ok:
        raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
    png = _image_to_png(data)
    text = ""
    if _has_module("rapidocr_onnxruntime"):
        try:
            with _OCR_LOCK:
                engine = _get_rapidocr()
                result, _elapse = engine(png)
        except DocumentExtractionError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc
        text = _repair_ocr_spacing("\n".join(_order_ocr_result(result)).strip())
    else:
        try:
            import pytesseract  # type: ignore
            from PIL import Image  # type: ignore

            with Image.open(io.BytesIO(png)) as image:
                text = (pytesseract.image_to_string(image) or "").strip()
        except Exception as exc:  # noqa: BLE001
            raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc
    if not text.strip() and not allow_empty:
        raise DocumentExtractionError("ocr_empty", "OCR found no text in the image")
    return text


# ------------------------------------------------------------------------- PDF support
def _pdf_usable_text_len(text: str) -> int:
    return len("".join((text or "").split()))


def _extract_pdf_pymupdf(data: bytes, warnings: list[str]) -> tuple[str, str]:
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
            raise DocumentExtractionError(
                "invalid_document", "Encrypted PDF: a password is required to read this file"
            )
        for idx, page in enumerate(doc):
            page_no = idx + 1
            try:
                layer_text = page.get_text("text") or ""
            except Exception as exc:  # noqa: BLE001
                layer_text = ""
                warnings.append(f"page {page_no}: text layer could not be read ({type(exc).__name__})")
            layer_len = _pdf_usable_text_len(layer_text)
            if layer_len >= PDF_MIN_TEXT_CHARS:
                used_text_layer = True
                page_texts.append(layer_text)
                continue
            # Little or no text layer: this may be a scanned page. Render and OCR it.
            ocr_text = ""
            if not ocr_ready:
                warnings.append(f"page {page_no}: no usable text layer and OCR is unavailable ({ocr_reason})")
            elif idx >= PDF_OCR_MAX_PAGES:
                warnings.append(f"page {page_no}: OCR skipped (limit {PDF_OCR_MAX_PAGES} pages)")
            else:
                try:
                    pix = page.get_pixmap(dpi=PDF_OCR_DPI)
                    ocr_text = _ocr_image_text(pix.tobytes("png"), allow_empty=True)
                except DocumentExtractionError as exc:
                    if exc.code not in ("ocr_empty", "ocr_failed"):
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
        warnings.append(f"page {page_no} read with OCR")
    text = "\n".join(t.rstrip("\n") for t in page_texts).strip()
    if used_ocr and not used_text_layer:
        method = "pdf_ocr"
    else:
        method = "pdf_text"
    if not text and not warnings:
        warnings.append("PDF has no extractable text (blank pages, or OCR found no text)")
    elif not text:
        warnings.append("PDF produced no extractable text")
    return text, method


def _extract_pdf_pypdf(data: bytes, warnings: list[str]) -> tuple[str, str]:
    from pypdf import PdfReader  # type: ignore

    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            try:
                decrypted = reader.decrypt("")
            except Exception as exc:  # noqa: BLE001
                raise DocumentExtractionError("invalid_document", f"Encrypted PDF could not be opened: {exc}") from exc
            if not decrypted:
                raise DocumentExtractionError(
                    "invalid_document", "Encrypted PDF: a password is required to read this file"
                )
        pages = [page.extract_text() or "" for page in reader.pages]
    except DocumentExtractionError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("invalid_document", f"Not a readable PDF file: {exc}") from exc
    text = "\n".join(pages).strip()
    if not text:
        warnings.append("PDF has no extractable text (it may be a scanned image; pymupdf is needed to OCR PDF pages)")
    return text, "pdf_text"


def _extract_pdf(data: bytes, warnings: list[str]) -> tuple[str, str]:
    ok, reason = pdf_available()
    if not ok:
        raise DocumentExtractionError("pdf_unavailable", f"PDF text extraction is not available: {reason}")
    if _has_module("pymupdf"):
        return _extract_pdf_pymupdf(data, warnings)
    return _extract_pdf_pypdf(data, warnings)


# ---------------------------------------------------------------------- other formats
def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _docx_xml_text(xml_bytes: bytes, ns: str) -> list[str]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []
    paragraphs: list[str] = []
    for para in root.iter(ns + "p"):
        texts = [node.text or "" for node in para.iter(ns + "t")]
        if texts:
            paragraphs.append("".join(texts))
    return paragraphs


def _extract_docx(data: bytes) -> str:
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            if "word/document.xml" not in names:
                raise DocumentExtractionError("invalid_document", "Not a readable .docx file: missing word/document.xml")
            xml_bytes = zf.read("word/document.xml")
            extra_names = sorted(n for n in names
                                 if n.startswith("word/header") and n.endswith(".xml"))
            extra_names += sorted(n for n in names
                                  if n.startswith("word/footer") and n.endswith(".xml"))
            for fixed in ("word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"):
                if fixed in names:
                    extra_names.append(fixed)
            extra_parts: list[tuple[str, bytes]] = []
            for extra in extra_names:
                try:
                    extra_parts.append((extra, zf.read(extra)))
                except (KeyError, OSError, zipfile.BadZipFile):
                    continue
    except DocumentExtractionError:
        raise
    except (zipfile.BadZipFile, KeyError, OSError) as exc:
        raise DocumentExtractionError("invalid_document", f"Not a readable .docx file: {exc}") from exc
    try:
        ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise DocumentExtractionError("invalid_document", f"Malformed .docx XML: {exc}") from exc
    parts: list[str] = []
    main = _docx_xml_text(xml_bytes, ns)
    if main:
        parts.append("\n".join(main))
    for _name, blob in extra_parts:
        lines = _docx_xml_text(blob, ns)
        if lines:
            parts.append("\n".join(lines))
    return "\n".join(parts)


def _extract_image(data: bytes) -> str:
    return _ocr_image_text(data)


def extract_bytes(filename: str, data: bytes) -> ExtractedDocument:
    """Extract text from raw file bytes. Raises DocumentExtractionError on failure."""
    name = Path(filename or "document").name or "document"
    ext = Path(name).suffix.lower()
    if not data:
        raise DocumentExtractionError("empty_file", "The file is empty")
    warnings: list[str] = []
    if ext in TEXT_EXTENSIONS:
        return ExtractedDocument(_decode_text(data), name, "text", _media_type(name), warnings)
    if ext == ".docx":
        return ExtractedDocument(_extract_docx(data), name, "docx", _media_type(name), warnings)
    if ext == ".pdf":
        text, method = _extract_pdf(data, warnings)
        return ExtractedDocument(text, name, method, _media_type(name), warnings)
    if ext in IMAGE_EXTENSIONS:
        return ExtractedDocument(_extract_image(data), name, "ocr", _media_type(name), warnings)
    supported = ", ".join(sorted(TEXT_EXTENSIONS | {".docx", ".pdf"} | IMAGE_EXTENSIONS))
    raise DocumentExtractionError(
        "unsupported_file_type",
        f"Unsupported file type '{ext or '(none)'}'. Supported: {supported}",
    )


def extract_text(path: str | Path) -> ExtractedDocument:
    """Extract text from a file on disk."""
    p = Path(path)
    try:
        data = p.read_bytes()
    except FileNotFoundError as exc:
        raise DocumentExtractionError("file_not_found", f"File not found: {p}") from exc
    except OSError as exc:
        raise DocumentExtractionError("read_error", f"Could not read {p}: {exc}") from exc
    return extract_bytes(p.name, data)
