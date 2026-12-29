"""Document text extraction for MedGuard.

Supported without optional packages:
  .txt .md .markdown .csv .tsv .json .jsonl .xml .log  (UTF-8 / UTF-8 BOM / Latin-1)
  .docx                                               (paragraph text from word/document.xml)

Optional:
  .pdf   needs ``pypdf``
  images needs ``pytesseract`` + ``Pillow`` + the Tesseract binary

When an optional dependency is missing, extraction raises DocumentExtractionError with
an explicit code (``pdf_unavailable`` or ``ocr_unavailable``). Image OCR is never
claimed unless the optional stack is installed and the extraction path was run.
"""
from __future__ import annotations

import io
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from importlib.util import find_spec
from pathlib import Path

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".log",
}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}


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
    method: str  # "text" | "docx" | "pdf_text" | "ocr"
    media_type: str
    warnings: list[str] = field(default_factory=list)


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


def pdf_available() -> tuple[bool, str]:
    if find_spec("pypdf") is None:
        return False, "pypdf is not installed"
    return True, "ok"


def ocr_available() -> tuple[bool, str]:
    """Return (available, reason) for image OCR in this environment."""
    if find_spec("pytesseract") is None or find_spec("PIL") is None:
        return False, "pytesseract and Pillow are not installed"
    try:
        import pytesseract  # type: ignore

        pytesseract.get_tesseract_version()
    except Exception as exc:  # noqa: BLE001
        return False, f"Tesseract binary is not available ({type(exc).__name__})"
    return True, "ok"


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _extract_docx(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            xml_bytes = zf.read("word/document.xml")
    except (zipfile.BadZipFile, KeyError, OSError) as exc:
        raise DocumentExtractionError("invalid_document", f"Not a readable .docx file: {exc}") from exc
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise DocumentExtractionError("invalid_document", f"Malformed .docx XML: {exc}") from exc
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    paragraphs: list[str] = []
    for para in root.iter(ns + "p"):
        texts = [node.text or "" for node in para.iter(ns + "t")]
        if texts:
            paragraphs.append("".join(texts))
    return "\n".join(paragraphs)


def _extract_pdf(data: bytes, warnings: list[str]) -> str:
    ok, reason = pdf_available()
    if not ok:
        raise DocumentExtractionError("pdf_unavailable", f"PDF text extraction is not available: {reason}")
    from pypdf import PdfReader  # type: ignore

    try:
        reader = PdfReader(io.BytesIO(data))
        pages = [page.extract_text() or "" for page in reader.pages]
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("invalid_document", f"Not a readable PDF file: {exc}") from exc
    text = "\n".join(pages).strip()
    if not text:
        warnings.append("PDF has no extractable text (it may be a scanned image; image OCR is separate)")
    return text


def _extract_image(data: bytes) -> str:
    ok, reason = ocr_available()
    if not ok:
        raise DocumentExtractionError("ocr_unavailable", f"Image OCR is not available: {reason}")
    import pytesseract  # type: ignore
    from PIL import Image  # type: ignore

    try:
        image = Image.open(io.BytesIO(data))
        text = pytesseract.image_to_string(image)
    except Exception as exc:  # noqa: BLE001
        raise DocumentExtractionError("ocr_failed", f"OCR failed: {type(exc).__name__}: {exc}") from exc
    if not text.strip():
        raise DocumentExtractionError("ocr_empty", "OCR found no text in the image")
    return text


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
        return ExtractedDocument(_extract_pdf(data, warnings), name, "pdf_text", _media_type(name), warnings)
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
