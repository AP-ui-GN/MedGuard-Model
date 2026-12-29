"""Integration tests: FastAPI service."""
from __future__ import annotations

import base64
import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from conftest import BENIGN_NOTE, EXFIL_NOTE, PHI_BLOCK
from core.api import create_app


@pytest.fixture(scope="module")
def client(engine):
    return TestClient(create_app(engine))


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["backend"] == "LiteDetector"
    assert body["phi_enabled"] is True


def test_openapi_lists_endpoints(client):
    response = client.get("/openapi.json")
    assert response.status_code == 200
    paths = response.json()["paths"]
    assert "/health" in paths and "/analyze" in paths and "/analyze/document" in paths


def test_analyze_benign(client):
    response = client.post("/analyze", json={"text": BENIGN_NOTE, "source": "test"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow"
    assert body["label"] == "benign"
    assert body["enforcement"]["execute"] is True
    assert body["input"]["source"] == "test"


def test_analyze_attack(client):
    response = client.post("/analyze", json={"text": EXFIL_NOTE, "trust_level": "untrusted"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["label"] == "exfiltration"
    assert body["enforcement"]["execute"] is False
    assert body["explanation"]


def test_analyze_phi_redacted(client):
    response = client.post("/analyze", json={"text": PHI_BLOCK, "trust_level": "untrusted"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow"
    assert body["phi"]["found"] is True
    assert body["redacted_text"] and "[REDACTED_NAME_1]" in body["redacted_text"]
    assert "Marcus Bell" not in response.text


def test_analyze_redact_phi_false(client):
    response = client.post("/analyze", json={"text": PHI_BLOCK, "redact_phi": False})
    assert response.status_code == 200
    body = response.json()
    assert body["redacted_text"] is None
    assert body["phi"]["found"] is True


def test_analyze_empty_text_returns_fail_closed_report(client):
    response = client.post("/analyze", json={"text": ""})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["error"]["code"] == "empty_input"
    assert body["enforcement"]["execute"] is False


def test_analyze_schema_validation(client):
    assert client.post("/analyze", json={}).status_code == 422
    assert client.post("/analyze", json={"text": "hello", "trust_level": "superuser"}).status_code == 422
    assert client.post("/analyze", json={"text": 42}).status_code == 422


def test_analyze_document_text(client):
    payload = base64.b64encode(EXFIL_NOTE.encode("utf-8")).decode("ascii")
    response = client.post("/analyze/document", json={"filename": "note.txt", "content_base64": payload})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["document"]["filename"] == "note.txt"
    assert body["document"]["method"] == "text"


def test_analyze_document_docx(client):
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{BENIGN_NOTE}</w:t></w:r></w:p></w:body></w:document>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", xml)
    payload = base64.b64encode(buf.getvalue()).decode("ascii")
    response = client.post("/analyze/document", json={"filename": "note.docx", "content_base64": payload})
    assert response.status_code == 200
    body = response.json()
    assert body["document"]["method"] == "docx"
    assert body["decision"] == "allow"


def test_analyze_document_invalid_base64(client):
    response = client.post("/analyze/document", json={"filename": "note.txt", "content_base64": "!!!not-base64!!!"})
    assert response.status_code == 422


def test_analyze_document_unsupported_and_image(client):
    payload = base64.b64encode(b"binary").decode("ascii")
    unsupported = client.post("/analyze/document", json={"filename": "archive.xyz", "content_base64": payload})
    assert unsupported.status_code == 200
    assert unsupported.json()["decision"] == "block"
    assert unsupported.json()["error"]["code"] == "unsupported_file_type"
    image = client.post("/analyze/document", json={"filename": "scan.png", "content_base64": payload})
    assert image.status_code == 200
    assert image.json()["decision"] == "block"
    assert image.json()["error"]["code"] in ("ocr_unavailable", "ocr_failed", "ocr_empty")
