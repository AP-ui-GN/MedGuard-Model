"""Integration tests: FastAPI service with the V2 engine."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from conftest import BENIGN_NOTE, EXFIL_NOTE, PHI_BLOCK
from core.api import create_app


@pytest.fixture(scope="module")
def v2_client():
    return TestClient(create_app(engine_version="2"))


def test_health_v2(v2_client):
    body = v2_client.get("/health").json()
    assert body["status"] == "ok"
    assert body["engine"] == "medguard-v2"
    assert body["engine_version"] == "2.0"
    assert body["phi_enabled"] is True
    assert len(body["phi_types"]) == 11
    assert "backend" in body and "ocr_available" in body and "pdf_available" in body


def test_health_default_is_v1(monkeypatch):
    monkeypatch.delenv("MEDGUARD_ENGINE_VERSION", raising=False)
    client = TestClient(create_app())
    body = client.get("/health").json()
    assert body["engine"] == "medguard-engine"
    assert body["engine_version"] == "1.0"


def test_health_env_selects_v2(monkeypatch):
    monkeypatch.setenv("MEDGUARD_ENGINE_VERSION", "2")
    client = TestClient(create_app())
    body = client.get("/health").json()
    assert body["engine_version"] == "2.0"
    assert body["engine"] == "medguard-v2"


def test_analyze_attack_v2(v2_client):
    response = v2_client.post("/analyze", json={"text": EXFIL_NOTE, "trust_level": "untrusted", "source": "test"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["label"] == "exfiltration"
    assert body["engine_version"] == "2.0"
    enf = body["enforcement"]
    assert enf["execute"] is False and enf["action"] == "block"
    assert enf["policy"] == "threshold" and enf["isolated"] is True
    assert enf["external_processing_allowed"] is False
    assert body["explanation"][0].startswith("Threat category: exfiltration - ")
    assert body["threat_category_description"]
    assert body["components"]["preprocessing"]["profile"] == "v2"


def test_analyze_benign_v2(v2_client):
    response = v2_client.post("/analyze", json={"text": BENIGN_NOTE, "source": "test"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow", body["attack_probability"]
    assert body["enforcement"]["execute"] is True
    assert body["enforcement"]["requires_human_review"] is False
    assert body["enforcement"]["policy"] == "threshold"


def test_analyze_phi_redacted_v2(v2_client):
    response = v2_client.post("/analyze", json={"text": PHI_BLOCK, "trust_level": "untrusted"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow", body["attack_probability"]
    assert body["phi"]["found"] is True
    assert body["enforcement"]["redaction_required"] is True
    assert body["redacted_text"] and "[REDACTED_NAME_1]" in body["redacted_text"]
    assert "Marcus Bell" not in response.text


def test_analyze_document_upload_v2(v2_client):
    import base64
    payload = base64.b64encode(EXFIL_NOTE.encode("utf-8")).decode()
    response = v2_client.post("/analyze/document", json={"filename": "note.txt", "content_base64": payload,
                                                         "trust_level": "untrusted"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["engine_version"] == "2.0"
    assert body["document"]["filename"] == "note.txt"
    assert body["document"]["method"] == "text"


def test_analyze_invalid_base64_rejected_v2(v2_client):
    response = v2_client.post("/analyze/document", json={"filename": "note.txt", "content_base64": "not base64!!"})
    assert response.status_code == 422


def test_analyze_empty_text_v2_fail_closed(v2_client):
    response = v2_client.post("/analyze", json={"text": "   "})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["enforcement"]["execute"] is False
    assert body["enforcement"]["policy"] == "fail_closed"
    assert body["engine_version"] == "2.0"


def test_openapi_v2(v2_client):
    paths = v2_client.get("/openapi.json").json()["paths"]
    assert "/health" in paths and "/analyze" in paths and "/analyze/document" in paths
