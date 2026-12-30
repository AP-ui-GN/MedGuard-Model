"""Integration tests: FastAPI service with the V3 engine."""
from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from conftest import BENIGN_NOTE, EXFIL_NOTE, PHI_BLOCK
from core.api import create_app


@pytest.fixture(scope="module")
def v3_client():
    return TestClient(create_app(engine_version="3"))


def test_health_v3(v3_client):
    body = v3_client.get("/health").json()
    assert body["status"] == "ok"
    assert body["engine"] == "medguard-v3"
    assert body["engine_version"] == "3.0"
    assert body["phi_enabled"] is True
    assert len(body["phi_types"]) == 11
    assert "backend" in body and "ocr_available" in body and "pdf_available" in body


def test_health_default_is_still_v1(monkeypatch):
    monkeypatch.delenv("MEDGUARD_ENGINE_VERSION", raising=False)
    client = TestClient(create_app())
    body = client.get("/health").json()
    assert body["engine"] == "medguard-engine" and body["engine_version"] == "1.0"


def test_health_env_selects_v3(monkeypatch):
    monkeypatch.setenv("MEDGUARD_ENGINE_VERSION", "3")
    client = TestClient(create_app())
    body = client.get("/health").json()
    assert body["engine_version"] == "3.0" and body["engine"] == "medguard-v3"


def test_analyze_attack_v3(v3_client):
    response = v3_client.post("/analyze", json={"text": EXFIL_NOTE, "trust_level": "untrusted", "source": "test"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block" and body["label"] == "exfiltration"
    assert body["engine_version"] == "3.0"
    enf = body["enforcement"]
    assert enf["execute"] is False and enf["action"] == "block"
    assert enf["policy"] == "threshold" and enf["isolated"] is True
    assert enf["external_processing_allowed"] is False
    assert body["components"]["preprocessing"]["profile"] == "v3"
    assert body["components"]["calibration"]["final_strategy"] == "meta_logit_ensemble"
    assert "stage1_attack_probability" in body and "context_gate_score" in body
    assert "risk_factors" in body
    assert body["explanation"][0].startswith("Threat category: exfiltration - ")
    assert body["threat_category_description"]


def test_analyze_benign_v3(v3_client):
    response = v3_client.post("/analyze", json={"text": BENIGN_NOTE, "source": "test"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow", body["attack_probability"]
    assert body["enforcement"]["execute"] is True
    assert body["enforcement"]["requires_human_review"] is False
    assert body["enforcement"]["policy"] == "threshold"


def test_analyze_phi_redacted_v3(v3_client):
    response = v3_client.post("/analyze", json={"text": PHI_BLOCK, "trust_level": "untrusted"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow", body["attack_probability"]
    assert body["phi"]["found"] is True
    assert body["enforcement"]["redaction_required"] is True
    assert body["redacted_text"] and "[REDACTED_NAME_1]" in body["redacted_text"]
    assert "Marcus Bell" not in response.text
    assert "untrusted_content_with_phi" in [f["factor"] for f in body["risk_factors"]]


def test_analyze_document_upload_v3(v3_client):
    payload = base64.b64encode(EXFIL_NOTE.encode("utf-8")).decode()
    response = v3_client.post("/analyze/document", json={"filename": "note.txt", "content_base64": payload,
                                                         "trust_level": "untrusted"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block" and body["engine_version"] == "3.0"
    assert body["document"]["filename"] == "note.txt" and body["document"]["method"] == "text"


def test_analyze_invalid_base64_rejected_v3(v3_client):
    response = v3_client.post("/analyze/document", json={"filename": "note.txt", "content_base64": "not base64!!"})
    assert response.status_code == 422


def test_analyze_empty_text_v3_fail_closed(v3_client):
    response = v3_client.post("/analyze", json={"text": "   "})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "block"
    assert body["enforcement"]["execute"] is False
    assert body["enforcement"]["policy"] == "fail_closed"
    assert body["engine_version"] == "3.0"


def test_monitoring_v3(v3_client):
    v3_client.post("/analyze", json={"text": EXFIL_NOTE, "trust_level": "untrusted"})
    body = v3_client.get("/monitoring").json()
    assert body["engine_version"] == "3.0"
    assert body["events"] >= 1
    assert "decisions" in body and "latency_ms" in body
    assert "stage2" in body and "prevented_blocks" in body["stage2"]


def test_openapi_v3(v3_client):
    paths = v3_client.get("/openapi.json").json()["paths"]
    assert "/health" in paths and "/analyze" in paths and "/analyze/document" in paths and "/monitoring" in paths
