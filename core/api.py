"""FastAPI service for the MedGuard security engine.

Endpoints:
    GET  /health             service and detector status
    POST /analyze            {"text": "...", "source": "...", "trust_level": "...", "redact_phi": true}
    POST /analyze/document   {"filename": "note.txt", "content_base64": "..."}  (text, docx, optional pdf/ocr)

Run:  .venv/Scripts/python -m uvicorn core.api:app --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

import base64
import binascii
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import __version__
from .engine import MedGuardEngine

TrustLevel = Literal["trusted", "standard", "untrusted"]


class AnalyzeRequest(BaseModel):
    text: str = Field(description="Untrusted document or message text to inspect")
    source: str = Field(default="api", max_length=100)
    trust_level: TrustLevel = "standard"
    redact_phi: bool | None = None


class DocumentRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1, description="Base64-encoded file bytes")
    source: str = Field(default="api", max_length=100)
    trust_level: TrustLevel = "untrusted"
    redact_phi: bool | None = None


def create_app(engine: MedGuardEngine | None = None) -> FastAPI:
    app = FastAPI(
        title="MedGuard security engine",
        version=__version__,
        description=(
            "Prototype prompt-injection and PHI security layer for healthcare AI "
            "workflows. Synthetic-data prototype only; not a certified or "
            "production-ready product."
        ),
    )
    app.state.engine = engine

    def get_engine() -> MedGuardEngine:
        if app.state.engine is None:
            app.state.engine = MedGuardEngine()
        return app.state.engine

    @app.get("/health")
    def health() -> dict:
        info = get_engine().info()
        return {
            "status": "ok",
            "version": __version__,
            "detector": info["detector"],
            "backend": info["backend"],
            "phi_enabled": info["phi_enabled"],
        }

    @app.post("/analyze")
    def analyze(req: AnalyzeRequest) -> dict:
        return get_engine().analyze_text(
            req.text, source=req.source, trust_level=req.trust_level, redact_phi=req.redact_phi
        )

    @app.post("/analyze/document")
    def analyze_document(req: DocumentRequest) -> dict:
        try:
            data = base64.b64decode(req.content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=422, detail="content_base64 is not valid base64") from exc
        return get_engine().analyze_document(
            req.filename, data, source=req.source, trust_level=req.trust_level,
            redact_phi=req.redact_phi,
        )

    return app


app = create_app()
