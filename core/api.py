"""FastAPI service for the MedGuard security engine.

Endpoints:
    GET  /health             service and detector status
    POST /analyze            {"text": "...", "source": "...", "trust_level": "...", "redact_phi": true}
    POST /analyze/document   {"filename": "note.txt", "content_base64": "..."}  (text, docx, optional pdf/ocr)

    GET  /monitoring         aggregate log events (decision counts, latency, errors)

Run:  .venv/Scripts/python -m uvicorn core.api:app --host 127.0.0.1 --port 8000
Engine V2: set MEDGUARD_ENGINE_VERSION=2 (or create_app(engine_version="2")).
Engine V3: set MEDGUARD_ENGINE_VERSION=3 (or create_app(engine_version="3")).
Engine V4: set MEDGUARD_ENGINE_VERSION=4 (or create_app(engine_version="4")).
Engine V4.1: set MEDGUARD_ENGINE_VERSION=4.1 (or create_app(engine_version="4.1")).
Engine V4.2 (opt-in): set MEDGUARD_ENGINE_VERSION=4.2 or 4.2-deberta (aliases v4.2,
    v42; create_app(engine_version="4.2")). V1 remains the default.
Engine V4.3 (opt-in): set MEDGUARD_ENGINE_VERSION=4.3 or 4.3-deberta (aliases v4.3,
    v43, v4.3-lite; create_app(engine_version="4.3")). V1 remains the default.
Engine V4.4 (opt-in): set MEDGUARD_ENGINE_VERSION=4.4 or 4.4-deberta (aliases v4.4,
    v44, v4.4-lite; create_app(engine_version="4.4")). V1 remains the default.
Engine V4.5 (opt-in): set MEDGUARD_ENGINE_VERSION=4.5 or 4.5-deberta (aliases v4.5,
    v45, v4.5-lite; create_app(engine_version="4.5")). V1 remains the default.
"""
from __future__ import annotations

import base64
import binascii
import os
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import __version__
from .engine import MedGuardEngine
from .engine_v2 import MedGuardEngineV2
from .engine_v3 import MedGuardEngineV3
from .engine_v4 import MedGuardEngineV4
from .engine_v41 import MedGuardEngineV41
from .engine_v42 import MedGuardEngineV42, V42_CONFIG_PATH
from .engine_v43 import MedGuardEngineV43, V43_CONFIG_PATH
from .engine_v44 import MedGuardEngineV44, V44_CONFIG_PATH
from .engine_v45 import MedGuardEngineV45, V45_CONFIG_PATH

TrustLevel = Literal["trusted", "standard", "untrusted"]


class AnalyzeRequest(BaseModel):
    text: str = Field(description="Untrusted document or message text to inspect")
    source: str = Field(default="api", max_length=100)
    trust_level: TrustLevel = "standard"
    redact_phi: bool | None = None
    requested_action: str | None = Field(default=None, max_length=100, description="V4 only: action the workflow asks for")
    permission_level: str | None = Field(default=None, max_length=50, description="V4 only: caller permission level")
    session_id: str | None = Field(default=None, max_length=128, description="V4.4+ only: opt-in cross-document session id")
    document_id: str | None = Field(default=None, max_length=128, description="V4.5 only: optional document correlation id")


class DocumentRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1, description="Base64-encoded file bytes")
    source: str = Field(default="api", max_length=100)
    trust_level: TrustLevel = "untrusted"
    redact_phi: bool | None = None
    requested_action: str | None = Field(default=None, max_length=100, description="V4 only: action the workflow asks for")
    permission_level: str | None = Field(default=None, max_length=50, description="V4 only: caller permission level")
    session_id: str | None = Field(default=None, max_length=128, description="V4.4+ only: opt-in cross-document session id")
    document_id: str | None = Field(default=None, max_length=128, description="V4.5 only: optional document correlation id")


def _build_engine(engine_version: str | None) -> MedGuardEngine:
    version = str(engine_version or os.environ.get("MEDGUARD_ENGINE_VERSION", "1")).strip().lower()
    if version in ("4.5", "v4.5", "v45", "4.5-lite", "v4.5-lite", "4.5-deberta", "v4.5-deberta"):
        import json
        cfg = json.loads(V45_CONFIG_PATH.read_text(encoding="utf-8")) if V45_CONFIG_PATH.exists() else {}
        backend = "deberta_v4" if ("deberta" in version or str(
            os.environ.get("MEDGUARD_V45_BACKEND", "")).strip().lower() in ("deberta", "deberta_v4")) else "lite_v4"
        cfg.setdefault("detector", {})["backend"] = backend
        return MedGuardEngineV45(config=cfg)
    if version in ("4.4", "v4.4", "v44", "4.4-lite", "v4.4-lite", "4.4-deberta", "v4.4-deberta"):
        import json
        cfg = json.loads(V44_CONFIG_PATH.read_text(encoding="utf-8")) if V44_CONFIG_PATH.exists() else {}
        backend = "deberta_v4" if ("deberta" in version or str(
            os.environ.get("MEDGUARD_V44_BACKEND", "")).strip().lower() in ("deberta", "deberta_v4")) else "lite_v4"
        cfg.setdefault("detector", {})["backend"] = backend
        return MedGuardEngineV44(config=cfg)
    if version in ("4.3", "v4.3", "v43", "4.3-lite", "v4.3-lite", "4.3-deberta", "v4.3-deberta"):
        import json
        cfg = json.loads(V43_CONFIG_PATH.read_text(encoding="utf-8")) if V43_CONFIG_PATH.exists() else {}
        backend = "deberta_v4" if ("deberta" in version or str(
            os.environ.get("MEDGUARD_V43_BACKEND", "")).strip().lower() in ("deberta", "deberta_v4")) else "lite_v4"
        cfg.setdefault("detector", {})["backend"] = backend
        return MedGuardEngineV43(config=cfg)
    if version in ("4.2", "v4.2", "v42", "4.2-lite", "v4.2-lite", "4.2-deberta", "v4.2-deberta"):
        import json
        cfg = json.loads(V42_CONFIG_PATH.read_text(encoding="utf-8")) if V42_CONFIG_PATH.exists() else {}
        backend = "deberta_v4" if ("deberta" in version or str(
            os.environ.get("MEDGUARD_V42_BACKEND", "")).strip().lower() in ("deberta", "deberta_v4")) else "lite_v4"
        cfg.setdefault("detector", {})["backend"] = backend
        return MedGuardEngineV42(config=cfg)
    if version in ("4.1", "v4.1", "v41"):
        return MedGuardEngineV41()
    if version in ("4", "v4", "4.0"):
        return MedGuardEngineV4()
    if version in ("3", "v3", "3.0"):
        return MedGuardEngineV3()
    if version in ("2", "v2", "2.0"):
        return MedGuardEngineV2()
    return MedGuardEngine()


def create_app(engine: MedGuardEngine | None = None, engine_version: str | None = None) -> FastAPI:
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

    if app.state.engine is None and engine_version is not None:
        app.state.engine_version = str(engine_version)

    def get_engine() -> MedGuardEngine:
        if app.state.engine is None:
            app.state.engine = _build_engine(getattr(app.state, "engine_version", None))
        return app.state.engine

    @app.get("/health")
    def health() -> dict:
        info = get_engine().info()
        return {
            "status": "ok",
            "version": __version__,
            "engine": info["engine"],
            "engine_version": info.get("engine_version", "1.0"),
            "detector": info["detector"],
            "backend": info["backend"],
            "policy": info.get("policy"),
            "context_verifier_profile": info.get("context_verifier_profile"),
            "phi_enabled": info["phi_enabled"],
            "phi_types": info.get("phi_types", []),
            "ocr_available": info.get("ocr_available", False),
            "pdf_available": info.get("pdf_available", False),
        }

    @app.get("/monitoring")
    def monitoring() -> dict:
        engine = get_engine()
        stats_fn = getattr(engine, "monitoring_stats", None)
        if callable(stats_fn):
            return stats_fn()
        return {"engine_version": get_engine().info().get("engine_version", "1.0"),
                "events": len(get_engine().events), "monitoring": "basic"}

    def _v4_extra(engine: MedGuardEngine, req: AnalyzeRequest | DocumentRequest) -> dict:
        if not isinstance(engine, MedGuardEngineV4):
            return {}
        extra: dict = {}
        if req.requested_action is not None:
            extra["requested_action"] = req.requested_action
        if req.permission_level is not None:
            extra["permission_level"] = req.permission_level
        if isinstance(engine, MedGuardEngineV44) and getattr(req, "session_id", None) is not None:
            extra["session_id"] = req.session_id
        if isinstance(engine, MedGuardEngineV45) and getattr(req, "document_id", None) is not None:
            extra["document_id"] = req.document_id
        return extra

    @app.post("/analyze")
    def analyze(req: AnalyzeRequest) -> dict:
        engine = get_engine()
        return engine.analyze_text(
            req.text, source=req.source, trust_level=req.trust_level, redact_phi=req.redact_phi,
            **_v4_extra(engine, req),
        )

    @app.post("/analyze/document")
    def analyze_document(req: DocumentRequest) -> dict:
        try:
            data = base64.b64decode(req.content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=422, detail="content_base64 is not valid base64") from exc
        engine = get_engine()
        return engine.analyze_document(
            req.filename, data, source=req.source, trust_level=req.trust_level,
            redact_phi=req.redact_phi, **_v4_extra(engine, req),
        )

    return app


app = create_app()
