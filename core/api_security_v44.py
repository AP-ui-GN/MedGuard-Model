"""MedGuard V4.4 opt-in deployment security layer for the FastAPI service.

This module is a deployment-hardening layer around the existing MedGuard engine.
It does not change the default engine, the default ``core.api.create_app`` behavior,
or previous version behavior.  ``create_secure_app`` exposes /health, /analyze,
/analyze/document, /monitoring and /admin/audit with:

* Bearer token authentication (HMAC-SHA256 signed, expiring) and/or hashed static
  API keys mapped to ``user`` or ``admin`` roles.
* Role-based access control (analysis for user/admin; monitoring/audit for admin;
  /health public).
* Request/upload size limits, JSON content-type checks, sliding-window rate
  limiting, request timeouts, CORS allowlist and security headers.
* Upload validation: filename/path-traversal rejection, extension/magic checks,
  DOCX archive (zip bomb) limits, PDF encryption/page limits and image limits.
* Randomized temporary file helper with cleanup.
* A bounded structured audit logger that never stores raw text, PHI, tokens or
  secrets.

All of this is local engineering hardening.  It is not a claim of production
readiness, HIPAA compliance or clinical validation.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import tempfile
import threading
import time
import unicodedata
import uuid
import zipfile
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .api import AnalyzeRequest, DocumentRequest

USER_ROLE = "user"
ADMIN_ROLE = "admin"
_ROLE_RANK = {USER_ROLE: 1, ADMIN_ROLE: 2}
_ALLOWED_ROLES = frozenset(_ROLE_RANK)
_TOKEN_PREFIX = "mg1"
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_TOKEN_SIG_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_NONCE_RE = re.compile(r"^[0-9a-f]{8,32}$")
_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_TEXT_CONTROL_RE = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")

_UPLOAD_MIME = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}

_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
]

_AUDIT_FIELDS = (
    "request_id", "timestamp", "engine_version", "decision", "threat_category",
    "confidence", "policy_outcome", "authorization_result", "error_code",
    "endpoint", "method", "status_code", "latency_ms", "principal_role",
)

# Conservative redaction for unexpected values in audit string fields.  Audit
# callers only pass categorical fields, but this is a second line of defense.
_AUDIT_REDACT_PATTERNS = [
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b(?:\+?\d[\s().-]?){7,15}\d\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"https?://\S+", re.IGNORECASE),
]


class AuthError(Exception):
    """Authentication or authorization failure with a safe error code."""

    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(message)
        self.status_code = int(status_code)
        self.code = code
        self.message = message


class UploadSecurityError(Exception):
    """Upload validation failure with a safe status/code/message."""

    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(message)
        self.status_code = int(status_code)
        self.code = code
        self.message = message


@dataclass
class SecurityConfig:
    """Deployment security settings for the opt-in secure API."""

    api_keys: dict[str, str] = field(default_factory=dict, repr=False)
    secret_key: str | None = field(default=None, repr=False)
    token_ttl_seconds: int = 3600
    allowed_origins: list[str] = field(default_factory=list)
    max_request_bytes: int = 1_000_000
    max_upload_bytes: int = 5_000_000
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 60.0
    request_timeout_seconds: float = 20.0
    max_audit_events: int = 1000
    audit_retention_seconds: float = 86_400.0
    audit_log_path: str | None = None
    audit_max_file_bytes: int = 5_000_000
    allowed_upload_extensions: tuple[str, ...] = (
        ".txt", ".md", ".pdf", ".png", ".jpg", ".jpeg", ".docx",
    )
    temp_dir: str | None = None
    docx_max_entries: int = 200
    docx_max_uncompressed_bytes: int = 50_000_000
    docx_max_compression_ratio: float = 100.0
    pdf_max_pages: int = 200
    image_max_pixels: int = 40_000_000

    def __post_init__(self) -> None:
        if self.token_ttl_seconds <= 0:
            raise ValueError("token_ttl_seconds must be positive")
        if self.max_request_bytes <= 0 or self.max_upload_bytes <= 0:
            raise ValueError("request and upload limits must be positive")
        if self.rate_limit_requests <= 0 or self.rate_limit_window_seconds <= 0:
            raise ValueError("rate limit settings must be positive")
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")
        if self.max_audit_events <= 0 or self.audit_retention_seconds <= 0:
            raise ValueError("audit retention settings must be positive")
        self.allowed_origins = [str(o).rstrip("/") for o in (self.allowed_origins or []) if str(o).strip()]
        self.allowed_upload_extensions = tuple(
            str(e).lower() if str(e).startswith(".") else "." + str(e).lower()
            for e in (self.allowed_upload_extensions or ())
        )
        if not self.allowed_upload_extensions:
            raise ValueError("allowed_upload_extensions must not be empty")
        keys: dict[str, str] = {}
        for key, role in (self.api_keys or {}).items():
            if not isinstance(key, str) or len(key) < 8:
                raise ValueError("static API keys must be strings of at least 8 characters")
            role_norm = str(role).strip().lower()
            if role_norm not in _ALLOWED_ROLES:
                raise ValueError(f"invalid API key role: {role!r}")
            keys[key] = role_norm
        self.api_keys = keys
        self.secret_key = self.secret_key if (self.secret_key or "").strip() else None
        if self.secret_key is not None and len(self.secret_key) < 16:
            raise ValueError("secret_key must have at least 16 characters")

    @classmethod
    def from_env(cls, prefix: str = "MEDGUARD_") -> "SecurityConfig":
        """Build a configuration from environment variables (safe defaults)."""

        def env(name: str, default: Any = None) -> Any:
            value = os.environ.get(prefix + name)
            return default if value is None or value == "" else value

        raw_keys = env("API_KEYS")
        api_keys: dict[str, str] = {}
        if raw_keys:
            try:
                parsed = json.loads(raw_keys)
                if isinstance(parsed, dict):
                    if "keys" in parsed and isinstance(parsed["keys"], dict):
                        parsed = parsed["keys"]
                    api_keys = {str(k): str(v) for k, v in parsed.items()}
            except (TypeError, ValueError):
                api_keys = {}
        origins = [o.strip() for o in str(env("ALLOWED_ORIGINS", "")).split(",") if o.strip()]
        exts_raw = env("ALLOWED_UPLOAD_EXTENSIONS")
        exts = tuple(e.strip() for e in str(exts_raw).split(",") if e.strip()) if exts_raw else None
        kwargs: dict[str, Any] = {
            "api_keys": api_keys,
            "secret_key": env("API_SECRET"),
            "token_ttl_seconds": int(env("TOKEN_TTL_SECONDS", 3600)),
            "allowed_origins": origins,
            "max_request_bytes": int(env("MAX_REQUEST_BYTES", 1_000_000)),
            "max_upload_bytes": int(env("MAX_UPLOAD_BYTES", 5_000_000)),
            "rate_limit_requests": int(env("RATE_LIMIT_REQUESTS", 60)),
            "rate_limit_window_seconds": float(env("RATE_LIMIT_WINDOW_SECONDS", 60.0)),
            "request_timeout_seconds": float(env("REQUEST_TIMEOUT_SECONDS", 20.0)),
            "max_audit_events": int(env("MAX_AUDIT_EVENTS", 1000)),
            "audit_retention_seconds": float(env("AUDIT_RETENTION_SECONDS", 86_400.0)),
            "audit_log_path": env("AUDIT_LOG_PATH"),
            "audit_max_file_bytes": int(env("AUDIT_MAX_FILE_BYTES", 5_000_000)),
            "temp_dir": env("TEMP_DIR"),
            "docx_max_entries": int(env("DOCX_MAX_ENTRIES", 200)),
            "docx_max_uncompressed_bytes": int(env("DOCX_MAX_UNCOMPRESSED_BYTES", 50_000_000)),
            "docx_max_compression_ratio": float(env("DOCX_MAX_COMPRESSION_RATIO", 100.0)),
            "pdf_max_pages": int(env("PDF_MAX_PAGES", 200)),
            "image_max_pixels": int(env("IMAGE_MAX_PIXELS", 40_000_000)),
        }
        if exts:
            kwargs["allowed_upload_extensions"] = exts
        return cls(**kwargs)


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity; never contains a raw credential."""

    subject: str
    role: str
    auth_kind: str


class TokenAuthenticator:
    """HMAC-signed expiring bearer tokens plus hashed static API keys."""

    def __init__(self, config: SecurityConfig):
        self._config = config
        self._secret = config.secret_key
        self._static: list[tuple[bytes, str]] = []
        for key, role in config.api_keys.items():
            digest = hashlib.sha256(key.encode("utf-8")).digest()
            self._static.append((digest, role))

    @property
    def auth_configured(self) -> bool:
        return bool(self._secret or self._static)

    def issue_token(self, role: str = USER_ROLE, ttl_seconds: int | None = None,
                    now: float | None = None) -> str:
        role_norm = str(role).strip().lower()
        if role_norm not in _ALLOWED_ROLES:
            raise ValueError("role must be 'user' or 'admin'")
        if not self._secret:
            raise RuntimeError("signing secret_key is not configured")
        ttl = int(ttl_seconds if ttl_seconds is not None else self._config.token_ttl_seconds)
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        issued = int(time.time() if now is None else now)
        exp = issued + ttl
        nonce = secrets.token_hex(8)
        payload = f"{_TOKEN_PREFIX}|{role_norm}|{exp}|{nonce}"
        sig = hmac.new(self._secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{_TOKEN_PREFIX}.{role_norm}.{exp}.{nonce}.{sig}"

    def _verify_signed_token(self, token: str, now: float) -> Principal:
        if not self._secret:
            raise AuthError(401, "auth_invalid", "Invalid credentials")
        parts = token.split(".")
        if len(parts) != 5 or parts[0] != _TOKEN_PREFIX:
            raise AuthError(401, "auth_invalid", "Invalid credentials")
        _, role, exp_raw, nonce, sig = parts
        if role not in _ALLOWED_ROLES or not exp_raw.isdigit() or len(exp_raw) > 12:
            raise AuthError(401, "auth_invalid", "Invalid credentials")
        if not _TOKEN_NONCE_RE.match(nonce) or not _TOKEN_SIG_RE.match(sig):
            raise AuthError(401, "auth_invalid", "Invalid credentials")
        exp = int(exp_raw)
        if exp <= int(now):
            raise AuthError(401, "token_expired", "Credentials have expired")
        payload = f"{_TOKEN_PREFIX}|{role}|{exp}|{nonce}"
        expected = hmac.new(self._secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise AuthError(401, "auth_invalid", "Invalid credentials")
        return Principal(subject=f"token:{nonce[:8]}", role=role, auth_kind="signed_token")

    def authenticate(self, authorization: str | None = None, x_api_key: str | None = None,
                     now: float | None = None) -> Principal:
        now_ts = time.time() if now is None else float(now)
        supplied: str | None = None
        if isinstance(x_api_key, str) and x_api_key.strip():
            supplied = x_api_key.strip()
        elif isinstance(authorization, str) and authorization.strip():
            raw = authorization.strip()
            if raw.lower().startswith("bearer "):
                supplied = raw[7:].strip()
            else:
                raise AuthError(401, "auth_scheme_invalid", "Use a Bearer token")
        if not supplied:
            raise AuthError(401, "auth_missing", "Authentication is required")

        if self._static:
            digest = hashlib.sha256(supplied.encode("utf-8")).digest()
            for stored, role in self._static:
                if hmac.compare_digest(stored, digest):
                    subject = f"key:{digest.hex()[:8]}"
                    return Principal(subject=subject, role=role, auth_kind="static_key")
        if supplied.startswith(_TOKEN_PREFIX + "."):
            return self._verify_signed_token(supplied, now_ts)
        raise AuthError(401, "auth_invalid", "Invalid credentials")


class SlidingWindowRateLimiter:
    """Thread-safe per-identity sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float):
        if max_requests <= 0 or window_seconds <= 0:
            raise ValueError("rate limit settings must be positive")
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}
        self._allowed = 0
        self._rejected = 0

    def check(self, key: str, now: float | None = None) -> dict[str, Any]:
        now_ts = time.monotonic() if now is None else float(now)
        cutoff = now_ts - self.window_seconds
        with self._lock:
            q = self._events.get(key)
            if q is None:
                q = deque()
                self._events[key] = q
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                self._rejected += 1
                retry_after = max(0.0, self.window_seconds - (now_ts - q[0]))
                return {
                    "allowed": False,
                    "remaining": 0,
                    "retry_after": round(retry_after, 3),
                    "limit": self.max_requests,
                    "window_seconds": self.window_seconds,
                }
            q.append(now_ts)
            self._allowed += 1
            return {
                "allowed": True,
                "remaining": max(0, self.max_requests - len(q)),
                "retry_after": 0.0,
                "limit": self.max_requests,
                "window_seconds": self.window_seconds,
            }

    def cleanup(self, now: float | None = None) -> int:
        now_ts = time.monotonic() if now is None else float(now)
        cutoff = now_ts - self.window_seconds
        removed = 0
        with self._lock:
            for key in list(self._events):
                q = self._events[key]
                while q and q[0] <= cutoff:
                    q.popleft()
                if not q:
                    del self._events[key]
                    removed += 1
        return removed

    def snapshot(self) -> dict[str, Any]:
        self.cleanup()
        with self._lock:
            return {
                "max_requests": self.max_requests,
                "window_seconds": self.window_seconds,
                "allowed_total": self._allowed,
                "rejected_total": self._rejected,
                "keys_tracked": len(self._events),
            }


class AuditLogger:
    """Bounded structured audit log with redaction; never stores raw content."""

    def __init__(self, config: SecurityConfig):
        self._config = config
        self._events: deque[tuple[float, dict[str, Any]]] = deque(maxlen=config.max_audit_events)
        self._lock = threading.Lock()
        self._path = Path(config.audit_log_path) if config.audit_log_path else None
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _redact_value(value: Any) -> Any:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        text = unicodedata.normalize("NFKC", str(value))
        for pattern in _AUDIT_REDACT_PATTERNS:
            text = pattern.sub("[REDACTED]", text)
        return text[:160]

    def _sanitize(self, event: dict[str, Any]) -> dict[str, Any]:
        clean: dict[str, Any] = {key: None for key in _AUDIT_FIELDS if key != "timestamp"}
        for key in _AUDIT_FIELDS:
            if key not in event:
                continue
            value = event.get(key)
            if key in ("timestamp", "request_id", "engine_version", "decision", "threat_category",
                       "policy_outcome", "authorization_result", "error_code", "endpoint", "method",
                       "principal_role"):
                clean[key] = self._redact_value(value)
            elif key in ("confidence", "latency_ms"):
                try:
                    numeric = float(value) if value is not None else None
                except (TypeError, ValueError):
                    numeric = None
                clean[key] = numeric
            elif key == "status_code":
                try:
                    clean[key] = int(value) if value is not None else None
                except (TypeError, ValueError):
                    clean[key] = None
        return clean

    def _purge_locked(self, now_ts: float) -> None:
        cutoff = now_ts - self._config.audit_retention_seconds
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

    def _write_locked(self, record: dict[str, Any]) -> None:
        if self._path is None:
            return
        try:
            if self._path.exists() and self._path.stat().st_size > self._config.audit_max_file_bytes:
                rotated = self._path.with_name(self._path.name + ".1")
                os.replace(self._path, rotated)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError:
            # Audit file errors must not expose document data or break request handling.
            pass

    def log(self, event: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        now_ts = time.time() if now is None else float(now)
        clean = self._sanitize(event)
        clean.setdefault("timestamp", datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        with self._lock:
            self._purge_locked(now_ts)
            self._events.append((now_ts, clean))
            self._write_locked(clean)
        return dict(clean)

    def snapshot(self, limit: int = 50) -> dict[str, Any]:
        now_ts = time.time()
        with self._lock:
            self._purge_locked(now_ts)
            events = [dict(e) for _, e in self._events]
        recent = events[-max(1, min(int(limit), 500)):]
        decisions: dict[str, int] = {}
        errors: dict[str, int] = {}
        for event in events:
            decision = str(event.get("decision") or "not_evaluated")
            decisions[decision] = decisions.get(decision, 0) + 1
            code = event.get("error_code")
            if code:
                errors[str(code)] = errors.get(str(code), 0) + 1
        return {
            "event_count": len(events),
            "max_events": self._config.max_audit_events,
            "retention_seconds": self._config.audit_retention_seconds,
            "file_logging_enabled": self._path is not None,
            "decision_counts": decisions,
            "error_counts": errors,
            "recent": recent,
        }

    def records(self, limit: int = 200) -> list[dict[str, Any]]:
        now_ts = time.time()
        with self._lock:
            self._purge_locked(now_ts)
            events = [dict(e) for _, e in self._events]
        return events[-max(1, min(int(limit), self._config.max_audit_events)):]


_PHI_RISKY_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,200}$")


def safe_upload_filename(filename: Any, allowed_extensions: Iterable[str]) -> tuple[str, str]:
    """Validate an upload filename and reject path traversal or odd names."""

    if not isinstance(filename, str):
        raise UploadSecurityError(422, "invalid_filename", "Filename must be a string")
    name = filename
    if not name or len(name) > 200:
        raise UploadSecurityError(422, "invalid_filename", "Filename is empty or too long")
    if name != name.strip() or name in (".", ".."):
        raise UploadSecurityError(400, "path_traversal_rejected", "Filename must be a plain file name")
    if any(ord(ch) < 32 for ch in name) or "\x00" in name:
        raise UploadSecurityError(400, "invalid_filename", "Filename contains control characters")
    if "/" in name or "\\" in name or ".." in name or ":" in name:
        raise UploadSecurityError(400, "path_traversal_rejected", "Path components are not allowed in filenames")
    if not _PHI_RISKY_NAME_RE.match(name):
        raise UploadSecurityError(400, "invalid_filename", "Filename contains unsupported characters")
    if name.startswith("."):
        raise UploadSecurityError(400, "invalid_filename", "Hidden files are not accepted")
    ext = Path(name).suffix.lower()
    allowed = {str(e).lower() if str(e).startswith(".") else "." + str(e).lower() for e in allowed_extensions}
    if not ext or ext not in allowed:
        raise UploadSecurityError(415, "unsupported_file_type", "File type is not accepted")
    return name, ext


def _validate_docx(data: bytes, config: SecurityConfig) -> None:
    if not zipfile.is_zipfile(io.BytesIO(data)):
        raise UploadSecurityError(422, "invalid_docx", "File is not a valid DOCX archive")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > config.docx_max_entries:
                raise UploadSecurityError(413, "docx_archive_too_large", "DOCX entry limit exceeded")
            total_uncompressed = 0
            total_compressed = 0
            names = set()
            for info in infos:
                name = info.filename
                if name.startswith("/") or "\\" in name or ".." in name.split("/"):
                    raise UploadSecurityError(422, "invalid_docx", "DOCX contains unsafe entry paths")
                if info.flag_bits & 0x1:
                    raise UploadSecurityError(422, "invalid_docx", "Encrypted DOCX entries are not supported")
                total_uncompressed += int(info.file_size)
                total_compressed += int(max(1, info.compress_size))
                names.add(name)
                if total_uncompressed > config.docx_max_uncompressed_bytes:
                    raise UploadSecurityError(413, "docx_archive_too_large", "DOCX uncompressed size limit exceeded")
            if total_uncompressed / max(1, total_compressed) > config.docx_max_compression_ratio:
                raise UploadSecurityError(413, "docx_compression_ratio_exceeded", "DOCX compression ratio limit exceeded")
            if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                raise UploadSecurityError(422, "invalid_docx", "DOCX is missing required document parts")
    except UploadSecurityError:
        raise
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise UploadSecurityError(422, "invalid_docx", "DOCX could not be validated") from exc


def _validate_image(data: bytes, expected_format: str, config: SecurityConfig) -> None:
    try:
        from PIL import Image
    except Exception as exc:  # optional dependency: fail closed
        raise UploadSecurityError(503, "image_validation_unavailable",
                                  "Image validation is unavailable; upload refused") from exc
    try:
        with Image.open(io.BytesIO(data)) as img:
            if img.format and img.format.upper() not in (expected_format, "JPEG" if expected_format == "JPG" else expected_format):
                raise UploadSecurityError(422, "file_type_mismatch", "Image content does not match its extension")
            width, height = img.size
            if width <= 0 or height <= 0 or width * height > config.image_max_pixels:
                raise UploadSecurityError(413, "image_too_large", "Image dimensions exceed the configured limit")
            img.verify()
    except UploadSecurityError:
        raise
    except Exception as exc:
        raise UploadSecurityError(422, "invalid_image", "Image could not be validated") from exc


def validate_upload_bytes(filename: str, data: bytes, config: SecurityConfig) -> dict[str, Any]:
    """Validate an uploaded document without modifying application state."""

    safe_name, ext = safe_upload_filename(filename, config.allowed_upload_extensions)
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise UploadSecurityError(422, "empty_file", "Uploaded file is empty")
    raw = bytes(data)
    size = len(raw)
    if size > config.max_upload_bytes:
        raise UploadSecurityError(413, "upload_too_large", "Uploaded file exceeds the size limit")
    if ext in (".txt", ".md"):
        if _TEXT_CONTROL_RE.search(raw):
            raise UploadSecurityError(422, "invalid_text_file", "Text upload contains binary data")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UploadSecurityError(422, "invalid_text_encoding", "Text upload must be valid UTF-8") from exc
    elif ext == ".pdf":
        if not raw.startswith(b"%PDF-"):
            raise UploadSecurityError(422, "invalid_pdf", "File is not a valid PDF")
        if b"/Encrypt" in raw:
            raise UploadSecurityError(422, "encrypted_pdf", "Encrypted PDFs are not accepted")
        try:
            import fitz  # type: ignore
        except Exception:
            fitz = None
        if fitz is not None:
            try:
                with fitz.open(stream=raw, filetype="pdf") as doc:
                    if getattr(doc, "needs_pass", False) or getattr(doc, "is_encrypted", False):
                        raise UploadSecurityError(422, "encrypted_pdf", "Encrypted PDFs are not accepted")
                    if doc.page_count <= 0:
                        raise UploadSecurityError(422, "invalid_pdf", "PDF has no pages")
                    if doc.page_count > config.pdf_max_pages:
                        raise UploadSecurityError(413, "pdf_too_many_pages", "PDF page limit exceeded")
            except UploadSecurityError:
                raise
            except Exception as exc:
                raise UploadSecurityError(422, "invalid_pdf", "PDF could not be validated") from exc
    elif ext == ".png":
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            raise UploadSecurityError(422, "file_type_mismatch", "File content is not a PNG image")
        _validate_image(raw, "PNG", config)
    elif ext in (".jpg", ".jpeg"):
        if not raw.startswith(b"\xff\xd8\xff"):
            raise UploadSecurityError(422, "file_type_mismatch", "File content is not a JPEG image")
        _validate_image(raw, "JPG", config)
    elif ext == ".docx":
        _validate_docx(raw, config)
    return {
        "filename": safe_name,
        "extension": ext,
        "size_bytes": size,
        "media_type": _UPLOAD_MIME.get(ext, "application/octet-stream"),
    }


@contextmanager
def secure_temp_upload(filename: str, data: bytes, config: SecurityConfig) -> Iterator[Path]:
    """Write validated bytes to a randomized private temp file and always clean up."""

    validate_upload_bytes(filename, data, config)
    _, ext = safe_upload_filename(filename, config.allowed_upload_extensions)
    base = Path(config.temp_dir) if config.temp_dir else Path(tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    fd, raw_path = tempfile.mkstemp(prefix="mg_upload_", suffix=ext, dir=str(base))
    path = Path(raw_path)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(bytes(data))
        yield path
    finally:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _error_payload(code: str, message: str, request_id: str | None) -> dict[str, Any]:
    safe_code = code if _ERROR_CODE_RE.match(code or "") else "request_failed"
    return {"error": {"code": safe_code, "message": message, "request_id": request_id}}


def _inject_headers(headers: list[tuple[bytes, bytes]], request_id: str,
                    origin_allowed: str | None, rate_info: dict[str, Any] | None = None,
                    extra: list[tuple[bytes, bytes]] | None = None) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    seen = {k.lower() for k, _ in headers}
    out.extend(headers)
    def add(key: bytes, value: bytes) -> None:
        if key not in seen:
            seen.add(key)
            out.append((key, value))
    for key, value in _SECURITY_HEADERS:
        add(key, value)
    add(b"x-request-id", request_id.encode("ascii", "ignore"))
    if origin_allowed:
        add(b"access-control-allow-origin", origin_allowed.encode("latin1"))
        add(b"vary", b"Origin")
        add(b"access-control-expose-headers", b"X-Request-ID, X-RateLimit-Limit, X-RateLimit-Remaining")
    if rate_info:
        add(b"x-ratelimit-limit", str(rate_info.get("limit", "")).encode())
        add(b"x-ratelimit-remaining", str(rate_info.get("remaining", "")).encode())
    for key, value in (extra or []):
        out = [(k, v) for k, v in out if k.lower() != key.lower()]
        out.append((key, value))
    return out


class _SecurityASGIMiddleware:
    """Request ID, CORS, size/content-type checks, rate limit and headers."""

    def __init__(self, app: ASGIApp, config: SecurityConfig, audit: AuditLogger,
                 limiter: SlidingWindowRateLimiter,
                 authenticator: TokenAuthenticator | None = None):
        self.app = app
        self.config = config
        self.audit = audit
        self.limiter = limiter
        self.authenticator = authenticator

    async def _send_json(self, send: Send, status: int, payload: dict[str, Any],
                         request_id: str, origin_allowed: str | None,
                         rate_info: dict[str, Any] | None = None,
                         extra: list[tuple[bytes, bytes]] | None = None) -> None:
        body = b"" if status == 204 else json.dumps(payload).encode("utf-8")
        header_pairs = [(b"content-length", str(len(body)).encode())]
        if status != 204:
            header_pairs.insert(0, (b"content-type", b"application/json"))
        headers = _inject_headers(header_pairs, request_id, origin_allowed, rate_info, extra)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        raw_headers = scope.get("headers") or []
        headers: dict[bytes, bytes] = {k.lower(): v for k, v in raw_headers}
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_rid = (headers.get(b"x-request-id") or b"").decode("latin1", "ignore").strip()
        request_id = raw_rid if _REQUEST_ID_RE.match(raw_rid) else uuid.uuid4().hex
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        origin = (headers.get(b"origin") or b"").decode("latin1", "ignore").strip()
        origin_allowed = origin if origin and origin in self.config.allowed_origins else None
        client = scope.get("client") or ("unknown", 0)
        client_host = str(client[0]) if client else "unknown"

        async def audit_early(code: str, status: int, auth_result: str = "not_evaluated") -> None:
            self.audit.log({
                "request_id": request_id, "engine_version": "4.4", "decision": "block",
                "endpoint": path, "method": method, "status_code": status,
                "authorization_result": auth_result, "error_code": code,
                "latency_ms": round((time.perf_counter() - start) * 1000.0, 2),
                "threat_category": "not_evaluated",
            })

        if method == "OPTIONS":
            if origin and origin_allowed is None:
                await audit_early("forbidden_origin", 403)
                await self._send_json(send, 403, _error_payload("forbidden_origin", "Origin is not allowed", request_id),
                                      request_id, None)
                return
            extra = [
                (b"access-control-allow-methods", b"GET, POST, OPTIONS"),
                (b"access-control-allow-headers", b"Authorization, Content-Type, X-API-Key, X-Request-ID"),
                (b"access-control-max-age", b"600"),
            ]
            await self._send_json(send, 204, {}, request_id, origin_allowed, extra=extra)
            return

        if method in ("POST", "PUT", "PATCH"):
            content_type = (headers.get(b"content-type") or b"").decode("latin1", "ignore").strip().lower()
            if not content_type.startswith("application/json"):
                await audit_early("unsupported_media_type", 415)
                await self._send_json(send, 415, _error_payload("unsupported_media_type", "Content-Type must be application/json", request_id),
                                      request_id, origin_allowed)
                return

        content_length = headers.get(b"content-length")
        if content_length:
            try:
                if int(content_length) > self.config.max_request_bytes:
                    await audit_early("request_too_large", 413)
                    await self._send_json(send, 413, _error_payload("request_too_large", "Request body exceeds the size limit", request_id),
                                          request_id, origin_allowed)
                    return
            except ValueError:
                pass

        rate_info: dict[str, Any] | None = None
        if path != "/health":
            # Rate-limit by verified principal (stable static-key digest or signed-token
            # subject), never by raw client-controlled headers. Invalid or missing
            # credentials share the client IP bucket so rotating garbage headers cannot
            # mint unlimited buckets.
            principal: Principal | None = None
            if self.authenticator is not None:
                auth_header = headers.get(b"authorization")
                key_header = headers.get(b"x-api-key")
                try:
                    principal = self.authenticator.authenticate(
                        authorization=auth_header.decode("latin1", "ignore") if auth_header else None,
                        x_api_key=key_header.decode("latin1", "ignore") if key_header else None,
                    )
                except AuthError:
                    principal = None
            if principal is not None:
                key = (f"principal:{principal.auth_kind}:{principal.role}:"
                       f"{principal.subject}")
            else:
                key = f"ip:{client_host}"
            rate_info = self.limiter.check(key)
            if not rate_info["allowed"]:
                await audit_early("rate_limit_exceeded", 429)
                retry = str(max(1, math.ceil(float(rate_info.get("retry_after", 0.0)))))
                await self._send_json(
                    send, 429, _error_payload("rate_limit_exceeded", "Rate limit exceeded", request_id),
                    request_id, origin_allowed, rate_info, [(b"retry-after", retry.encode())],
                )
                return

        body = bytearray()
        if method in ("POST", "PUT", "PATCH"):
            while True:
                message = await receive()
                if message.get("type") == "http.disconnect":
                    return
                if message.get("type") != "http.request":
                    continue
                chunk = message.get("body") or b""
                body.extend(chunk)
                if len(body) > self.config.max_request_bytes:
                    await audit_early("request_too_large", 413)
                    await self._send_json(send, 413, _error_payload("request_too_large", "Request body exceeds the size limit", request_id),
                                          request_id, origin_allowed, rate_info)
                    return
                if not message.get("more_body", False):
                    break

        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return {"type": "http.disconnect"}

        response_started = False

        async def send_wrapper(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
                headers_out = _inject_headers(list(message.get("headers") or []), request_id,
                                              origin_allowed, rate_info)
                message = dict(message)
                message["headers"] = headers_out
            await send(message)

        try:
            await self.app(scope, replay_receive, send_wrapper)
        except Exception:  # noqa: BLE001 - never leak stack traces or internals
            self.audit.log({
                "request_id": request_id, "engine_version": "4.4", "decision": "block",
                "endpoint": path, "method": method, "status_code": 500,
                "error_code": "unhandled_exception",
                "latency_ms": round((time.perf_counter() - start) * 1000.0, 2),
            })
            if not response_started:
                await self._send_json(send, 500, _error_payload("internal_error", "Request failed without exposing internal details", request_id),
                                      request_id, origin_allowed, rate_info)


def _get_engine_builder() -> Callable[[str], Any]:
    from .api import _build_engine
    return _build_engine


def _safe_report_audit(report: Any, request_id: str, endpoint: str, method: str,
                       status_code: int, latency_ms: float, principal: Principal,
                       engine_version_hint: str) -> dict[str, Any]:
    rep = report if isinstance(report, dict) else {}
    decision = rep.get("decision") if isinstance(rep.get("decision"), str) else "unknown"
    label = rep.get("label")
    tc = rep.get("threat_classification")
    if isinstance(tc, dict) and not label:
        label = tc.get("primary_label")
    if not label:
        label = rep.get("threat_type") or rep.get("attack_type") or ("benign" if decision == "allow" else "unknown")
    confidence = rep.get("attack_probability")
    if confidence is None:
        confidence = rep.get("score")
    if confidence is None:
        confidence = rep.get("risk_score")
    policy = rep.get("policy")
    enforcement = rep.get("enforcement")
    policy_outcome = None
    if isinstance(enforcement, dict):
        policy_outcome = enforcement.get("action") or enforcement.get("decision")
    if policy_outcome is None and isinstance(policy, dict):
        policy_outcome = policy.get("decision") or policy.get("policy")
    if policy_outcome is None:
        policy_outcome = decision
    authorization_result = "authenticated"
    if isinstance(policy, dict) and isinstance(policy.get("permission_assessment"), dict):
        pa = policy["permission_assessment"]
        if pa.get("permission_violation") is True:
            authorization_result = "permission_violation"
        elif pa.get("within_permission") is True:
            authorization_result = "within_permission"
        else:
            authorization_result = "permission_not_verified"
    elif decision != "allow":
        authorization_result = "not_allowed"
    info = rep.get("engine_version")
    return {
        "request_id": request_id,
        "engine_version": info or engine_version_hint,
        "decision": decision,
        "threat_category": str(label)[:80],
        "confidence": confidence if isinstance(confidence, (int, float)) else None,
        "policy_outcome": str(policy_outcome)[:80] if policy_outcome is not None else None,
        "authorization_result": authorization_result,
        "error_code": None,
        "endpoint": endpoint,
        "method": method,
        "status_code": status_code,
        "latency_ms": round(latency_ms, 2),
        "principal_role": principal.role,
    }


def create_secure_app(engine: Any = None, engine_version: str = "4.4",
                      config: SecurityConfig | None = None,
                      guard: Callable[[Principal, str, Any], bool] | None = None) -> FastAPI:
    """Create an opt-in secured MedGuard API app.

    The plain ``core.api.create_app`` behavior is unchanged.  Deployments opt in
    by using this factory and supplying credentials through ``SecurityConfig`` or
    ``MEDGUARD_*`` environment variables.  If no credentials are configured,
    protected endpoints fail closed with 401.
    """

    cfg = config or SecurityConfig.from_env()
    audit = AuditLogger(cfg)
    limiter = SlidingWindowRateLimiter(cfg.rate_limit_requests, cfg.rate_limit_window_seconds)
    authenticator = TokenAuthenticator(cfg)

    app = FastAPI(
        title="MedGuard secure API (V4.4 opt-in)",
        version=__version__,
        description=(
            "Opt-in deployment security layer for MedGuard. Local engineering "
            "hardening only; synthetic-data research prototype, not production-ready "
            "and not a HIPAA or clinical validation claim."
        ),
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.engine = engine
    app.state.engine_version = str(engine_version)
    app.state.security_config = cfg
    app.state.audit = audit
    app.state.rate_limiter = limiter
    app.state.authenticator = authenticator
    app.state.security_guard = guard

    def request_id_of(request: Request) -> str:
        rid = getattr(request.state, "request_id", None)
        return str(rid) if rid else uuid.uuid4().hex

    def get_engine() -> Any:
        if app.state.engine is None:
            try:
                app.state.engine = _get_engine_builder()(str(app.state.engine_version))
            except Exception as exc:  # noqa: BLE001
                audit.log({
                    "request_id": "startup", "engine_version": str(app.state.engine_version),
                    "decision": "block", "error_code": "model_load_error",
                    "threat_category": "not_evaluated",
                    "authorization_result": "not_evaluated",
                    "detail": None,
                })
                raise HTTPException(
                    status_code=503,
                    detail={"code": "engine_unavailable", "message": "Security engine is not available"},
                ) from exc
        return app.state.engine

    def engine_info_safe(engine_obj: Any) -> dict[str, Any]:
        info = engine_obj.info() if hasattr(engine_obj, "info") else {}
        if not isinstance(info, dict):
            info = {}
        return info

    def require_role(required: str):
        def dependency(request: Request) -> Principal:
            rid = request_id_of(request)
            try:
                principal = authenticator.authenticate(
                    authorization=request.headers.get("authorization"),
                    x_api_key=request.headers.get("x-api-key"),
                )
            except AuthError as exc:
                audit.log({
                    "request_id": rid, "engine_version": str(app.state.engine_version),
                    "decision": "block", "endpoint": request.url.path,
                    "method": request.method, "status_code": exc.status_code,
                    "authorization_result": "unauthenticated",
                    "error_code": exc.code, "threat_category": "not_evaluated",
                })
                raise HTTPException(
                    status_code=exc.status_code,
                    detail={"code": exc.code, "message": exc.message},
                    headers={"WWW-Authenticate": "Bearer"},
                ) from exc
            if _ROLE_RANK.get(principal.role, 0) < _ROLE_RANK.get(required, 99):
                audit.log({
                    "request_id": rid, "engine_version": str(app.state.engine_version),
                    "decision": "block", "endpoint": request.url.path,
                    "method": request.method, "status_code": 403,
                    "authorization_result": "forbidden_role",
                    "error_code": "forbidden_role", "principal_role": principal.role,
                    "threat_category": "not_evaluated",
                })
                raise HTTPException(
                    status_code=403,
                    detail={"code": "forbidden_role", "message": "Caller role is not permitted for this operation"},
                )
            request.state.principal = principal
            return principal

        return dependency

    def check_guard(principal: Principal, action: str, payload: Any, request: Request) -> None:
        fn = app.state.security_guard
        if fn is None:
            return
        try:
            allowed = fn(principal, action, payload)
        except Exception:  # noqa: BLE001 - authorization guard errors deny
            allowed = False
        if allowed is not True:
            audit.log({
                "request_id": request_id_of(request), "engine_version": str(app.state.engine_version),
                "decision": "block", "endpoint": request.url.path, "method": request.method,
                "status_code": 403, "authorization_result": "guard_denied",
                "error_code": "authorization_denied", "principal_role": principal.role,
                "threat_category": "not_evaluated",
            })
            raise HTTPException(
                status_code=403,
                detail={"code": "authorization_denied", "message": "Operation is not authorized"},
            )

    async def run_engine(fn: Callable[[], Any], request: Request, endpoint: str) -> Any:
        rid = request_id_of(request)
        t0 = time.perf_counter()
        try:
            return await asyncio.wait_for(asyncio.to_thread(fn), timeout=cfg.request_timeout_seconds)
        except asyncio.TimeoutError as exc:
            audit.log({
                "request_id": rid, "engine_version": str(app.state.engine_version),
                "decision": "block", "endpoint": endpoint, "method": request.method,
                "status_code": 504, "authorization_result": "not_evaluated",
                "error_code": "request_timeout", "threat_category": "not_evaluated",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            })
            raise HTTPException(
                status_code=504,
                detail={"code": "request_timeout", "message": "Request processing timed out"},
            ) from exc
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed, never leak internals
            audit.log({
                "request_id": rid, "engine_version": str(app.state.engine_version),
                "decision": "block", "endpoint": endpoint, "method": request.method,
                "status_code": 503, "authorization_result": "not_evaluated",
                "error_code": "engine_error", "threat_category": "not_evaluated",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            })
            raise HTTPException(
                status_code=503,
                detail={"code": "engine_error", "message": "Security engine failed; request was not allowed"},
            ) from exc

    def finalize_report(report: Any, request: Request, principal: Principal, endpoint: str,
                        latency_ms: float) -> Any:
        rid = request_id_of(request)
        if not isinstance(report, dict):
            audit.log({
                "request_id": rid, "engine_version": str(app.state.engine_version),
                "decision": "block", "endpoint": endpoint, "method": request.method,
                "status_code": 503, "principal_role": principal.role,
                "authorization_result": "invalid_engine_response",
                "error_code": "invalid_engine_response", "threat_category": "not_evaluated",
                "latency_ms": round(latency_ms, 2),
            })
            raise HTTPException(
                status_code=503,
                detail={"code": "invalid_engine_response", "message": "Security engine returned an invalid response"},
            )
        error = report.get("error")
        if error:
            code = "engine_error"
            if isinstance(error, dict):
                raw_code = str(error.get("code") or "")
                if _ERROR_CODE_RE.match(raw_code):
                    code = raw_code
            audit.log({
                "request_id": rid, "engine_version": str(report.get("engine_version") or app.state.engine_version),
                "decision": "block", "endpoint": endpoint, "method": request.method,
                "status_code": 503, "principal_role": principal.role,
                "authorization_result": "blocked_by_engine", "error_code": code,
                "threat_category": "not_evaluated", "latency_ms": round(latency_ms, 2),
            })
            raise HTTPException(
                status_code=503,
                detail={"code": code, "message": "Security engine reported a failure; request was not allowed"},
            )
        audit.log(_safe_report_audit(report, rid, endpoint, request.method, 200,
                                    latency_ms, principal, str(app.state.engine_version)))
        return report

    def v4_extra(engine_obj: Any, req: AnalyzeRequest | DocumentRequest) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if getattr(req, "requested_action", None) is not None:
            extra["requested_action"] = req.requested_action
        if getattr(req, "permission_level", None) is not None:
            extra["permission_level"] = req.permission_level
        if extra and not hasattr(engine_obj, "analyze_text"):
            return {}
        return extra

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict):
            code = str(detail.get("code") or "http_error")
            message = str(detail.get("message") or "Request failed")
        else:
            code, message = "http_error", str(detail or "Request failed")
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(code, message, request_id_of(request)),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        fields = []
        for err in exc.errors()[:10]:
            loc = err.get("loc") or ()
            fields.append(".".join(str(x) for x in loc if isinstance(x, (str, int))))
        request_id = request_id_of(request)
        audit.log({
            "request_id": request_id, "engine_version": str(app.state.engine_version),
            "decision": "block", "endpoint": request.url.path, "method": request.method,
            "status_code": 422, "authorization_result": "not_evaluated",
            "error_code": "validation_error", "threat_category": "not_evaluated",
        })
        return JSONResponse(status_code=422, content={
            "error": {
                "code": "validation_error",
                "message": "Request validation failed",
                "fields": fields,
                "request_id": request_id,
            }
        })

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = request_id_of(request)
        audit.log({
            "request_id": request_id, "engine_version": str(app.state.engine_version),
            "decision": "block", "endpoint": request.url.path, "method": request.method,
            "status_code": 500, "authorization_result": "not_evaluated",
            "error_code": "internal_error", "threat_category": "not_evaluated",
        })
        return JSONResponse(status_code=500, content=_error_payload(
            "internal_error", "Request failed without exposing internal details", request_id))

    @app.get("/health")
    async def health() -> Any:
        try:
            engine_obj = get_engine()
            info = engine_info_safe(engine_obj)
            if not info:
                raise ValueError("engine info unavailable")
        except Exception:
            return JSONResponse(status_code=503, content={
                "status": "error",
                "error": {"code": "engine_unavailable", "message": "Security engine is not available"},
            })
        return {
            "status": "ok",
            "version": __version__,
            "engine": info.get("engine", "unknown"),
            "engine_version": info.get("engine_version", str(app.state.engine_version)),
            "detector": info.get("detector"),
            "backend": info.get("backend"),
            "policy": info.get("policy"),
            "context_verifier_profile": info.get("context_verifier_profile"),
            "phi_enabled": bool(info.get("phi_enabled", False)),
            "phi_types": info.get("phi_types", []),
            "ocr_available": bool(info.get("ocr_available", False)),
            "pdf_available": bool(info.get("pdf_available", False)),
            "security": {
                "auth_required": True,
                "auth_configured": authenticator.auth_configured,
                "audit_enabled": True,
                "rate_limit_requests": cfg.rate_limit_requests,
                "rate_limit_window_seconds": cfg.rate_limit_window_seconds,
                "max_request_bytes": cfg.max_request_bytes,
                "max_upload_bytes": cfg.max_upload_bytes,
                "request_timeout_seconds": cfg.request_timeout_seconds,
                "cors_allowlist_configured": bool(cfg.allowed_origins),
            },
        }

    @app.post("/analyze")
    async def analyze(req: AnalyzeRequest, request: Request,
                      principal: Principal = Depends(require_role(USER_ROLE))) -> Any:
        check_guard(principal, "analyze_text", req, request)
        if not isinstance(req.text, str) or not req.text.strip():
            raise HTTPException(status_code=422, detail={"code": "empty_input", "message": "Text must not be empty"})
        engine_obj = get_engine()
        t0 = time.perf_counter()
        kwargs = v4_extra(engine_obj, req)
        report = await run_engine(
            lambda: engine_obj.analyze_text(req.text, source=req.source, trust_level=req.trust_level,
                                            redact_phi=req.redact_phi, **kwargs),
            request, "/analyze",
        )
        return finalize_report(report, request, principal, "/analyze", (time.perf_counter() - t0) * 1000.0)

    @app.post("/analyze/document")
    async def analyze_document(req: DocumentRequest, request: Request,
                              principal: Principal = Depends(require_role(USER_ROLE))) -> Any:
        check_guard(principal, "analyze_document", req, request)
        rid = request_id_of(request)
        try:
            safe_name, _ = safe_upload_filename(req.filename, cfg.allowed_upload_extensions)
            try:
                data = base64.b64decode(req.content_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise UploadSecurityError(422, "invalid_base64", "content_base64 is not valid base64") from exc
            if len(data) > cfg.max_upload_bytes:
                raise UploadSecurityError(413, "upload_too_large", "Uploaded file exceeds the size limit")
            validate_upload_bytes(safe_name, data, cfg)
        except UploadSecurityError as exc:
            audit.log({
                "request_id": rid, "engine_version": str(app.state.engine_version),
                "decision": "block", "endpoint": "/analyze/document", "method": "POST",
                "status_code": exc.status_code, "principal_role": principal.role,
                "authorization_result": "input_rejected", "error_code": exc.code,
                "threat_category": "not_evaluated",
            })
            raise HTTPException(status_code=exc.status_code,
                                detail={"code": exc.code, "message": exc.message}) from exc
        engine_obj = get_engine()
        t0 = time.perf_counter()
        kwargs = v4_extra(engine_obj, req)
        report = await run_engine(
            lambda: engine_obj.analyze_document(safe_name, data, source=req.source,
                                                trust_level=req.trust_level, redact_phi=req.redact_phi,
                                                **kwargs),
            request, "/analyze/document",
        )
        return finalize_report(report, request, principal, "/analyze/document", (time.perf_counter() - t0) * 1000.0)

    @app.get("/monitoring")
    async def monitoring(request: Request, principal: Principal = Depends(require_role(ADMIN_ROLE))) -> Any:
        engine_obj = app.state.engine
        version = str(app.state.engine_version)
        if engine_obj is not None:
            try:
                version = str(engine_info_safe(engine_obj).get("engine_version", version))
            except Exception:
                pass
        return {
            "engine_version": version,
            "audit": audit.snapshot(limit=50),
            "rate_limiter": limiter.snapshot(),
            "security": {
                "auth_configured": authenticator.auth_configured,
                "cors_origins_configured": len(cfg.allowed_origins),
                "max_request_bytes": cfg.max_request_bytes,
                "max_upload_bytes": cfg.max_upload_bytes,
            },
        }

    @app.get("/admin/audit")
    async def admin_audit(request: Request, limit: int = 200,
                          principal: Principal = Depends(require_role(ADMIN_ROLE))) -> Any:
        bounded = max(1, min(int(limit), cfg.max_audit_events))
        return {"events": audit.records(bounded), "count": len(audit.records(bounded))}

    app.add_middleware(_SecurityASGIMiddleware, config=cfg, audit=audit, limiter=limiter,
                       authenticator=authenticator)
    return app


__all__ = [
    "SecurityConfig", "Principal", "TokenAuthenticator", "SlidingWindowRateLimiter",
    "AuditLogger", "AuthError", "UploadSecurityError", "safe_upload_filename",
    "validate_upload_bytes", "secure_temp_upload", "create_secure_app",
]
