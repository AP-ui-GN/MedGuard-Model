"""MedGuard V4.5 deployment security layer for the FastAPI service (opt-in).

V4.5 keeps ``core.api.create_app`` and V4.4's ``create_secure_app`` unchanged and
adds a hardened opt-in API factory with:

* **SQLite key registry** (``KeyRegistryV45``): API keys are generated with
  ``secrets``, stored only as SHA-256 hashes, and can be created, listed
  (metadata only), revoked, expired and rotated. Bootstrap keys from the
  environment are hashed into the registry at startup; raw keys are never stored.
* **Revocable bearer tokens** (``RevocableTokenAuthenticatorV45``): HMAC-signed
  tokens with ``jti``, expiry and a shared revocation table. Token issue/revoke
  endpoints are admin-only. Presenting both a bearer token and an API key is
  rejected as ambiguous.
* **Shared multi-worker rate limiting** (``SharedRateLimiterV45``): sliding-window
  state lives in SQLite (WAL for a file path), so multiple worker processes on
  one host share limits. Store failures fail closed (503).
* **Trusted proxy handling**: ``X-Forwarded-For`` is ignored unless the direct
  peer is in the configured trusted proxy list; a right-to-left walk selects the
  first untrusted hop. Malformed or duplicate forwarding headers are rejected.
* **Strict HTTP framing and content validation**: duplicate/conflicting
  ``Content-Length``/``Transfer-Encoding``, duplicate sensitive headers, control
  characters in header values, non-JSON content types, unsupported content
  encodings, declared/actual length mismatch and oversized bodies are rejected
  before parsing.
* **Tamper-evident redacted audit** (``AuditChainV45``): API request events and
  V4.5 engine security decisions share the hash/HMAC-chained SQLite audit log
  when the V4.5 engine is used. Admin-only list/verify/prune endpoints are
  provided. Audit write failure fails closed.
* **Fail-closed engine handling**: timeouts, exceptions, invalid reports and
  engine error reports return 503 without exposing internals.

Honest limits: SQLite is shared across workers on one host but is not a
distributed store. Bearer tokens and grants are protected against bearer theft
only by TLS and operational controls outside this module. See
documentation/V4_5_DEPLOYMENT_LIMITATIONS.md.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .api_security_v44 import (
    UploadSecurityError,
    _UPLOAD_MIME,
    safe_upload_filename,
    validate_upload_bytes,
)
from .audit_v45 import AuditChainV45

USER_ROLE = "user"
ADMIN_ROLE = "admin"
_ROLE_RANK = {USER_ROLE: 1, ADMIN_ROLE: 2}
_ALLOWED_ROLES = frozenset(_ROLE_RANK)
API_POLICY_V45 = "v4.5_api_security_policy"
API_ENGINE_VERSION = "4.5"

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")
_TOKEN_PREFIX = "mgv45"
_KEY_PREFIX = "mgk_"
_HEADER_VALUE_RE = re.compile(rb"^[\x09\x20-\x7e]*$")
_JSON_CONTENT_TYPE_RE = re.compile(r"^application/json$")
_ALLOWED_CHARSET = frozenset({"utf-8", "utf8"})

_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
]


class AuthErrorV45(Exception):
    """Authentication/authorization or auth-store failure with a safe code."""

    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(message)
        self.status_code = int(status_code)
        self.code = code
        self.message = message


class RegistryErrorV45(Exception):
    """Key/token/rate-limit store failure (fail closed)."""

    def __init__(self, code: str, message: str = "Security state store is unavailable"):
        super().__init__(message)
        self.code = code
        self.message = message


class LimiterErrorV45(RegistryErrorV45):
    """Shared rate limiter store failure."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _raw_key_hash(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _token_sig(payload_b64: str, secret: bytes) -> str:
    return _b64e(hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest())


def _safe_code(code: Any, default: str = "request_failed") -> str:
    text = str(code or "")
    return text if _ERROR_CODE_RE.match(text) else default


def _error_payload(code: str, message: str, request_id: str | None) -> dict[str, Any]:
    safe = _safe_code(code)
    return {"error": {"code": safe, "message": message, "request_id": request_id}}


@dataclass
class SecurityConfigV45:
    """Deployment security settings for the opt-in V4.5 secure API."""

    api_keys: dict[str, str] = field(default_factory=dict, repr=False)
    secret_key: str | None = field(default=None, repr=False)
    audit_hmac_key: str | None = field(default=None, repr=False)
    token_ttl_seconds: int = 3600
    allowed_origins: list[str] = field(default_factory=list)
    trusted_proxies: tuple[str, ...] = ()
    max_request_bytes: int = 8_000_000
    max_upload_bytes: int = 5_000_000
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 60.0
    request_timeout_seconds: float = 20.0
    security_db_path: str = ":memory:"
    audit_db_path: str = ":memory:"
    audit_retention_days: float = 30.0
    audit_max_events: int = 100_000
    max_audit_events: int = 1000
    allowed_upload_extensions: tuple[str, ...] = (
        ".txt", ".md", ".pdf", ".png", ".jpg", ".jpeg", ".docx",
    )
    temp_dir: str | None = None
    docx_max_entries: int = 200
    docx_max_uncompressed_bytes: int = 50_000_000
    docx_max_compression_ratio: float = 100.0
    pdf_max_pages: int = 200
    image_max_pixels: int = 40_000_000
    trusted_proxy_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(
        default_factory=tuple, init=False, repr=False
    )

    def __post_init__(self) -> None:
        if self.token_ttl_seconds <= 0:
            raise ValueError("token_ttl_seconds must be positive")
        if self.max_request_bytes <= 0 or self.max_upload_bytes <= 0:
            raise ValueError("request and upload limits must be positive")
        if self.rate_limit_requests <= 0 or self.rate_limit_window_seconds <= 0:
            raise ValueError("rate limit settings must be positive")
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")
        if self.audit_retention_days < 0 or self.audit_max_events < 1 or self.max_audit_events < 1:
            raise ValueError("audit retention settings are invalid")
        if self.security_db_path is None:
            self.security_db_path = ":memory:"
        if self.audit_db_path is None:
            self.audit_db_path = ":memory:"
        self.allowed_origins = [str(o).rstrip("/") for o in (self.allowed_origins or []) if str(o).strip()]
        self.allowed_upload_extensions = tuple(
            str(e).lower() if str(e).startswith(".") else "." + str(e).lower()
            for e in (self.allowed_upload_extensions or ())
        )
        if not self.allowed_upload_extensions:
            raise ValueError("allowed_upload_extensions must not be empty")
        keys: dict[str, str] = {}
        for key, role in (self.api_keys or {}).items():
            if not isinstance(key, str) or len(key) < 8 or len(key) > 512:
                raise ValueError("static API keys must be strings of 8-512 characters")
            role_norm = str(role).strip().lower()
            if role_norm not in _ALLOWED_ROLES:
                raise ValueError(f"invalid API key role: {role!r}")
            keys[key] = role_norm
        self.api_keys = keys
        self.secret_key = self.secret_key if (self.secret_key or "").strip() else None
        if self.secret_key is not None and len(self.secret_key) < 16:
            raise ValueError("secret_key must have at least 16 characters")
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        raw_proxies = self.trusted_proxies or ()
        if isinstance(raw_proxies, str):
            raw_proxies = (raw_proxies,)
        for item in raw_proxies:
            text = str(item).strip()
            if not text or text == "*":
                raise ValueError("trusted_proxies entries must be explicit IP addresses or CIDRs")
            try:
                networks.append(ipaddress.ip_network(text, strict=False))
            except ValueError as exc:
                raise ValueError(f"invalid trusted proxy entry: {text!r}") from exc
        self.trusted_proxy_networks = tuple(networks)

    @classmethod
    def from_env(cls, prefix: str = "MEDGUARD_") -> "SecurityConfigV45":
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
        proxies = tuple(p.strip() for p in str(env("TRUSTED_PROXIES", "")).split(",") if p.strip())
        exts_raw = env("ALLOWED_UPLOAD_EXTENSIONS")
        exts = tuple(e.strip() for e in str(exts_raw).split(",") if e.strip()) if exts_raw else None
        kwargs: dict[str, Any] = {
            "api_keys": api_keys,
            "secret_key": env("API_SECRET"),
            "audit_hmac_key": env("AUDIT_HMAC_KEY"),
            "token_ttl_seconds": int(env("TOKEN_TTL_SECONDS", 3600)),
            "allowed_origins": origins,
            "trusted_proxies": proxies,
            "max_request_bytes": int(env("MAX_REQUEST_BYTES", 8_000_000)),
            "max_upload_bytes": int(env("MAX_UPLOAD_BYTES", 5_000_000)),
            "rate_limit_requests": int(env("RATE_LIMIT_REQUESTS", 60)),
            "rate_limit_window_seconds": float(env("RATE_LIMIT_WINDOW_SECONDS", 60.0)),
            "request_timeout_seconds": float(env("REQUEST_TIMEOUT_SECONDS", 20.0)),
            "security_db_path": env("SECURITY_DB_PATH", ":memory:"),
            "audit_db_path": env("AUDIT_DB_PATH", ":memory:"),
            "audit_retention_days": float(env("AUDIT_RETENTION_DAYS", 30.0)),
            "audit_max_events": int(env("AUDIT_MAX_EVENTS", 100_000)),
            "max_audit_events": int(env("MAX_AUDIT_EVENTS", 1000)),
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
class PrincipalV45:
    subject: str
    role: str
    auth_kind: str
    credential_id: str = ""


def _open_sqlite(path: str) -> sqlite3.Connection:
    try:
        if path == ":memory:":
            conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        else:
            parent = os.path.dirname(str(path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            conn = sqlite3.connect(str(path), check_same_thread=False, timeout=5.0,
                                   isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error as exc:
        raise RegistryErrorV45("state_store_unavailable",
                               "Security state store is unavailable") from exc


class KeyRegistryV45:
    """SQLite-backed hashed API key registry with revoke/rotate/expiry."""

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = str(db_path or ":memory:")
        self._memory = self.db_path == ":memory:"
        self._lock = threading.RLock()
        self._conn = _open_sqlite(self.db_path)
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    label TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at REAL,
                    rotated_from TEXT,
                    last_used_at REAL
                )
                """
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)")
        except sqlite3.Error as exc:
            raise RegistryErrorV45("state_store_unavailable") from exc

    def _now(self) -> float:
        return time.time()

    def summary(self) -> dict[str, Any]:
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS total, "
                    "SUM(CASE WHEN revoked = 0 THEN 1 ELSE 0 END) AS active, "
                    "SUM(CASE WHEN revoked = 1 THEN 1 ELSE 0 END) AS revoked "
                    "FROM api_keys"
                ).fetchone()
                return {
                    "total": int(row["total"] or 0),
                    "active": int(row["active"] or 0),
                    "revoked": int(row["revoked"] or 0),
                    "stores_raw_keys": False,
                    "store": "sqlite_wal_host_local" if not self._memory else "sqlite_in_memory",
                }
            except sqlite3.Error as exc:
                raise RegistryErrorV45("state_store_unavailable") from exc

    def has_active_keys(self) -> bool:
        with self._lock:
            try:
                now = self._now()
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM api_keys WHERE revoked = 0 "
                    "AND (expires_at IS NULL OR expires_at > ?)", (now,)
                ).fetchone()
                return int(row["c"] or 0) > 0
            except sqlite3.Error as exc:
                raise RegistryErrorV45("state_store_unavailable") from exc

    def seed_hashed_key(self, raw_key: str, role: str = USER_ROLE,
                        subject: str | None = None, label: str | None = "bootstrap",
                        ttl_seconds: int | None = None) -> str:
        if not isinstance(raw_key, str) or len(raw_key) < 8 or len(raw_key) > 512:
            raise ValueError("bootstrap API keys must be 8-512 characters")
        role_norm = str(role).strip().lower()
        if role_norm not in _ALLOWED_ROLES:
            raise ValueError("invalid role")
        key_hash = _raw_key_hash(raw_key)
        key_id = "key_" + key_hash[:16]
        now = self._now()
        expires_at = now + float(ttl_seconds) if ttl_seconds else None
        subject_val = str(subject or f"key:{key_id}")[:128]
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                existing = self._conn.execute(
                    "SELECT key_id FROM api_keys WHERE key_hash = ?", (key_hash,)
                ).fetchone()
                if existing is None:
                    self._conn.execute(
                        "INSERT INTO api_keys (key_id, key_hash, role, subject, label, "
                        "created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (key_id, key_hash, role_norm, subject_val, label, now, expires_at),
                    )
                self._conn.execute("COMMIT")
                return str(existing["key_id"]) if existing is not None else key_id
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise RegistryErrorV45("state_store_unavailable") from exc

    def create_key(self, role: str = USER_ROLE, subject: str | None = None,
                   ttl_seconds: int | None = None, label: str | None = None,
                   rotated_from: str | None = None) -> dict[str, Any]:
        role_norm = str(role).strip().lower()
        if role_norm not in _ALLOWED_ROLES:
            raise ValueError("role must be 'user' or 'admin'")
        if ttl_seconds is not None and not (1 <= int(ttl_seconds) <= 31_536_000):
            raise ValueError("ttl_seconds must be between 1 and 31536000")
        raw_key = _KEY_PREFIX + secrets.token_urlsafe(32)
        key_hash = _raw_key_hash(raw_key)
        key_id = "key_" + secrets.token_hex(8)
        now = self._now()
        expires_at = now + float(ttl_seconds) if ttl_seconds else None
        subject_val = str(subject or f"key:{key_id}")[:128]
        label_val = str(label)[:64] if label else None
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO api_keys (key_id, key_hash, role, subject, label, created_at, "
                    "expires_at, rotated_from) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (key_id, key_hash, role_norm, subject_val, label_val, now, expires_at,
                     rotated_from),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise RegistryErrorV45("state_store_unavailable") from exc
        meta = {
            "key_id": key_id, "role": role_norm, "subject": subject_val,
            "label": label_val, "created_at": now, "expires_at": expires_at,
            "revoked": False, "rotated_from": rotated_from, "raw_key": raw_key,
            "raw_key_returned_once": True,
        }
        return meta

    def authenticate_key(self, raw_key: str) -> PrincipalV45 | None:
        if not isinstance(raw_key, str) or len(raw_key) < 8 or len(raw_key) > 512:
            return None
        if any(ord(ch) < 33 or ord(ch) > 126 for ch in raw_key):
            return None
        key_hash = _raw_key_hash(raw_key)
        now = self._now()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT key_id, role, subject, revoked, expires_at FROM api_keys WHERE key_hash = ?",
                    (key_hash,),
                ).fetchone()
                if row is None or int(row["revoked"]) or (
                    row["expires_at"] is not None and float(row["expires_at"]) <= now
                ):
                    return None
                self._conn.execute(
                    "UPDATE api_keys SET last_used_at = ? WHERE key_id = ?", (now, row["key_id"])
                )
                return PrincipalV45(
                    subject=str(row["subject"]), role=str(row["role"]),
                    auth_kind="api_key", credential_id=str(row["key_id"]),
                )
            except sqlite3.Error as exc:
                raise RegistryErrorV45("auth_store_unavailable",
                                       "Authentication store is unavailable") from exc

    def list_keys(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT key_id, role, subject, label, created_at, expires_at, revoked, "
                    "revoked_at, rotated_from, last_used_at, substr(key_hash, 1, 8) AS fingerprint "
                    "FROM api_keys ORDER BY created_at ASC"
                ).fetchall()
                now = self._now()
                out = []
                for row in rows:
                    item = dict(row)
                    item["revoked"] = bool(item["revoked"])
                    item["expired"] = bool(item["expires_at"] is not None and float(item["expires_at"]) <= now)
                    item["active"] = bool(not item["revoked"] and not item["expired"])
                    out.append(item)
                return out
            except sqlite3.Error as exc:
                raise RegistryErrorV45("state_store_unavailable") from exc

    def revoke_key(self, key_id: str) -> bool:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cur = self._conn.execute(
                    "UPDATE api_keys SET revoked = 1, revoked_at = ? WHERE key_id = ? AND revoked = 0",
                    (self._now(), str(key_id)),
                )
                self._conn.execute("COMMIT")
                return int(cur.rowcount) == 1
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise RegistryErrorV45("state_store_unavailable") from exc

    def rotate_key(self, key_id: str, ttl_seconds: int | None = None) -> dict[str, Any] | None:
        if ttl_seconds is not None and not (1 <= int(ttl_seconds) <= 31_536_000):
            raise ValueError("ttl_seconds must be between 1 and 31536000")
        with self._lock:
            now = self._now()
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute(
                    "SELECT key_id, role, subject, label FROM api_keys WHERE key_id = ?",
                    (str(key_id),),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return None
                raw_key = _KEY_PREFIX + secrets.token_urlsafe(32)
                key_hash = _raw_key_hash(raw_key)
                new_id = "key_" + secrets.token_hex(8)
                expires_at = now + float(ttl_seconds) if ttl_seconds else None
                self._conn.execute(
                    "UPDATE api_keys SET revoked = 1, revoked_at = ? WHERE key_id = ? AND revoked = 0",
                    (now, str(key_id)),
                )
                self._conn.execute(
                    "INSERT INTO api_keys (key_id, key_hash, role, subject, label, created_at, "
                    "expires_at, rotated_from) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (new_id, key_hash, row["role"], row["subject"], row["label"], now,
                     expires_at, str(key_id)),
                )
                self._conn.execute("COMMIT")
                return {
                    "key_id": new_id, "role": row["role"], "subject": row["subject"],
                    "label": row["label"], "created_at": now, "expires_at": expires_at,
                    "revoked": False, "rotated_from": str(key_id), "raw_key": raw_key,
                    "raw_key_returned_once": True, "old_key_revoked": True,
                }
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise RegistryErrorV45("state_store_unavailable") from exc


class RevocableTokenAuthenticatorV45:
    """HMAC-signed bearer tokens with shared jti revocation state."""

    def __init__(self, db_path: str, secret_key: str | None, token_ttl_seconds: int = 3600):
        self.db_path = str(db_path or ":memory:")
        self._memory = self.db_path == ":memory:"
        self._secret = secret_key.encode("utf-8") if secret_key else None
        self.default_ttl = int(token_ttl_seconds)
        self._lock = threading.RLock()
        self._conn = _open_sqlite(self.db_path)
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS issued_tokens (
                    jti TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    role TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at REAL,
                    last_used_at REAL
                )
                """
            )
        except sqlite3.Error as exc:
            raise RegistryErrorV45("state_store_unavailable") from exc

    @property
    def token_configured(self) -> bool:
        return self._secret is not None

    def issue_token(self, role: str = USER_ROLE, subject: str = "bearer",
                    ttl_seconds: int | None = None, now: float | None = None) -> dict[str, Any]:
        if self._secret is None:
            raise AuthErrorV45(503, "token_signing_unavailable",
                               "Bearer token signing is not configured")
        role_norm = str(role).strip().lower()
        if role_norm not in _ALLOWED_ROLES:
            raise ValueError("role must be 'user' or 'admin'")
        ttl = int(ttl_seconds if ttl_seconds is not None else self.default_ttl)
        if not (1 <= ttl <= 31_536_000):
            raise ValueError("ttl_seconds must be between 1 and 31536000")
        sub = str(subject or "bearer").strip()[:128] or "bearer"
        iat = float(now if now is not None else time.time())
        exp = iat + ttl
        jti = secrets.token_hex(16)
        payload = {"typ": "v45_access", "sub": sub, "role": role_norm, "iat": iat, "exp": exp, "jti": jti}
        payload_b64 = _b64e(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        token = f"{_TOKEN_PREFIX}.{payload_b64}.{_token_sig(payload_b64, self._secret)}"
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO issued_tokens (jti, subject, role, issued_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?)", (jti, sub, role_norm, iat, exp),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise RegistryErrorV45("state_store_unavailable") from exc
        return {
            "token": token, "jti": jti, "role": role_norm, "subject": sub,
            "issued_at": iat, "expires_at": exp, "revocable": True,
            "token_returned_once": True,
        }

    def authenticate_bearer(self, token: str) -> PrincipalV45:
        if self._secret is None:
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        if not isinstance(token, str) or len(token) < 20 or len(token) > 4096:
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        if any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != _TOKEN_PREFIX:
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        payload_b64, sig = parts[1], parts[2]
        expected = _token_sig(payload_b64, self._secret)
        if not hmac.compare_digest(sig, expected):
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        try:
            payload = json.loads(_b64d(payload_b64).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid") from exc
        if not isinstance(payload, dict) or payload.get("typ") != "v45_access":
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        now = time.time()
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or not math.isfinite(float(exp)) or float(exp) <= now:
            raise AuthErrorV45(401, "token_expired", "Bearer token has expired")
        jti = payload.get("jti")
        sub = payload.get("sub")
        role = payload.get("role")
        if not isinstance(jti, str) or not re.match(r"^[0-9a-f]{16,64}$", jti):
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        if not isinstance(sub, str) or not sub or len(sub) > 128 or role not in _ALLOWED_ROLES:
            raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT jti, subject, role, expires_at, revoked FROM issued_tokens WHERE jti = ?",
                    (jti,),
                ).fetchone()
                if row is None:
                    raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
                if int(row["revoked"]):
                    raise AuthErrorV45(401, "token_revoked", "Bearer token has been revoked")
                if float(row["expires_at"]) <= now:
                    raise AuthErrorV45(401, "token_expired", "Bearer token has expired")
                if (str(row["subject"]) != sub or str(row["role"]) != role
                        or abs(float(row["expires_at"]) - float(exp)) > 1.0):
                    raise AuthErrorV45(401, "invalid_token", "Bearer token is not valid")
                self._conn.execute(
                    "UPDATE issued_tokens SET last_used_at = ? WHERE jti = ?", (now, jti)
                )
                return PrincipalV45(subject=sub, role=role, auth_kind="bearer_token", credential_id=jti)
            except AuthErrorV45:
                raise
            except sqlite3.Error as exc:
                raise AuthErrorV45(503, "auth_store_unavailable",
                                   "Authentication store is unavailable") from exc

    def revoke_token(self, jti: str) -> bool:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cur = self._conn.execute(
                    "UPDATE issued_tokens SET revoked = 1, revoked_at = ? WHERE jti = ? AND revoked = 0",
                    (time.time(), str(jti)),
                )
                self._conn.execute("COMMIT")
                return int(cur.rowcount) == 1
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise RegistryErrorV45("state_store_unavailable") from exc

    def revoke_all(self, subject: str | None = None) -> int:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                if subject is None:
                    cur = self._conn.execute(
                        "UPDATE issued_tokens SET revoked = 1, revoked_at = ? WHERE revoked = 0",
                        (time.time(),),
                    )
                else:
                    cur = self._conn.execute(
                        "UPDATE issued_tokens SET revoked = 1, revoked_at = ? "
                        "WHERE revoked = 0 AND subject = ?", (time.time(), str(subject)),
                    )
                self._conn.execute("COMMIT")
                return int(cur.rowcount)
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise RegistryErrorV45("state_store_unavailable") from exc

    def list_tokens(self, limit: int = 200) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit), 1000))
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT jti, subject, role, issued_at, expires_at, revoked, revoked_at, "
                    "last_used_at FROM issued_tokens ORDER BY issued_at DESC LIMIT ?", (bounded,)
                ).fetchall()
                now = time.time()
                out = []
                for row in rows:
                    item = dict(row)
                    item["revoked"] = bool(item["revoked"])
                    item["expired"] = bool(float(item["expires_at"]) <= now)
                    item["active"] = bool(not item["revoked"] and not item["expired"])
                    out.append(item)
                return out
            except sqlite3.Error as exc:
                raise RegistryErrorV45("state_store_unavailable") from exc

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS total, "
                    "SUM(CASE WHEN revoked = 0 THEN 1 ELSE 0 END) AS active, "
                    "SUM(CASE WHEN revoked = 1 THEN 1 ELSE 0 END) AS revoked "
                    "FROM issued_tokens"
                ).fetchone()
                return {
                    "total": int(row["total"] or 0),
                    "active": int(row["active"] or 0),
                    "revoked": int(row["revoked"] or 0),
                    "signing_configured": self._secret is not None,
                    "store": "sqlite_wal_host_local" if not self._memory else "sqlite_in_memory",
                }
            except sqlite3.Error as exc:
                raise RegistryErrorV45("state_store_unavailable") from exc


class SharedRateLimiterV45:
    """SQLite-backed sliding-window rate limiter (shared across local workers)."""

    def __init__(self, db_path: str, max_requests: int, window_seconds: float):
        if max_requests <= 0 or window_seconds <= 0:
            raise ValueError("rate limit parameters must be positive")
        self.db_path = str(db_path or ":memory:")
        self._memory = self.db_path == ":memory:"
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self._lock = threading.RLock()
        self._conn = _open_sqlite(self.db_path)
        try:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS rate_events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, bucket TEXT NOT NULL, ts REAL NOT NULL)"
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_bucket_ts ON rate_events(bucket, ts)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_ts ON rate_events(ts)")
        except sqlite3.Error as exc:
            raise LimiterErrorV45("rate_limiter_unavailable") from exc

    def check(self, key: str, now: float | None = None) -> dict[str, Any]:
        bucket = hashlib.sha256(str(key).encode("utf-8")).hexdigest()[:40]
        ts = float(now if now is not None else time.time())
        cutoff = ts - self.window_seconds
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute("DELETE FROM rate_events WHERE ts <= ?", (cutoff,))
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c, MIN(ts) AS oldest FROM rate_events "
                    "WHERE bucket = ? AND ts > ?", (bucket, cutoff),
                ).fetchone()
                count = int(row["c"] or 0)
                if count >= self.max_requests:
                    oldest = float(row["oldest"]) if row["oldest"] is not None else ts
                    retry_after = max(0.0, oldest + self.window_seconds - ts)
                    self._conn.execute("COMMIT")
                    return {
                        "allowed": False, "limit": self.max_requests,
                        "remaining": 0, "retry_after": retry_after,
                        "window_seconds": self.window_seconds, "error": None,
                    }
                self._conn.execute(
                    "INSERT INTO rate_events (bucket, ts) VALUES (?, ?)", (bucket, ts)
                )
                self._conn.execute("COMMIT")
                return {
                    "allowed": True, "limit": self.max_requests,
                    "remaining": max(0, self.max_requests - count - 1),
                    "retry_after": 0.0, "window_seconds": self.window_seconds, "error": None,
                }
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise LimiterErrorV45("rate_limiter_unavailable",
                                      "Rate limiter store is unavailable") from exc

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS events, COUNT(DISTINCT bucket) AS buckets FROM rate_events"
                ).fetchone()
                return {
                    "events": int(row["events"] or 0),
                    "buckets": int(row["buckets"] or 0),
                    "limit": self.max_requests,
                    "window_seconds": self.window_seconds,
                    "shared_store": "sqlite_wal_host_local" if not self._memory else "sqlite_in_memory",
                }
            except sqlite3.Error as exc:
                raise LimiterErrorV45("rate_limiter_unavailable") from exc


class AuthenticatorV45:
    """Combines the key registry and revocable bearer tokens."""

    def __init__(self, config: SecurityConfigV45, registry: KeyRegistryV45,
                 tokens: RevocableTokenAuthenticatorV45):
        self._config = config
        self.registry = registry
        self.tokens = tokens

    @property
    def auth_configured(self) -> bool:
        try:
            return bool(self.registry.has_active_keys() or self.tokens.token_configured)
        except RegistryErrorV45:
            return False

    def authenticate(self, authorization: str | None = None,
                     x_api_key: str | None = None) -> PrincipalV45:
        has_auth = bool(authorization and authorization.strip())
        has_key = bool(x_api_key and x_api_key.strip())
        if has_auth and has_key:
            raise AuthErrorV45(401, "ambiguous_credentials",
                               "Provide either a bearer token or an API key, not both")
        if has_auth:
            raw = authorization.strip()
            parts = raw.split(None, 1)
            if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
                raise AuthErrorV45(401, "invalid_authorization_header",
                                   "Authorization header must use the Bearer scheme")
            return self.tokens.authenticate_bearer(parts[1].strip())
        if has_key:
            try:
                principal = self.registry.authenticate_key(x_api_key.strip())
            except RegistryErrorV45 as exc:
                raise AuthErrorV45(503, "auth_store_unavailable",
                                   "Authentication store is unavailable") from exc
            if principal is None:
                raise AuthErrorV45(401, "invalid_api_key", "API key is not valid")
            return principal
        raise AuthErrorV45(401, "authentication_required", "Authentication is required")


# ---------------------------------------------------------------------------
# Strict request models
# ---------------------------------------------------------------------------

class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AnalyzeRequestV45(_StrictModel):
    text: str = Field(min_length=1, max_length=1_000_000)
    source: str = Field(default="api", max_length=100)
    trust_level: Literal["trusted", "standard", "untrusted"] = "standard"
    redact_phi: bool | None = None
    requested_action: str | None = Field(default=None, max_length=100)
    permission_level: str | None = Field(default=None, max_length=50)
    session_id: str | None = Field(default=None, max_length=128)
    document_id: str | None = Field(default=None, max_length=128)


class DocumentRequestV45(_StrictModel):
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1, max_length=8_000_000)
    source: str = Field(default="api", max_length=100)
    trust_level: Literal["trusted", "standard", "untrusted"] = "untrusted"
    redact_phi: bool | None = None
    requested_action: str | None = Field(default=None, max_length=100)
    permission_level: str | None = Field(default=None, max_length=50)
    session_id: str | None = Field(default=None, max_length=128)
    document_id: str | None = Field(default=None, max_length=128)


class CreateKeyRequest(_StrictModel):
    role: Literal["user", "admin"] = "user"
    subject: str | None = Field(default=None, max_length=128)
    ttl_seconds: int | None = Field(default=None, ge=1, le=31_536_000)
    label: str | None = Field(default=None, max_length=64)


class RotateKeyRequest(_StrictModel):
    ttl_seconds: int | None = Field(default=None, ge=1, le=31_536_000)


class IssueTokenRequest(_StrictModel):
    role: Literal["user", "admin"] = "user"
    subject: str = Field(default="bearer", min_length=1, max_length=128)
    ttl_seconds: int | None = Field(default=None, ge=1, le=31_536_000)


class RevokeAllTokensRequest(_StrictModel):
    subject: str | None = Field(default=None, max_length=128)


class PruneAuditRequest(_StrictModel):
    retention_days: float | None = Field(default=None, ge=0, le=36_500)
    max_events: int | None = Field(default=None, ge=1, le=10_000_000)


# ---------------------------------------------------------------------------
# Headers / proxy helpers
# ---------------------------------------------------------------------------

def _header_values(raw_headers: list[tuple[bytes, bytes]], name: bytes) -> list[bytes]:
    target = name.lower()
    return [v for k, v in raw_headers if k.lower() == target]


def _first_header(raw_headers: list[tuple[bytes, bytes]], name: bytes) -> bytes | None:
    values = _header_values(raw_headers, name)
    return values[0] if values else None


def _inject_headers_v45(headers: list[tuple[bytes, bytes]], request_id: str,
                        origin_allowed: str | None,
                        rate_info: dict[str, Any] | None = None,
                        extra: list[tuple[bytes, bytes]] | None = None) -> list[tuple[bytes, bytes]]:
    out = list(headers)
    seen = {k.lower() for k, _ in out}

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
        add(b"access-control-expose-headers",
            b"X-Request-ID, X-RateLimit-Limit, X-RateLimit-Remaining")
    if rate_info:
        add(b"x-ratelimit-limit", str(rate_info.get("limit", "")).encode())
        add(b"x-ratelimit-remaining", str(rate_info.get("remaining", "")).encode())
    for key, value in (extra or []):
        out = [(k, v) for k, v in out if k.lower() != key.lower()]
        out.append((key, value))
    return out


def _is_trusted_proxy(ip_text: str, networks: tuple[Any, ...]) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def resolve_client_ip(direct_host: str, xff_value: str | None,
                      trusted_networks: tuple[Any, ...]) -> str:
    """Resolve the client IP from trusted-proxy chains only.

    The direct peer is used unless it is a configured trusted proxy. When it is
    trusted, the right-most untrusted address in X-Forwarded-For is selected.
    """
    direct = str(direct_host or "unknown")
    if not trusted_networks or xff_value is None:
        return direct
    if not _is_trusted_proxy(direct, trusted_networks):
        return direct
    parts = [p.strip() for p in xff_value.split(",")]
    if not parts or len(parts) > 10 or any(not p for p in parts):
        raise ValueError("invalid x-forwarded-for")
    validated: list[str] = []
    for item in parts:
        if any(ch in item for ch in " \t[]()"):
            raise ValueError("invalid x-forwarded-for")
        try:
            addr = ipaddress.ip_address(item)
        except ValueError as exc:
            raise ValueError("invalid x-forwarded-for") from exc
        validated.append(str(addr))
    for candidate in reversed(validated):
        if not _is_trusted_proxy(candidate, trusted_networks):
            return candidate
    return validated[0]


# ---------------------------------------------------------------------------
# ASGI security middleware
# ---------------------------------------------------------------------------

_SENSITIVE_DUP_HEADERS = (
    b"authorization", b"x-api-key", b"content-type", b"content-length",
    b"transfer-encoding", b"host", b"x-forwarded-for",
)


class _SecurityASGIMiddlewareV45:
    def __init__(self, app: ASGIApp, config: SecurityConfigV45, audit_chain: AuditChainV45,
                 limiter: SharedRateLimiterV45, authenticator: AuthenticatorV45,
                 engine_version: str = API_ENGINE_VERSION):
        self.app = app
        self.config = config
        self.audit_chain = audit_chain
        self.limiter = limiter
        self.authenticator = authenticator
        self.engine_version = engine_version

    def _append_audit(self, event: dict[str, Any]) -> bool:
        try:
            self.audit_chain.append(event)
            return True
        except Exception:  # noqa: BLE001 - audit failure fails closed
            return False

    async def _send_json(self, send: Send, status: int, payload: dict[str, Any],
                         request_id: str, origin_allowed: str | None,
                         rate_info: dict[str, Any] | None = None,
                         extra: list[tuple[bytes, bytes]] | None = None) -> None:
        body = b"" if status == 204 else json.dumps(payload).encode("utf-8")
        header_pairs: list[tuple[bytes, bytes]] = []
        if status != 204:
            header_pairs.append((b"content-type", b"application/json"))
        header_pairs.append((b"content-length", str(len(body)).encode()))
        headers = _inject_headers_v45(header_pairs, request_id, origin_allowed, rate_info, extra)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        state = scope.setdefault("state", {})
        state["api_audited"] = False
        state["early_rejected"] = False
        state["error_code"] = None
        state["principal_role"] = None
        state["auth_kind"] = None
        state["response_status"] = None

        def rid_from_headers() -> str:
            raw = _first_header(raw_headers, b"x-request-id")
            text = raw.decode("latin1", "ignore").strip() if raw else ""
            return text if _REQUEST_ID_RE.match(text) else uuid.uuid4().hex

        request_id = rid_from_headers()
        state["request_id"] = request_id
        state["_started"] = start
        origin_raw = _first_header(raw_headers, b"origin")
        origin = origin_raw.decode("latin1", "ignore").strip() if origin_raw else ""
        origin_allowed = origin if origin and origin in self.config.allowed_origins else None
        client = scope.get("client") or ("unknown", 0)
        direct_host = str(client[0]) if client else "unknown"

        def base_event(status: int, code: str | None = None,
                       decision: str = "block", auth_result: str = "not_evaluated",
                       detail_code: str | None = None) -> dict[str, Any]:
            return {
                "event_type": "api_request", "request_id": request_id,
                "engine_version": self.engine_version, "policy_version": API_POLICY_V45,
                "principal_role": state.get("principal_role"),
                "principal_id": state.get("principal_id"),
                "auth_kind": state.get("auth_kind"),
                "decision": decision, "endpoint": path, "method": method,
                "status_code": status, "error_code": code,
                "authorization_result": auth_result, "threat_category": "not_evaluated",
                "policy_outcome": None,
                "latency_ms": round((time.perf_counter() - start) * 1000.0, 2),
                "source": "api_v45", "action": detail_code,
            }

        async def reject(status: int, code: str, message: str,
                         auth_result: str = "not_evaluated",
                         rate_info: dict[str, Any] | None = None,
                         retry_after: int | None = None) -> None:
            state["early_rejected"] = True
            state["response_status"] = status
            ok = self._append_audit(base_event(status, _safe_code(code), auth_result=auth_result))
            if not ok:
                status = 503
                code = "audit_unavailable"
                message = "Security audit log is unavailable; request was not allowed"
                rate_info = None
            extra: list[tuple[bytes, bytes]] = []
            if retry_after is not None:
                extra.append((b"retry-after", str(retry_after).encode()))
            await self._send_json(send, status, _error_payload(code, message, request_id),
                                  request_id, origin_allowed, rate_info, extra)

        # Header sanity: control characters and duplicate sensitive headers.
        # Reject all control characters except horizontal tab in values, and
        # any control/whitespace character in header names.
        for key, value in raw_headers:
            bad_name = any(b < 0x21 or b == 0x7f for b in key)
            bad_value = any((b < 0x20 and b != 0x09) or b == 0x7f for b in value)
            if bad_name or bad_value:
                await reject(400, "invalid_header", "Header contains invalid characters")
                return
        for name in _SENSITIVE_DUP_HEADERS:
            if len(_header_values(raw_headers, name)) > 1:
                if name == b"authorization" or name == b"x-api-key":
                    await reject(401, "duplicate_authentication_header",
                                 "Duplicate authentication headers are not accepted")
                elif name == b"content-length":
                    await reject(400, "duplicate_content_length",
                                 "Duplicate Content-Length headers are not accepted")
                elif name == b"transfer-encoding":
                    await reject(400, "invalid_transfer_encoding",
                                 "Duplicate Transfer-Encoding headers are not accepted")
                elif name == b"content-type":
                    await reject(400, "duplicate_content_type",
                                 "Duplicate Content-Type headers are not accepted")
                elif name == b"x-forwarded-for":
                    await reject(400, "invalid_forwarded_header",
                                 "Multiple X-Forwarded-For headers are not accepted")
                else:
                    await reject(400, "duplicate_header", "Duplicate security-sensitive header")
                return
        cl_values = _header_values(raw_headers, b"content-length")
        te_values = _header_values(raw_headers, b"transfer-encoding")
        if cl_values and te_values:
            await reject(400, "conflicting_framing",
                         "Content-Length and Transfer-Encoding must not both be present")
            return
        if te_values:
            te_text = te_values[0].decode("latin1", "ignore").strip().lower()
            if te_text != "chunked":
                await reject(400, "invalid_transfer_encoding", "Unsupported Transfer-Encoding")
                return
        declared_length: int | None = None
        if cl_values:
            try:
                cl_text = cl_values[0].decode("ascii").strip()
                if not cl_text.isdigit() or len(cl_text) > 12:
                    raise ValueError("bad content-length")
                declared_length = int(cl_text)
            except (ValueError, UnicodeDecodeError):
                await reject(400, "invalid_content_length", "Content-Length is invalid")
                return
            if declared_length > self.config.max_request_bytes:
                await reject(413, "request_too_large", "Request body exceeds the size limit")
                return

        # Trusted proxy resolution (X-Forwarded-For ignored from untrusted peers).
        xff_raw = _first_header(raw_headers, b"x-forwarded-for")
        xff_text = xff_raw.decode("latin1", "ignore") if xff_raw is not None else None
        try:
            client_ip = resolve_client_ip(direct_host, xff_text, self.config.trusted_proxy_networks)
        except ValueError:
            await reject(400, "invalid_forwarded_header", "X-Forwarded-For header is invalid")
            return
        state["client_ip"] = client_ip

        if method == "OPTIONS":
            if origin and origin_allowed is None:
                await reject(403, "forbidden_origin", "Origin is not allowed")
                return
            extra = [
                (b"access-control-allow-methods", b"GET, POST, OPTIONS"),
                (b"access-control-allow-headers",
                 b"Authorization, Content-Type, X-API-Key, X-Request-ID"),
                (b"access-control-max-age", b"600"),
            ]
            await self._send_json(send, 204, {}, request_id, origin_allowed, extra=extra)
            return

        body_method = method in ("POST", "PUT", "PATCH")
        if body_method:
            ce_raw = _first_header(raw_headers, b"content-encoding")
            if ce_raw is not None:
                ce_text = ce_raw.decode("latin1", "ignore").strip().lower()
                if ce_text and ce_text != "identity":
                    await reject(415, "unsupported_content_encoding",
                                 "Content encoding is not supported")
                    return

        rate_info: dict[str, Any] | None = None
        if path != "/health" and method != "OPTIONS":
            principal: PrincipalV45 | None = None
            auth_raw = _first_header(raw_headers, b"authorization")
            key_raw = _first_header(raw_headers, b"x-api-key")
            try:
                principal = self.authenticator.authenticate(
                    authorization=auth_raw.decode("latin1", "ignore") if auth_raw else None,
                    x_api_key=key_raw.decode("latin1", "ignore") if key_raw else None,
                )
            except AuthErrorV45 as exc:
                if exc.status_code >= 500:
                    await reject(exc.status_code, exc.code, exc.message, "auth_store_unavailable")
                    return
                principal = None
            except Exception:  # noqa: BLE001 - auth failure falls back to IP bucket
                principal = None
            if principal is not None:
                state["principal_role"] = principal.role
                state["principal_id"] = principal.subject
                state["auth_kind"] = principal.auth_kind
                state["preauth_principal"] = principal
                bucket_key = f"principal:{principal.auth_kind}:{principal.credential_id}"
            else:
                bucket_key = f"ip:{client_ip}"
            try:
                rate_info = await asyncio.to_thread(self.limiter.check, bucket_key)
            except Exception:  # noqa: BLE001 - limiter failure fails closed
                await reject(503, "rate_limiter_unavailable",
                             "Rate limiter store is unavailable; request was not allowed")
                return
            if not rate_info.get("allowed"):
                if rate_info.get("error"):
                    await reject(503, "rate_limiter_unavailable",
                                 "Rate limiter store is unavailable; request was not allowed")
                    return
                retry = max(1, int(math.ceil(float(rate_info.get("retry_after", 0.0)))))
                await reject(429, "rate_limit_exceeded", "Rate limit exceeded",
                             rate_info=rate_info, retry_after=retry)
                return

        body = bytearray()
        if body_method:
            while True:
                message = await receive()
                if message.get("type") == "http.disconnect":
                    return
                if message.get("type") != "http.request":
                    continue
                chunk = message.get("body") or b""
                body.extend(chunk)
                if len(body) > self.config.max_request_bytes:
                    await reject(413, "request_too_large",
                                 "Request body exceeds the size limit", rate_info=rate_info)
                    return
                if not message.get("more_body", False):
                    break
            if declared_length is not None and len(body) != declared_length:
                await reject(400, "content_length_mismatch",
                             "Declared Content-Length does not match request body",
                             rate_info=rate_info)
                return
            ct_raw = _first_header(raw_headers, b"content-type")
            # Body-less POST actions (for example admin revoke) are accepted
            # without a Content-Type. Any request carrying a body or a
            # Content-Type header must be strict application/json.
            if ct_raw is not None or len(body) > 0:
                if ct_raw is None:
                    await reject(415, "unsupported_media_type",
                                 "Content-Type must be application/json", rate_info=rate_info)
                    return
                ct_text = ct_raw.decode("latin1", "ignore").strip().lower()
                segments = [s.strip() for s in ct_text.split(";")]
                if not segments or not _JSON_CONTENT_TYPE_RE.match(segments[0]):
                    await reject(415, "unsupported_media_type",
                                 "Content-Type must be application/json", rate_info=rate_info)
                    return
                for param in segments[1:]:
                    if not param:
                        continue
                    if "=" not in param:
                        await reject(415, "unsupported_media_type",
                                     "Unsupported Content-Type parameter", rate_info=rate_info)
                        return
                    pname, pval = param.split("=", 1)
                    pname = pname.strip()
                    pval = pval.strip().strip('"')
                    if pname != "charset" or pval.lower() not in _ALLOWED_CHARSET:
                        await reject(415, "unsupported_media_type",
                                     "Unsupported Content-Type parameter", rate_info=rate_info)
                        return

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
                state["response_status"] = message.get("status")
                headers_out = _inject_headers_v45(list(message.get("headers") or []),
                                                  request_id, origin_allowed, rate_info)
                message = dict(message)
                message["headers"] = headers_out
            await send(message)

        try:
            await self.app(scope, replay_receive, send_wrapper)
        except Exception:  # noqa: BLE001 - never leak stack traces or internals
            state["error_code"] = "unhandled_exception"
            self._append_audit(base_event(500, "unhandled_exception", auth_result="internal_error"))
            if not response_started:
                status = 500
                payload = _error_payload("internal_error",
                                         "Request failed without exposing internal details", request_id)
                ok = self._append_audit(base_event(500, "internal_error", auth_result="internal_error"))
                if not ok:
                    status = 503
                    payload = _error_payload("audit_unavailable",
                                             "Security audit log is unavailable", request_id)
                await self._send_json(send, status, payload, request_id, origin_allowed, rate_info)
        else:
            status = int(state.get("response_status") or 200)
            # Successful public health probes are not security decisions and must
            # not allow an unauthenticated caller to flood the audit store.
            health_probe = path == "/health" and method == "GET" and status < 400
            if (not health_probe and not state.get("api_audited")
                    and not state.get("early_rejected")):
                self._append_audit(base_event(
                    status, state.get("error_code"), decision="allow" if status < 400 else "block",
                    auth_result="request_completed", detail_code=None,
                ))


# ---------------------------------------------------------------------------
# Secure app factory
# ---------------------------------------------------------------------------

def _get_engine_builder() -> Callable[[str], Any]:
    from .api import _build_engine
    return _build_engine


def create_secure_app_v45(engine: Any = None, engine_version: str = "4.5",
                          config: SecurityConfigV45 | None = None,
                          guard: Callable[[PrincipalV45, str, Any], bool] | None = None) -> FastAPI:
    cfg = config or SecurityConfigV45.from_env()
    registry = KeyRegistryV45(cfg.security_db_path)
    tokens = RevocableTokenAuthenticatorV45(cfg.security_db_path, cfg.secret_key,
                                            cfg.token_ttl_seconds)
    for raw_key, role in cfg.api_keys.items():
        registry.seed_hashed_key(raw_key, role)
    authenticator = AuthenticatorV45(cfg, registry, tokens)
    limiter = SharedRateLimiterV45(cfg.security_db_path, cfg.rate_limit_requests,
                                   cfg.rate_limit_window_seconds)

    engine_audit_chain = getattr(engine, "_audit_chain", None) if engine is not None else None
    cfg_audit_persistent = cfg.audit_db_path not in (None, "", ":memory:")
    engine_chain_path: str | None = None
    if engine_audit_chain is not None:
        try:
            snap = engine_audit_chain.snapshot()
            if snap.get("persistent"):
                engine_chain_path = snap.get("path")
        except Exception:  # noqa: BLE001 - an unusable engine chain is not reused
            engine_audit_chain = None
    same_configured_chain = bool(
        engine_chain_path and cfg_audit_persistent
        and os.path.abspath(str(engine_chain_path)) == os.path.abspath(str(cfg.audit_db_path))
    )
    if engine_chain_path and not same_configured_chain:
        # Do not silently rebind or inherit one engine's persistent audit path:
        # a shared engine would otherwise write app A's events into app B's chain
        # (including when app B is configured for an in-memory audit store).
        raise ValueError(
            "engine_audit_chain_conflict: supplied engine is already bound to a different "
            "persistent audit store"
        )
    if engine_audit_chain is not None and (not cfg_audit_persistent or same_configured_chain):
        audit_chain = engine_audit_chain
    else:
        # The API's explicitly configured persistent audit store is authoritative;
        # attach it to a supplied V4.5 engine so engine and API events share one chain.
        audit_chain = AuditChainV45(
            cfg.audit_db_path, hmac_key=cfg.audit_hmac_key,
            retention_days=cfg.audit_retention_days, max_events=cfg.audit_max_events,
        )
        if engine is not None and hasattr(engine, "_audit_chain"):
            engine._audit_chain = audit_chain
            engine._audit_enabled = True

    app = FastAPI(
        title="MedGuard secure API (V4.5 opt-in)",
        version=__version__,
        description=(
            "Opt-in V4.5 deployment security layer: hashed revocable keys, revocable bearer "
            "tokens, shared SQLite rate limits, trusted-proxy handling, tamper-evident redacted "
            "audit and strict request validation. Local engineering hardening only; synthetic-data "
            "research prototype, not production-ready and not a HIPAA or clinical validation claim."
        ),
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.engine = engine
    app.state.engine_version = str(engine_version)
    app.state.security_config = cfg
    app.state.audit_chain = audit_chain
    app.state.key_registry = registry
    app.state.token_authenticator = tokens
    app.state.authenticator = authenticator
    app.state.rate_limiter = limiter
    app.state.security_guard = guard
    app.state.service_instances = {
        "key_registry": registry,
        "token_authenticator": tokens,
        "rate_limiter": limiter,
    }

    def request_id_of(request: Request) -> str:
        rid = getattr(request.state, "request_id", None)
        return str(rid) if rid else uuid.uuid4().hex

    def audit_event(request: Request, *, event_type: str, status_code: int, decision: str,
                    error_code: str | None = None, authorization_result: str | None = None,
                    threat_category: str = "not_evaluated", policy_outcome: str | None = None,
                    action: str | None = None, detail_code: str | None = None,
                    count: int | None = None, principal: PrincipalV45 | None = None,
                    latency_ms: float | None = None, engine_ver: str | None = None) -> bool:
        rid = request_id_of(request)
        principal = principal or getattr(request.state, "principal", None)
        engine_value = engine_ver or str(getattr(app.state, "engine_version", API_ENGINE_VERSION))
        event = {
            "event_type": event_type, "request_id": rid,
            "engine_version": engine_value, "policy_version": API_POLICY_V45,
            "principal_id": principal.subject if principal else None,
            "principal_role": principal.role if principal else None,
            "auth_kind": principal.auth_kind if principal else None,
            "decision": decision, "endpoint": request.url.path, "method": request.method,
            "status_code": int(status_code), "error_code": error_code,
            "authorization_result": authorization_result or ("authenticated" if principal else "not_evaluated"),
            "threat_category": threat_category, "policy_outcome": policy_outcome,
            "action": action, "detail_code": detail_code, "count": count,
            "source": "api_v45",
            "latency_ms": round(float(latency_ms), 2) if latency_ms is not None else None,
        }
        try:
            audit_chain.append(event)
            request.state.api_audited = True
            return True
        except Exception:  # noqa: BLE001 - audit failure fails closed
            return False

    def get_engine() -> Any:
        if app.state.engine is None:
            try:
                built = _get_engine_builder()(str(app.state.engine_version))
                try:
                    from .engine_v45 import MedGuardEngineV45
                    if isinstance(built, MedGuardEngineV45):
                        built._audit_chain = app.state.audit_chain
                        built._audit_enabled = True
                except Exception:  # noqa: BLE001
                    pass
                app.state.engine = built
            except Exception as exc:  # noqa: BLE001
                try:
                    audit_chain.append({
                        "event_type": "startup_error", "request_id": "startup",
                        "engine_version": str(app.state.engine_version),
                        "policy_version": API_POLICY_V45, "decision": "block",
                        "error_code": "model_load_error", "source": "api_v45",
                        "threat_category": "not_evaluated",
                    })
                except Exception:  # noqa: BLE001
                    pass
                raise HTTPException(
                    status_code=503,
                    detail={"code": "engine_unavailable", "message": "Security engine is not available"},
                ) from exc
        return app.state.engine

    def require_role(required: str):
        def dependency(request: Request) -> PrincipalV45:
            rid = request_id_of(request)
            try:
                principal = authenticator.authenticate(
                    authorization=request.headers.get("authorization"),
                    x_api_key=request.headers.get("x-api-key"),
                )
            except AuthErrorV45 as exc:
                raise HTTPException(
                    status_code=exc.status_code,
                    detail={"code": exc.code, "message": exc.message},
                    headers={"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None,
                ) from exc
            request.state.principal = principal
            request.state.principal_role = principal.role
            request.state.principal_id = principal.subject
            if _ROLE_RANK.get(principal.role, 0) < _ROLE_RANK.get(required, 99):
                raise HTTPException(
                    status_code=403,
                    detail={"code": "forbidden_role",
                            "message": "Caller role is not permitted for this operation"},
                )
            return principal

        return dependency

    def check_guard(principal: PrincipalV45, action: str, payload: Any, request: Request) -> None:
        fn = app.state.security_guard
        if fn is None:
            return
        try:
            allowed = fn(principal, action, payload)
        except Exception:  # noqa: BLE001 - guard errors deny
            allowed = False
        if allowed is not True:
            raise HTTPException(
                status_code=403,
                detail={"code": "authorization_denied", "message": "Operation is not authorized"},
            )

    async def run_engine(fn: Callable[[], Any], request: Request, endpoint: str) -> Any:
        t0 = time.perf_counter()
        try:
            return await asyncio.wait_for(asyncio.to_thread(fn), timeout=cfg.request_timeout_seconds)
        except asyncio.TimeoutError as exc:
            request.state.error_code = "request_timeout"
            raise HTTPException(
                status_code=504,
                detail={"code": "request_timeout", "message": "Request processing timed out"},
            ) from exc
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed, never leak internals
            request.state.error_code = "engine_error"
            raise HTTPException(
                status_code=503,
                detail={"code": "engine_error",
                        "message": "Security engine failed; request was not allowed"},
            ) from exc

    def finalize_report(report: Any, request: Request, principal: PrincipalV45,
                        endpoint: str, latency_ms: float, engine_obj: Any) -> Any:
        rid = request_id_of(request)
        if not isinstance(report, dict):
            request.state.error_code = "invalid_engine_response"
            raise HTTPException(
                status_code=503,
                detail={"code": "invalid_engine_response",
                        "message": "Security engine returned an invalid response"},
            )
        error = report.get("error")
        if error:
            code = "engine_error"
            if isinstance(error, dict):
                raw_code = str(error.get("code") or "")
                if _ERROR_CODE_RE.match(raw_code):
                    code = raw_code
            request.state.error_code = code
            raise HTTPException(
                status_code=503,
                detail={"code": code,
                        "message": "Security engine reported a failure; request was not allowed"},
            )
        decision = str(report.get("decision") or "unknown")
        label = report.get("label") or "undetermined"
        enf = report.get("enforcement") if isinstance(report.get("enforcement"), dict) else {}
        policy_outcome = str(enf.get("action") or (report.get("policy") or {}).get("decision")
                             or decision)
        auth = report.get("authorization") if isinstance(report.get("authorization"), dict) else {}
        auth_result = str(auth.get("authorization_result") or "authenticated")
        info = report.get("engine_version")
        engine_ver = str(info) if info else str(getattr(app.state, "engine_version", API_ENGINE_VERSION))
        ok = audit_event(
            request, event_type="api_request", status_code=200, decision=decision,
            error_code=None, authorization_result=auth_result,
            threat_category=str(label)[:80], policy_outcome=policy_outcome[:80],
            principal=principal, latency_ms=latency_ms, engine_ver=engine_ver,
            action=endpoint.strip("/").replace("/", "_")[:120] or "root",
        )
        if not ok:
            request.state.api_audited = False
            request.state.error_code = "audit_unavailable"
            raise HTTPException(
                status_code=503,
                detail={"code": "audit_unavailable",
                        "message": "Security audit log is unavailable; request was not allowed"},
            )
        return report

    def engine_kwargs(engine_obj: Any, req: AnalyzeRequestV45 | DocumentRequestV45,
                      request: Request, principal: PrincipalV45) -> dict[str, Any]:
        kwargs: dict[str, Any] = {}
        try:
            from .engine_v45 import MedGuardEngineV45
            from .engine_v44 import MedGuardEngineV44
            from .engine_v4 import MedGuardEngineV4
        except Exception:  # noqa: BLE001
            return kwargs
        rid = request_id_of(request)
        if isinstance(engine_obj, MedGuardEngineV45):
            if req.requested_action is not None:
                kwargs["requested_action"] = req.requested_action
            if req.permission_level is not None:
                kwargs["permission_level"] = req.permission_level
            if req.session_id is not None:
                kwargs["session_id"] = req.session_id
            if req.document_id is not None:
                kwargs["document_id"] = req.document_id
            kwargs.update({
                "request_id": rid, "principal_id": principal.subject,
                "principal_role": principal.role, "auth_kind": principal.auth_kind,
            })
        elif isinstance(engine_obj, MedGuardEngineV44):
            if req.requested_action is not None:
                kwargs["requested_action"] = req.requested_action
            if req.permission_level is not None:
                kwargs["permission_level"] = req.permission_level
            if req.session_id is not None:
                kwargs["session_id"] = req.session_id
        elif isinstance(engine_obj, MedGuardEngineV4):
            if req.requested_action is not None:
                kwargs["requested_action"] = req.requested_action
            if req.permission_level is not None:
                kwargs["permission_level"] = req.permission_level
        return kwargs

    # -- exception handlers (all audited, fail closed) --------------------
    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict):
            code = _safe_code(detail.get("code"), "http_error")
            message = str(detail.get("message") or "Request failed")
        else:
            code, message = "http_error", str(detail or "Request failed")
        rid = request_id_of(request)
        status = int(exc.status_code)
        principal = getattr(request.state, "principal", None)
        if not getattr(request.state, "api_audited", False):
            ok = audit_event(
                request, event_type="api_request", status_code=status, decision="block",
                error_code=code, authorization_result=("authenticated" if principal else "not_evaluated"),
                principal=principal, latency_ms=(time.perf_counter() - getattr(request.state, "_started", time.perf_counter())) * 1000.0,
            )
            if not ok:
                status = 503
                code = "audit_unavailable"
                message = "Security audit log is unavailable; request was not allowed"
        return JSONResponse(
            status_code=status,
            content=_error_payload(code, message, rid),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        fields: list[str] = []
        for err in exc.errors()[:10]:
            loc = err.get("loc") or ()
            fields.append(".".join(str(x) for x in loc if isinstance(x, (str, int))))
        status = 422
        code = "validation_error"
        message = "Request validation failed"
        if not getattr(request.state, "api_audited", False):
            ok = audit_event(request, event_type="api_request", status_code=422,
                             decision="block", error_code="validation_error",
                             authorization_result="not_evaluated")
            if not ok:
                status = 503
                code = "audit_unavailable"
                message = "Security audit log is unavailable; request was not allowed"
        content: dict[str, Any] = _error_payload(code, message, request_id_of(request))
        if status == 422:
            content["error"]["fields"] = fields
        return JSONResponse(status_code=status, content=content)

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        status = 500
        code = "internal_error"
        message = "Request failed without exposing internal details"
        if not getattr(request.state, "api_audited", False):
            ok = audit_event(request, event_type="api_request", status_code=500,
                             decision="block", error_code="internal_error",
                             authorization_result="internal_error")
            if not ok:
                status = 503
                code = "audit_unavailable"
                message = "Security audit log is unavailable; request was not allowed"
        return JSONResponse(status_code=status,
                            content=_error_payload(code, message, request_id_of(request)))

    # -- public / core endpoints ------------------------------------------
    @app.get("/health")
    async def health() -> Any:
        try:
            engine_obj = get_engine()
            info = engine_obj.info() if hasattr(engine_obj, "info") else {}
            if not isinstance(info, dict) or not info:
                raise ValueError("engine info unavailable")
        except Exception:  # noqa: BLE001
            return JSONResponse(status_code=503, content={
                "status": "error",
                "error": {"code": "engine_unavailable",
                          "message": "Security engine is not available"},
            })
        try:
            key_summary = registry.summary()
            token_configured = tokens.token_configured
        except RegistryErrorV45:
            key_summary = {"total": 0, "active": 0, "revoked": 0, "available": False}
            token_configured = tokens.token_configured
        try:
            audit_snap = audit_chain.snapshot()
            audit_persistent = bool(audit_snap.get("persistent"))
        except Exception:  # noqa: BLE001
            audit_snap = {}
            audit_persistent = False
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
            "ocr_available": bool(info.get("ocr_available", False)),
            "pdf_available": bool(info.get("pdf_available", False)),
            "security": {
                "auth_required": True,
                "auth_configured": bool(key_summary.get("active", 0) > 0 or token_configured),
                "auth_store_persistent": cfg.security_db_path != ":memory:",
                "audit_enabled": True,
                "audit_persistent": audit_persistent,
                "audit_events": int(audit_snap.get("events", 0) or 0),
                "shared_rate_limit_store": cfg.security_db_path != ":memory:",
                "trusted_proxy_hops_configured": len(cfg.trusted_proxy_networks),
                "cors_allowlist_configured": bool(cfg.allowed_origins),
            },
        }

    @app.post("/analyze")
    async def analyze(req: AnalyzeRequestV45, request: Request,
                      principal: PrincipalV45 = Depends(require_role(USER_ROLE))) -> Any:
        check_guard(principal, "analyze_text", req, request)
        if not isinstance(req.text, str) or not req.text.strip():
            raise HTTPException(status_code=422,
                                detail={"code": "empty_input", "message": "Text must not be empty"})
        engine_obj = get_engine()
        t0 = time.perf_counter()
        kwargs = engine_kwargs(engine_obj, req, request, principal)
        report = await run_engine(
            lambda: engine_obj.analyze_text(
                req.text, source=req.source, trust_level=req.trust_level,
                redact_phi=req.redact_phi, **kwargs),
            request, "/analyze",
        )
        return finalize_report(report, request, principal, "/analyze",
                               (time.perf_counter() - t0) * 1000.0, engine_obj)

    @app.post("/analyze/document")
    async def analyze_document(req: DocumentRequestV45, request: Request,
                              principal: PrincipalV45 = Depends(require_role(USER_ROLE))) -> Any:
        check_guard(principal, "analyze_document", req, request)
        try:
            safe_name, _ = safe_upload_filename(req.filename, cfg.allowed_upload_extensions)
            try:
                data = base64.b64decode(req.content_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise UploadSecurityError(422, "invalid_base64",
                                          "content_base64 is not valid base64") from exc
            if len(data) > cfg.max_upload_bytes:
                raise UploadSecurityError(413, "upload_too_large",
                                          "Uploaded file exceeds the size limit")
            validate_upload_bytes(safe_name, data, cfg)
        except UploadSecurityError as exc:
            raise HTTPException(status_code=exc.status_code,
                                detail={"code": exc.code, "message": exc.message}) from exc
        engine_obj = get_engine()
        t0 = time.perf_counter()
        kwargs = engine_kwargs(engine_obj, req, request, principal)
        report = await run_engine(
            lambda: engine_obj.analyze_document(
                safe_name, data, source=req.source, trust_level=req.trust_level,
                redact_phi=req.redact_phi, **kwargs),
            request, "/analyze/document",
        )
        return finalize_report(report, request, principal, "/analyze/document",
                               (time.perf_counter() - t0) * 1000.0, engine_obj)

    # -- admin endpoints --------------------------------------------------
    def _admin_error(exc: RegistryErrorV45) -> HTTPException:
        return HTTPException(status_code=503,
                             detail={"code": "state_store_unavailable",
                                     "message": "Security state store is unavailable"})

    def _admin_audit_or_fail(request: Request, principal: PrincipalV45, action: str,
                             detail_code: str | None = None, count: int | None = None,
                             status_code: int = 200, decision: str = "allow") -> None:
        ok = audit_event(request, event_type="admin_action", status_code=status_code,
                         decision=decision, action=action, detail_code=detail_code,
                         count=count, principal=principal, authorization_result="admin_authorized")
        if not ok:
            raise HTTPException(status_code=503,
                                detail={"code": "audit_unavailable",
                                        "message": "Security audit log is unavailable; request was not allowed"})

    @app.get("/monitoring")
    async def monitoring(request: Request,
                         principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        engine_obj = app.state.engine
        engine_ver = str(app.state.engine_version)
        info: dict[str, Any] = {}
        if engine_obj is not None:
            try:
                info = engine_obj.info() if hasattr(engine_obj, "info") else {}
                engine_ver = str(info.get("engine_version", engine_ver))
            except Exception:  # noqa: BLE001
                info = {}
        try:
            registry_snap = registry.summary()
            token_snap = tokens.snapshot()
            limiter_snap = limiter.snapshot()
            audit_snap = audit_chain.snapshot()
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=503,
                                detail={"code": "state_store_unavailable",
                                        "message": "Security state store is unavailable"}) from exc
        _admin_audit_or_fail(request, principal, "monitoring_viewed")
        out: dict[str, Any] = {
            "engine_version": engine_ver,
            "policy_version": API_POLICY_V45,
            "keys": registry_snap,
            "tokens": token_snap,
            "rate_limiter": limiter_snap,
            "audit": audit_snap,
            "security": {
                "auth_required": True,
                "auth_configured": bool(registry_snap.get("active", 0) > 0 or tokens.token_configured),
                "cors_origins_configured": len(cfg.allowed_origins),
                "trusted_proxy_networks_configured": len(cfg.trusted_proxy_networks),
                "makes_no_distributed_claim": cfg.security_db_path == ":memory:" or cfg.audit_db_path == ":memory:",
            },
        }
        if isinstance(info.get("v45_hardening"), dict):
            out["v45_hardening"] = info.get("v45_hardening")
        return out

    @app.get("/admin/audit")
    async def admin_audit(request: Request, limit: int = 200, after_seq: int = 0,
                          principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        bounded = max(1, min(int(limit), cfg.max_audit_events))
        seq = max(0, int(after_seq))
        try:
            events = audit_chain.events(bounded, after_seq=seq)
            snapshot = audit_chain.snapshot()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=503,
                                detail={"code": "audit_unavailable",
                                        "message": "Security audit log is unavailable"}) from exc
        _admin_audit_or_fail(request, principal, "audit_viewed", count=len(events))
        return {"events": events, "count": len(events), "after_seq": seq,
                "audit": snapshot, "policy_version": API_POLICY_V45}

    @app.get("/admin/audit/verify")
    async def admin_audit_verify(request: Request,
                                 principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        try:
            result = audit_chain.verify()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=503,
                                detail={"code": "audit_unavailable",
                                        "message": "Security audit log is unavailable"}) from exc
        _admin_audit_or_fail(request, principal, "audit_verified",
                             count=int(result.get("checked", 0) or 0))
        return {"verification": result, "policy_version": API_POLICY_V45}

    @app.post("/admin/audit/prune")
    async def admin_audit_prune(req: PruneAuditRequest, request: Request,
                                principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        try:
            result = audit_chain.prune(retention_days=req.retention_days, max_events=req.max_events)
            verification = audit_chain.verify()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=503,
                                detail={"code": "audit_unavailable",
                                        "message": "Security audit log is unavailable"}) from exc
        pruned = int(result.get("pruned", 0) or 0)
        _admin_audit_or_fail(request, principal, "audit_pruned", count=pruned)
        return {"prune": result, "verification": verification, "policy_version": API_POLICY_V45}

    @app.post("/admin/keys")
    async def admin_create_key(req: CreateKeyRequest, request: Request,
                               principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        try:
            created = registry.create_key(role=req.role, subject=req.subject,
                                          ttl_seconds=req.ttl_seconds, label=req.label)
        except ValueError as exc:
            raise HTTPException(status_code=422,
                                detail={"code": "invalid_key_request", "message": str(exc)}) from exc
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        _admin_audit_or_fail(request, principal, "key_created",
                             detail_code=created["key_id"])
        return {"key": {k: v for k, v in created.items() if k != "raw_key"},
                "raw_key": created["raw_key"],
                "raw_key_returned_once": True,
                "policy_version": API_POLICY_V45}

    @app.get("/admin/keys")
    async def admin_list_keys(request: Request,
                              principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        try:
            keys = registry.list_keys()
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        _admin_audit_or_fail(request, principal, "keys_listed", count=len(keys))
        return {"keys": keys, "count": len(keys), "policy_version": API_POLICY_V45}

    @app.post("/admin/keys/{key_id}/revoke")
    async def admin_revoke_key(key_id: str, request: Request,
                               principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        if not _ID_RE.match(key_id):
            raise HTTPException(status_code=400,
                                detail={"code": "invalid_key_id", "message": "Invalid key identifier"})
        try:
            revoked = registry.revoke_key(key_id)
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        if not revoked:
            _admin_audit_or_fail(request, principal, "key_revoke_not_found",
                                 detail_code=key_id, status_code=404, decision="block")
            raise HTTPException(status_code=404,
                                detail={"code": "key_not_found",
                                        "message": "Key was not found or is already revoked"})
        _admin_audit_or_fail(request, principal, "key_revoked", detail_code=key_id)
        return {"key_id": key_id, "revoked": True, "policy_version": API_POLICY_V45}

    @app.post("/admin/keys/{key_id}/rotate")
    async def admin_rotate_key(key_id: str, request: Request,
                               req: RotateKeyRequest | None = None,
                               principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        if not _ID_RE.match(key_id):
            raise HTTPException(status_code=400,
                                detail={"code": "invalid_key_id", "message": "Invalid key identifier"})
        ttl = req.ttl_seconds if req is not None else None
        try:
            rotated = registry.rotate_key(key_id, ttl_seconds=ttl)
        except ValueError as exc:
            raise HTTPException(status_code=422,
                                detail={"code": "invalid_rotation_request", "message": str(exc)}) from exc
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        if rotated is None:
            raise HTTPException(status_code=404,
                                detail={"code": "key_not_found", "message": "Key was not found"})
        _admin_audit_or_fail(request, principal, "key_rotated",
                             detail_code=rotated["key_id"])
        return {"key": {k: v for k, v in rotated.items() if k != "raw_key"},
                "raw_key": rotated["raw_key"], "raw_key_returned_once": True,
                "old_key_revoked": True, "policy_version": API_POLICY_V45}

    @app.post("/admin/tokens")
    async def admin_issue_token(req: IssueTokenRequest, request: Request,
                                principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        try:
            issued = tokens.issue_token(role=req.role, subject=req.subject,
                                        ttl_seconds=req.ttl_seconds)
        except AuthErrorV45 as exc:
            raise HTTPException(status_code=exc.status_code,
                                detail={"code": exc.code, "message": exc.message}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422,
                                detail={"code": "invalid_token_request", "message": str(exc)}) from exc
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        _admin_audit_or_fail(request, principal, "token_issued", detail_code=issued["jti"])
        return {"token": issued["token"],
                "token_meta": {k: v for k, v in issued.items() if k != "token"},
                "token_returned_once": True, "policy_version": API_POLICY_V45}

    @app.post("/admin/tokens/revoke-all")
    async def admin_revoke_all_tokens(req: RevokeAllTokensRequest, request: Request,
                                      principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        try:
            count = tokens.revoke_all(subject=req.subject)
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        _admin_audit_or_fail(request, principal, "tokens_revoked_all", count=count)
        return {"revoked": count, "subject": req.subject, "policy_version": API_POLICY_V45}

    @app.post("/admin/tokens/{jti}/revoke")
    async def admin_revoke_token(jti: str, request: Request,
                                 principal: PrincipalV45 = Depends(require_role(ADMIN_ROLE))) -> Any:
        if not re.match(r"^[0-9a-f]{16,64}$", jti):
            raise HTTPException(status_code=400,
                                detail={"code": "invalid_token_id", "message": "Invalid token identifier"})
        try:
            revoked = tokens.revoke_token(jti)
        except RegistryErrorV45 as exc:
            raise _admin_error(exc) from exc
        if not revoked:
            _admin_audit_or_fail(request, principal, "token_revoke_not_found",
                                 detail_code=jti, status_code=404, decision="block")
            raise HTTPException(status_code=404,
                                detail={"code": "token_not_found",
                                        "message": "Token was not found or is already revoked"})
        _admin_audit_or_fail(request, principal, "token_revoked", detail_code=jti)
        return {"jti": jti, "revoked": True, "policy_version": API_POLICY_V45}

    app.add_middleware(_SecurityASGIMiddlewareV45, config=cfg, audit_chain=audit_chain,
                       limiter=limiter, authenticator=authenticator,
                       engine_version=str(engine_version))
    return app


__all__ = [
    "SecurityConfigV45", "PrincipalV45", "KeyRegistryV45",
    "RevocableTokenAuthenticatorV45", "AuthenticatorV45", "SharedRateLimiterV45",
    "AuthErrorV45", "RegistryErrorV45", "LimiterErrorV45",
    "AnalyzeRequestV45", "DocumentRequestV45", "CreateKeyRequest", "RotateKeyRequest",
    "IssueTokenRequest", "RevokeAllTokensRequest", "PruneAuditRequest",
    "create_secure_app_v45", "resolve_client_ip",
]
