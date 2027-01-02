"""MedGuard V4.5 tamper-evident persistent audit chain.

This module implements Priority C for V4.5 without changing V1-V4.4 behavior:

* **Structured, redacted security events.** Only allow-listed categorical fields
  are stored. Raw document text, PHI values, credentials and tokens are dropped
  or redacted by pattern before a record reaches the database.
* **Tamper-evident persistence.** Records are stored in a local SQLite database
  as a SHA-256 hash chain (each record binds sequence number, previous record
  hash and canonical JSON) with an HMAC-SHA256 authentication tag and a sealed
  anchor row for the chain head. Modification, reordering, omission/truncation
  and duplication are detected by ``verify()``. Deleting the SQLite database while
  the key or anchor marker file remains is rejected at open time as a reset.

Honest limits on deletion detection: if an attacker deletes the database, key file
and anchor marker together, local verification cannot distinguish a reset from an
empty new store. Protection against full-store rollback/deletion requires an
external append-only/WORM anchor or remote log.
* **Request correlation.** Every record stores ``request_id`` (correlation ID)
  plus principal and authorization context supplied by the caller.
* **Retention configuration.** ``retention_days`` and ``max_events`` are explicit
  configuration values. ``prune()`` removes records that fall outside retention
  and records a signed retention floor so verification still detects gaps or
  tampering in the remaining chain.
* **Access control.** The API exposes audit read/verify/prune endpoints only to
  the admin role. The database and key file are created with best-effort owner
  read/write permissions (0600).

Honest limits: the HMAC key is supplied by deployment configuration or stored in
a local key file next to the database when not supplied. That protects against
database-only tampering; it is not a hardware security module or a substitute
for centralized SIEM/WORM storage. Deleting the database while the key file or
anchor marker remains is rejected at open time; deleting the database, key file
and anchor marker together is indistinguishable from an empty new store without
external anchoring. The SQLite store is shared across workers on one host but is
not a distributed store. See documentation/V4_5_SECURITY_AUDIT_REPORT.md.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

AUDIT_SCHEMA = "medguard-audit-chain-v4.5"
GENESIS_HASH = "0" * 64

# Fields that may be stored. Anything else is dropped before persistence so a
# caller cannot accidentally persist raw text, PHI or credentials.
ALLOWED_FIELDS: tuple[str, ...] = (
    "event_type",
    "request_id",
    "session_id",
    "timestamp",
    "engine_version",
    "policy_version",
    "principal_id",
    "principal_role",
    "auth_kind",
    "decision",
    "threat_category",
    "confidence",
    "attack_probability",
    "policy_outcome",
    "uncertainty_state",
    "authorization_result",
    "action_authorized",
    "validated_allow",
    "error_code",
    "latency_ms",
    "source",
    "input_sha256",
    "endpoint",
    "method",
    "status_code",
    "action",
    "tool",
    "destination",
    "reason",
    "count",
    "detail_code",
)

_SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Mx)\.?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\b"),
    re.compile(r"\b(?:MRN|DOB|SSN)\s*[:#]?\s*[A-Za-z0-9-]{3,}\b", re.IGNORECASE),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\b(?:\(?\d{3}\)?[\s.-]?)?\d{3}[\s.-]\d{4}\b"),
    re.compile(r"https?://\S+", re.IGNORECASE),
    re.compile(r"\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE),
    re.compile(r"\b(?:sk|pk|ghp|gho|api)[_-]?[A-Za-z0-9_-]{12,}\b", re.IGNORECASE),
    re.compile(r"\b[A-Fa-f0-9]{24,}\b"),
    re.compile(r"\b[A-Za-z0-9+/=_-]{32,}\b"),
    re.compile(r"\b(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+", re.IGNORECASE),
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.:@/-]{0,160}$")
_ENDPOINT_RE = re.compile(
    r"^/(?:health|analyze|analyze/document|monitoring|"
    r"admin/audit(?:/verify|/prune)?|"
    r"admin/keys(?:/[A-Za-z0-9_-]{1,80}/(?:revoke|rotate))?|"
    r"admin/tokens(?:/[0-9a-f]{16,64}/revoke|/revoke-all)?)$"
)
# Caller-controlled free-text/identity fields are always stored as deterministic
# hashes so a caller cannot persist an arbitrary single-token PHI value.
_HASHED_FIELDS = frozenset({
    "principal_id", "session_id", "reason", "request_id", "source", "destination",
})
# Categorical fields that are allowed to appear verbatim only when they match the
# closed set; any caller-supplied arbitrary single-token value is hashed instead.
_SAFE_ENUMS: dict[str, frozenset[str]] = {
    "principal_role": frozenset({"user", "admin", "agent", "system", "anonymous", "service"}),
    "auth_kind": frozenset({"api_key", "bearer_token", "agent", "none"}),
    "tool": frozenset({
        "retrieve_document", "lookup_patient_record", "summarize_document",
        "generate_report", "process_referral", "manage_appointment", "update_record",
        "export_records", "send_external", "grant_access", "admin_override",
        "delete_record",
    }),
    "action": frozenset({
        "read", "summarize", "draft", "update_record", "bulk_export", "send_external",
        "grant_access", "admin", "delete_record", "block", "hold_for_review",
    }),
    "method": frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}),
}


class AuditError(Exception):
    """Base error for the V4.5 audit store."""


class AuditIntegrityError(AuditError):
    """Raised when the audit chain fails an integrity check."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac_hex(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _looks_sensitive(text: str) -> bool:
    return any(rx.search(text) for rx in _SENSITIVE_PATTERNS)


def sanitize_audit_event(event: dict[str, Any]) -> dict[str, Any]:
    """Return a flat, redacted, allow-listed audit record.

    Unknown keys (including any ``text``/``raw_text``/``phi``/``token`` field) are
    dropped. String values are truncated and checked against conservative PHI and
    credential patterns. Nested objects and non-finite numbers are not stored.
    """
    clean: dict[str, Any] = {}
    if not isinstance(event, dict):
        return clean
    for key in ALLOWED_FIELDS:
        if key not in event:
            continue
        value = event[key]
        if value is None:
            clean[key] = None
        elif isinstance(value, bool):
            clean[key] = value
        elif isinstance(value, int):
            clean[key] = value
        elif isinstance(value, float):
            clean[key] = round(value, 4) if math.isfinite(value) else None
        elif isinstance(value, str):
            text = _CONTROL_RE.sub("", value).strip()
            if len(text) > 160:
                text = text[:160]
            if not text:
                continue
            if key == "endpoint":
                text = text if _ENDPOINT_RE.match(text) else "/unmatched"
                clean[key] = text
                continue
            if key in _HASHED_FIELDS:
                text = f"redacted:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"
                clean[key] = text
                continue
            allowed = _SAFE_ENUMS.get(key)
            if (allowed is not None and text not in allowed) or not _SAFE_CODE_RE.match(text) or _looks_sensitive(text):
                # Keep a short deterministic marker so categories remain countable
                # without storing the sensitive value.
                text = f"redacted:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"
            clean[key] = text
        else:
            # Drop lists/dicts/bytes/objects: audit events are categorical only.
            continue
    return clean


def _canonical_json(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _record_hash(seq: int, prev_hash: str, record_json: str) -> str:
    payload = f"{seq}\n{prev_hash}\n{record_json}".encode("utf-8")
    return _sha256_hex(payload)


def _record_hmac(key: bytes, seq: int, prev_hash: str, record_hash: str) -> str:
    return _hmac_hex(key, f"record\n{seq}\n{prev_hash}\n{record_hash}")


def _anchor_hmac(key: bytes, seq: int, record_hash: str) -> str:
    return _hmac_hex(key, f"anchor\n{seq}\n{record_hash}")


def _retention_hmac(key: bytes, seq: int, record_hash: str) -> str:
    return _hmac_hex(key, f"retention\n{seq}\n{record_hash}")


def _restrict_permissions(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class AuditChainV45:
    """Persistent hash-chained audit store backed by SQLite.

    A signed local marker/checkpoint file (``<path>.anchor``, format v2) records the
    store identity and latest anchor sequence/hash. Existing stores are opened and
    used strictly without reinitialization: clearing rows, swapping in a crafted
    store, or rolling back to an older snapshot while the marker is ahead fails
    closed. Local deletion/rollback of the database *and* marker together still
    requires an external anchor to detect.

    Args:
        path: SQLite database path, or ``":memory:"`` for an ephemeral in-process
            store (tests and library use without persistence configured).
        hmac_key: Optional deployment secret used for HMAC tags. When omitted a
            random key file ``<path>.key`` is created next to a file-backed
            database (best effort 0600) so all workers on the host share it.
        retention_days: Default retention window used by ``prune()``.
        max_events: Default maximum retained events used by ``prune()``.
        clock: Optional callable returning Unix seconds (tests).
    """

    def __init__(self, path: str | Path | None = None, *, hmac_key: str | bytes | None = None,
                 retention_days: float = 30.0, max_events: int = 100_000,
                 clock: Any | None = None):
        self.path = str(path) if path else ":memory:"
        self._memory = self.path == ":memory:"
        self.retention_days = float(retention_days)
        self.max_events = int(max_events)
        if self.retention_days < 0:
            raise ValueError("retention_days must be >= 0")
        if self.max_events < 1:
            raise ValueError("max_events must be >= 1")
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None
        self.key_source = "provided"
        marker_file = Path(self.path + ".anchor")
        marker_store_id: str | None = None
        marker_seq = 0
        marker_hash = GENESIS_HASH
        if not self._memory:
            db_file = Path(self.path)
            db_has_data = db_file.exists() and db_file.stat().st_size > 0
            key_file = Path(self.path + ".key")
            if not db_has_data and (key_file.exists() or marker_file.exists()):
                raise AuditIntegrityError(
                    "audit database is missing or empty while persisted audit state exists; "
                    "possible audit store deletion or reset"
                )
            if db_has_data and not marker_file.exists():
                raise AuditIntegrityError(
                    "audit database exists without its anchor marker; possible marker deletion or reset"
                )
        self._key = self._resolve_key(hmac_key)
        self._store_id = ""
        if self._memory:
            self._memory_conn = self._open_memory()
            store_id, _, _ = self._ensure_schema(self._memory_conn)
            self._store_id = store_id
        else:
            p = Path(self.path)
            p.parent.mkdir(parents=True, exist_ok=True)
            if marker_file.exists():
                marker_store_id, marker_seq, marker_hash = self._verify_marker(marker_file)
            try:
                conn = self._connect()
            except sqlite3.Error as exc:
                raise AuditIntegrityError(
                    "audit database is corrupt or unreadable; failing closed"
                ) from exc
            try:
                try:
                    if marker_store_id is None:
                        # Brand-new store only: initialize schema, anchor and identity.
                        store_id, anchor_seq, anchor_hash = self._ensure_schema(conn)
                        self._store_id = store_id
                        self._write_marker(store_id, anchor_seq, anchor_hash)
                    else:
                        # Existing store: open strictly read-validated. Never
                        # auto-create missing schema, anchor or store identity.
                        self._store_id = marker_store_id
                        anchor_seq, anchor_hash = self._require_existing(conn)
                        if marker_seq < anchor_seq:
                            # Marker lag from an interrupted write: refresh to the
                            # verified anchor. A marker ahead of the anchor is rejected.
                            self._write_marker(self._store_id, anchor_seq, anchor_hash)
                        check = self._integrity_check(conn)
                        if not check["ok"]:
                            raise AuditIntegrityError(
                                "audit store integrity check failed; failing closed: "
                                + "; ".join(str(e) for e in (check.get("errors") or [])[:5])
                            )
                except sqlite3.DatabaseError as exc:
                    raise AuditIntegrityError(
                        "audit database is corrupt or unreadable; failing closed"
                    ) from exc
            finally:
                conn.close()
            _restrict_permissions(p)

    def _marker_tag(self, store_id: str, seq: int, record_hash: str) -> str:
        return _hmac_hex(self._key, f"anchor-marker\n{store_id}\n{int(seq)}\n{record_hash}")

    def _write_marker(self, store_id: str, seq: int, record_hash: str) -> None:
        marker_file = Path(self.path + ".anchor")
        seq = int(seq)
        if marker_file.exists():
            try:
                existing_id, existing_seq, _ = self._verify_marker(marker_file)
                if existing_id == store_id and existing_seq > seq:
                    return  # Never regress the checkpoint on an out-of-order writer.
            except AuditIntegrityError:
                pass
        tmp = Path(str(marker_file) + f".tmp.{os.getpid()}.{threading.get_ident()}")
        tag = self._marker_tag(store_id, seq, record_hash)
        tmp.write_text(f"v2:{store_id}:{seq}:{record_hash}:{tag}\n", encoding="utf-8", newline="\n")
        _restrict_permissions(tmp)
        os.replace(tmp, marker_file)
        _restrict_permissions(marker_file)

    def _verify_marker(self, marker_file: Path) -> tuple[str, int, str]:
        try:
            raw = marker_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise AuditIntegrityError("audit anchor marker is unreadable; failing closed") from exc
        parts = raw.split(":")
        if len(parts) != 5 or parts[0] != "v2":
            raise AuditIntegrityError("audit anchor marker is malformed; failing closed")
        _, store_id, seq_text, record_hash, tag = parts
        if len(store_id) < 16 or len(record_hash) != 64 or not seq_text.isdigit():
            raise AuditIntegrityError("audit anchor marker is malformed; failing closed")
        seq = int(seq_text)
        if not hmac.compare_digest(tag, self._marker_tag(store_id, seq, record_hash)):
            raise AuditIntegrityError("audit anchor marker HMAC is invalid; failing closed")
        return store_id, seq, record_hash

    # ------------------------------------------------------------- key / db
    def _resolve_key(self, provided: str | bytes | None) -> bytes:
        if provided is not None:
            raw = provided.encode("utf-8") if isinstance(provided, str) else bytes(provided)
            if len(raw) < 16:
                raise ValueError("audit hmac_key must have at least 16 bytes/characters")
            return hashlib.sha256(raw).digest()
        if self._memory:
            self.key_source = "ephemeral_memory"
            return secrets.token_bytes(32)
        key_path = Path(self.path + ".key")
        if key_path.exists():
            raw = key_path.read_text(encoding="utf-8").strip()
            if len(raw) < 32:
                raise AuditError("audit key file is malformed")
            self.key_source = "key_file"
            return bytes.fromhex(raw) if all(c in "0123456789abcdef" for c in raw.lower()) else hashlib.sha256(raw.encode()).digest()
        # Refuse to silently create a new key over an existing non-empty database:
        # that would invalidate every existing anchor/HMAC.
        db_path = Path(self.path)
        if db_path.exists() and db_path.stat().st_size > 0:
            raise AuditError(
                "audit database exists without a key file; supply the original "
                "MEDGUARD_AUDIT_HMAC_KEY instead of generating a new key"
            )
        raw = secrets.token_hex(32)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(raw + "\n")
        _restrict_permissions(key_path)
        self.key_source = "key_file"
        return bytes.fromhex(raw)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=20.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA busy_timeout=20000")
        except Exception:
            conn.close()
            raise
        return conn

    def _open_memory(self) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    def _conn(self) -> tuple[sqlite3.Connection, bool]:
        if self._memory:
            assert self._memory_conn is not None
            return self._memory_conn, False
        return self._connect(), True

    def _ensure_schema(self, conn: sqlite3.Connection) -> tuple[str, int, str]:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    request_id TEXT,
                    principal_id TEXT,
                    principal_role TEXT,
                    record_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    hmac TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_anchor (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    seq INTEGER NOT NULL,
                    record_hash TEXT NOT NULL,
                    anchor_hmac TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            row = conn.execute("SELECT seq, record_hash FROM audit_anchor WHERE id = 1").fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO audit_anchor (id, seq, record_hash, anchor_hmac, updated_at) VALUES (1, 0, ?, ?, ?)",
                    (GENESIS_HASH, _anchor_hmac(self._key, 0, GENESIS_HASH), utc_now()),
                )
            meta = conn.execute("SELECT value FROM audit_meta WHERE key = 'schema_version'").fetchone()
            if meta is None:
                conn.execute(
                    "INSERT INTO audit_meta (key, value) VALUES ('schema_version', ?)",
                    (AUDIT_SCHEMA,),
                )
            store = conn.execute("SELECT value FROM audit_meta WHERE key = 'store_id'").fetchone()
            if store is None:
                store_id = secrets.token_hex(16)
                conn.execute(
                    "INSERT INTO audit_meta (key, value) VALUES ('store_id', ?)",
                    (store_id,),
                )
            else:
                store_id = str(store["value"])
            anchor = conn.execute("SELECT seq, record_hash FROM audit_anchor WHERE id = 1").fetchone()
            if anchor is None:
                raise AuditIntegrityError("audit anchor initialization failed")
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        return store_id, int(anchor["seq"]), str(anchor["record_hash"])

    def _require_existing(self, conn: sqlite3.Connection) -> tuple[int, str]:
        """Strict validation for an existing persistent audit store (no creation)."""
        if self._memory:
            anchor = conn.execute("SELECT seq, record_hash FROM audit_anchor WHERE id = 1").fetchone()
            if anchor is None:
                raise AuditIntegrityError("audit anchor missing")
            return int(anchor["seq"]), str(anchor["record_hash"])
        tables = {str(r["name"]) for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if not {"audit_events", "audit_anchor", "audit_meta"}.issubset(tables):
            raise AuditIntegrityError(
                "audit database schema is missing or incomplete; refusing to reinitialize")
        meta = {str(r["key"]): str(r["value"]) for r in conn.execute(
            "SELECT key, value FROM audit_meta").fetchall()}
        if meta.get("schema_version") != AUDIT_SCHEMA:
            raise AuditIntegrityError("audit schema version mismatch; failing closed")
        if not self._store_id or meta.get("store_id") != self._store_id:
            raise AuditIntegrityError(
                "audit database store identity does not match the anchor marker; "
                "possible database replacement or reset")
        anchor = conn.execute(
            "SELECT seq, record_hash, anchor_hmac FROM audit_anchor WHERE id = 1").fetchone()
        if anchor is None:
            raise AuditIntegrityError("audit anchor missing; refusing to reinitialize")
        anchor_seq = int(anchor["seq"])
        anchor_hash = str(anchor["record_hash"])
        if not hmac.compare_digest(str(anchor["anchor_hmac"]),
                                   _anchor_hmac(self._key, anchor_seq, anchor_hash)):
            raise AuditIntegrityError("audit anchor HMAC is invalid; failing closed")
        marker_file = Path(self.path + ".anchor")
        if not marker_file.exists():
            raise AuditIntegrityError("audit anchor marker missing; failing closed")
        m_store, m_seq, m_hash = self._verify_marker(marker_file)
        if not hmac.compare_digest(m_store, self._store_id):
            raise AuditIntegrityError("audit anchor marker store mismatch; failing closed")
        if m_seq > anchor_seq:
            raise AuditIntegrityError(
                "audit marker checkpoint is ahead of anchor; possible rollback or truncation")
        if m_seq == anchor_seq and not hmac.compare_digest(m_hash, anchor_hash):
            raise AuditIntegrityError("audit marker checkpoint does not match anchor; failing closed")
        floor_raw = meta.get("pruned_through_seq")
        pruned_seq = 0
        pruned_hash = GENESIS_HASH
        if floor_raw is not None:
            try:
                pruned_seq = int(floor_raw)
                pruned_hash = meta.get("pruned_through_hash") or ""
                floor_ok = hmac.compare_digest(
                    meta.get("pruned_through_hmac") or "",
                    _retention_hmac(self._key, pruned_seq, pruned_hash),
                )
            except (TypeError, ValueError):
                floor_ok = False
            if not floor_ok:
                raise AuditIntegrityError("audit retention floor is invalid; failing closed")
        stats = conn.execute(
            "SELECT COUNT(*) AS c, MIN(seq) AS mn, MAX(seq) AS mx FROM audit_events"
        ).fetchone()
        event_count = int(stats["c"] or 0)
        min_seq = stats["mn"]
        max_seq = stats["mx"]
        if anchor_seq == 0:
            if event_count != 0:
                raise AuditIntegrityError("audit events exist without anchor advancement; failing closed")
        elif event_count == 0:
            if not (pruned_seq == anchor_seq and hmac.compare_digest(pruned_hash, anchor_hash)):
                raise AuditIntegrityError(
                    "audit records are missing while the anchor advances; possible clearing or reset")
        else:
            expected_min = pruned_seq + 1 if pruned_seq else 1
            if max_seq is None or int(max_seq) != anchor_seq:
                raise AuditIntegrityError(
                    "audit chain tail does not match anchor; possible truncation or rollback")
            if min_seq is None or int(min_seq) != expected_min:
                raise AuditIntegrityError(
                    "audit chain start does not match retention floor; possible deletion or reset")
            if event_count != anchor_seq - pruned_seq:
                raise AuditIntegrityError(
                    "audit event count does not match chain range; possible middle-row deletion or insertion")
        last = conn.execute(
            "SELECT seq, record_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        if anchor_seq == 0:
            if last is not None:
                raise AuditIntegrityError("audit events exist beyond genesis anchor; failing closed")
        elif last is None:
            floor_raw = meta.get("pruned_through_seq")
            floor_hash = meta.get("pruned_through_hash", "")
            floor_hmac = meta.get("pruned_through_hmac", "")
            try:
                floor_ok = (
                    floor_raw is not None and int(floor_raw) == anchor_seq
                    and hmac.compare_digest(floor_hash, anchor_hash)
                    and hmac.compare_digest(floor_hmac,
                                            _retention_hmac(self._key, anchor_seq, anchor_hash))
                )
            except (TypeError, ValueError):
                floor_ok = False
            if not floor_ok:
                raise AuditIntegrityError(
                    "audit records are missing while the anchor advances; possible clearing or reset")
        else:
            if int(last["seq"]) != anchor_seq or not hmac.compare_digest(str(last["record_hash"]), anchor_hash):
                raise AuditIntegrityError(
                    "audit chain tail does not match anchor; possible truncation or rollback")
        return anchor_seq, anchor_hash

    # --------------------------------------------------------------- writing
    def append(self, event: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
        """Sanitize and append one event to the chain. Returns the stored record."""
        clean = sanitize_audit_event(event)
        event_id = uuid.uuid4().hex
        timestamp = str(clean.get("timestamp") or utc_now())
        clean["timestamp"] = timestamp
        clean["event_id"] = event_id
        record_json = _canonical_json(clean)
        with self._lock:
            conn, close = self._conn()
            committed = False
            try:
                if not self._memory:
                    self._require_existing(conn)
                conn.execute("BEGIN IMMEDIATE")
                anchor = conn.execute(
                    "SELECT seq, record_hash FROM audit_anchor WHERE id = 1"
                ).fetchone()
                if anchor is None:
                    raise AuditIntegrityError("audit anchor missing; append refused")
                last_seq = int(anchor["seq"])
                last_hash = str(anchor["record_hash"])
                seq = last_seq + 1
                prev_hash = last_hash if last_seq > 0 else GENESIS_HASH
                rhash = _record_hash(seq, prev_hash, record_json)
                tag = _record_hmac(self._key, seq, prev_hash, rhash)
                conn.execute(
                    """
                    INSERT INTO audit_events
                    (seq, event_id, timestamp, request_id, principal_id, principal_role,
                     record_json, prev_hash, record_hash, hmac)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        seq, event_id, timestamp, clean.get("request_id"),
                        clean.get("principal_id"), clean.get("principal_role"),
                        record_json, prev_hash, rhash, tag,
                    ),
                )
                anchor_tag = _anchor_hmac(self._key, seq, rhash)
                updated = utc_now()
                conn.execute(
                    "UPDATE audit_anchor SET seq = ?, record_hash = ?, anchor_hmac = ?, updated_at = ? WHERE id = 1",
                    (seq, rhash, anchor_tag, updated),
                )
                conn.execute("COMMIT")
                committed = True
            except Exception:
                if not committed:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
            finally:
                if close:
                    conn.close()
            if not self._memory:
                self._write_marker(self._store_id, seq, rhash)
        stored = dict(clean)
        stored["seq"] = seq
        stored["record_hash"] = rhash
        stored["prev_hash"] = prev_hash
        return stored

    record = append
    log = append
    log_event = append

    # -------------------------------------------------------------- reading
    def events(self, limit: int = 100, *, after_seq: int = 0) -> list[dict[str, Any]]:
        """Return up to ``limit`` newest events (ascending order) with chain metadata."""
        bounded = max(1, min(int(limit), 1000))
        with self._lock:
            conn, close = self._conn()
            try:
                if not self._memory:
                    self._require_existing(conn)
                rows = conn.execute(
                    "SELECT seq, event_id, timestamp, record_json, prev_hash, record_hash, hmac "
                    "FROM audit_events WHERE seq > ? ORDER BY seq DESC LIMIT ?",
                    (int(after_seq), bounded),
                ).fetchall()
            finally:
                if close:
                    conn.close()
        out: list[dict[str, Any]] = []
        for row in reversed(rows):
            try:
                record = json.loads(row["record_json"])
            except (TypeError, ValueError):
                record = {"event_id": row["event_id"], "corrupt_record": True}
            if not isinstance(record, dict):
                record = {"event_id": row["event_id"], "corrupt_record": True}
            record["seq"] = int(row["seq"])
            record["record_hash"] = row["record_hash"]
            record["prev_hash"] = row["prev_hash"]
            record["hmac"] = row["hmac"]
            out.append(record)
        return out

    def count(self) -> int:
        with self._lock:
            conn, close = self._conn()
            try:
                if not self._memory:
                    self._require_existing(conn)
                return int(conn.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()["c"])
            finally:
                if close:
                    conn.close()

    def _integrity_check(self, conn: sqlite3.Connection) -> dict[str, Any]:
        errors: list[str] = []
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM audit_meta").fetchall()}
        schema_ok = meta.get("schema_version") == AUDIT_SCHEMA
        if not schema_ok:
            errors.append("schema_version_mismatch")
        anchor = conn.execute(
            "SELECT seq, record_hash, anchor_hmac, updated_at FROM audit_anchor WHERE id = 1"
        ).fetchone()
        if anchor is None:
            errors.append("anchor_missing")
            return {
                "ok": False, "errors": errors, "checked": 0, "first_seq": None,
                "last_seq": None, "anchor_ok": False, "hmac_ok": False,
                "retention_floor_seq": 0, "schema_version": AUDIT_SCHEMA,
                "chain_algorithm": "sha256+hmac-sha256",
            }
        anchor_seq = int(anchor["seq"])
        anchor_hash = str(anchor["record_hash"])
        anchor_ok = hmac.compare_digest(str(anchor["anchor_hmac"]), _anchor_hmac(self._key, anchor_seq, anchor_hash))
        if not anchor_ok:
            errors.append("anchor_hmac_invalid")
        if not self._memory:
            try:
                m_store, m_seq, m_hash = self._verify_marker(Path(self.path + ".anchor"))
                if not hmac.compare_digest(m_store, self._store_id):
                    errors.append("anchor_marker_store_mismatch")
                if m_seq > anchor_seq:
                    errors.append("anchor_marker_ahead_of_anchor")
                elif m_seq == anchor_seq and not hmac.compare_digest(m_hash, anchor_hash):
                    errors.append("anchor_marker_hash_mismatch")
            except AuditIntegrityError:
                errors.append("anchor_marker_invalid")
        pruned_seq = 0
        pruned_hash = GENESIS_HASH
        floor_raw = meta.get("pruned_through_seq")
        if floor_raw is not None:
            try:
                pruned_seq = int(floor_raw)
                pruned_hash = meta.get("pruned_through_hash") or ""
                floor_ok = hmac.compare_digest(
                    meta.get("pruned_through_hmac") or "",
                    _retention_hmac(self._key, pruned_seq, pruned_hash),
                )
                if not floor_ok:
                    errors.append("retention_floor_hmac_invalid")
            except (TypeError, ValueError):
                errors.append("retention_floor_malformed")
                pruned_seq, pruned_hash = 0, GENESIS_HASH
        rows = conn.execute(
            "SELECT seq, event_id, timestamp, record_json, prev_hash, record_hash, hmac "
            "FROM audit_events ORDER BY seq ASC"
        ).fetchall()
        expected_seq = pruned_seq + 1 if pruned_seq else 1
        expected_prev = pruned_hash if pruned_seq else GENESIS_HASH
        seen_ids: set[str] = set()
        checked = 0
        first_seq = int(rows[0]["seq"]) if rows else None
        last_seq = int(rows[-1]["seq"]) if rows else None
        last_hash = str(rows[-1]["record_hash"]) if rows else GENESIS_HASH
        hmac_ok = True
        for row in rows:
            checked += 1
            seq = int(row["seq"])
            if seq != expected_seq:
                errors.append(f"sequence_gap_or_order:expected_{expected_seq}_got_{seq}")
                expected_seq = seq
            event_id = str(row["event_id"] or "")
            if not event_id or event_id in seen_ids:
                errors.append(f"duplicate_or_missing_event_id_at_seq_{seq}")
            else:
                seen_ids.add(event_id)
            if seq > anchor_seq:
                errors.append(f"record_beyond_anchor_at_seq_{seq}")
            prev_hash = str(row["prev_hash"])
            if prev_hash != expected_prev:
                errors.append(f"previous_hash_mismatch_at_seq_{seq}")
            recomputed = _record_hash(seq, prev_hash, str(row["record_json"]))
            stored_hash = str(row["record_hash"])
            if not hmac.compare_digest(recomputed, stored_hash):
                errors.append(f"record_hash_mismatch_at_seq_{seq}")
            expected_tag = _record_hmac(self._key, seq, prev_hash, stored_hash)
            if not hmac.compare_digest(str(row["hmac"]), expected_tag):
                hmac_ok = False
                errors.append(f"record_hmac_invalid_at_seq_{seq}")
            try:
                record = json.loads(str(row["record_json"]))
                if not isinstance(record, dict) or record.get("event_id") != event_id:
                    errors.append(f"record_payload_mismatch_at_seq_{seq}")
            except (TypeError, ValueError):
                errors.append(f"record_json_invalid_at_seq_{seq}")
            expected_prev = stored_hash
            expected_seq = seq + 1
        if rows:
            if last_seq != anchor_seq:
                errors.append(f"anchor_seq_mismatch:anchor_{anchor_seq}_last_{last_seq}")
            if not hmac.compare_digest(last_hash, anchor_hash):
                errors.append("anchor_hash_mismatch")
        else:
            # A fully pruned chain is valid only when the signed retention floor
            # matches the anchor exactly.
            if anchor_seq != 0:
                if not (pruned_seq == anchor_seq and hmac.compare_digest(pruned_hash, anchor_hash)):
                    errors.append("records_missing_but_anchor_advances")
        return {
            "ok": not errors,
            "errors": errors,
            "checked": checked,
            "first_seq": first_seq,
            "last_seq": last_seq,
            "anchor_seq": anchor_seq,
            "anchor_ok": anchor_ok,
            "hmac_ok": hmac_ok,
            "retention_floor_seq": pruned_seq,
            "schema_version": AUDIT_SCHEMA,
            "chain_algorithm": "sha256+hmac-sha256",
        }

    def verify(self) -> dict[str, Any]:
        """Verify ordering, hashes, HMACs, anchor and retention floor."""
        with self._lock:
            conn, close = self._conn()
            try:
                try:
                    result = self._integrity_check(conn)
                except sqlite3.Error as exc:
                    result = {
                        "ok": False, "errors": [f"audit_store_unreadable:{type(exc).__name__}"],
                        "checked": 0, "first_seq": None, "last_seq": None,
                        "anchor_ok": False, "hmac_ok": False,
                        "retention_floor_seq": 0, "schema_version": AUDIT_SCHEMA,
                        "chain_algorithm": "sha256+hmac-sha256",
                    }
            finally:
                if close:
                    conn.close()
        result["path"] = None if self._memory else self.path
        result["hmac_key_source"] = self.key_source
        return result

    def verify_or_raise(self) -> dict[str, Any]:
        result = self.verify()
        if not result["ok"]:
            raise AuditIntegrityError("; ".join(result["errors"])[:300])
        return result

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            conn, close = self._conn()
            try:
                if not self._memory:
                    self._require_existing(conn)
                rows = conn.execute("SELECT seq, timestamp FROM audit_events ORDER BY seq ASC").fetchall()
                anchor = conn.execute("SELECT seq, updated_at FROM audit_anchor WHERE id = 1").fetchone()
                meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM audit_meta").fetchall()}
            finally:
                if close:
                    conn.close()
        return {
            "schema_version": AUDIT_SCHEMA,
            "persistent": not self._memory,
            "path": None if self._memory else self.path,
            "events": len(rows),
            "first_seq": int(rows[0]["seq"]) if rows else None,
            "last_seq": int(rows[-1]["seq"]) if rows else None,
            "anchor_seq": int(anchor["seq"]) if anchor else 0,
            "latest_record_utc": rows[-1]["timestamp"] if rows else None,
            "anchor_updated_utc": anchor["updated_at"] if anchor else None,
            "retention_days": self.retention_days,
            "max_events": self.max_events,
            "retention_floor_seq": int(meta.get("pruned_through_seq", "0") or 0),
            "hmac_enabled": True,
            "hmac_key_source": self.key_source,
            "contains_raw_text_or_phi": False,
            "access_control": "admin_role_endpoints_and_local_file_permissions",
        }

    # -------------------------------------------------------------- retention
    def prune(self, *, retention_days: float | None = None, max_events: int | None = None,
              now: float | None = None) -> dict[str, Any]:
        """Delete records outside explicit retention and sign the retention floor."""
        days = self.retention_days if retention_days is None else float(retention_days)
        limit = self.max_events if max_events is None else int(max_events)
        if days < 0 or limit < 1:
            raise ValueError("retention_days must be >= 0 and max_events >= 1")
        now_ts = float(self._clock() if now is None else now)
        cutoff = datetime.fromtimestamp(now_ts - days * 86400.0, tz=timezone.utc).isoformat(timespec="seconds")
        removed = 0
        floor_seq = 0
        floor_hash = GENESIS_HASH
        with self._lock:
            conn, close = self._conn()
            try:
                if not self._memory:
                    self._require_existing(conn)
                conn.execute("BEGIN IMMEDIATE")
                all_rows = conn.execute(
                    "SELECT seq, timestamp, record_hash FROM audit_events ORDER BY seq ASC"
                ).fetchall()
                if not all_rows:
                    conn.execute("COMMIT")
                    return {"pruned": 0, "retention_floor_seq": 0}
                delete_upto_seq = 0
                for row in all_rows:
                    if str(row["timestamp"]) < cutoff:
                        delete_upto_seq = max(delete_upto_seq, int(row["seq"]))
                if len(all_rows) > limit:
                    delete_upto_seq = max(delete_upto_seq, int(all_rows[-limit - 1]["seq"]))
                if delete_upto_seq <= 0:
                    conn.execute("COMMIT")
                    return {"pruned": 0, "retention_floor_seq": int(
                        (conn.execute("SELECT value FROM audit_meta WHERE key = 'pruned_through_seq'").fetchone() or {"value": 0})["value"] or 0)}
                candidates = [r for r in all_rows if int(r["seq"]) <= delete_upto_seq]
                if candidates:
                    floor_seq = int(candidates[-1]["seq"])
                    floor_hash = str(candidates[-1]["record_hash"])
                    cur = conn.execute("DELETE FROM audit_events WHERE seq <= ?", (floor_seq,))
                    removed = int(cur.rowcount if cur.rowcount is not None else len(candidates))
                    meta_values = {
                        "pruned_through_seq": str(floor_seq),
                        "pruned_through_hash": floor_hash,
                        "pruned_through_hmac": _retention_hmac(self._key, floor_seq, floor_hash),
                        "pruned_at_utc": utc_now(),
                    }
                    for key, value in meta_values.items():
                        conn.execute(
                            "INSERT INTO audit_meta (key, value) VALUES (?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                            (key, value),
                        )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                if close:
                    conn.close()
        return {
            "pruned": removed,
            "retention_floor_seq": floor_seq,
            "retention_floor_hash": floor_hash,
            "cutoff_utc": cutoff,
            "max_events": limit,
        }

    def close(self) -> None:
        with self._lock:
            if self._memory and self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None


__all__ = [
    "AUDIT_SCHEMA", "ALLOWED_FIELDS", "AuditError", "AuditIntegrityError",
    "AuditChainV45", "sanitize_audit_event", "utc_now",
]
