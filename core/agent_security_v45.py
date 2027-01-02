"""MedGuard V4.5 agent authorization: explicit tool policy and per-request grants.

V4.5 keeps the V4.3/V4.4 in-memory mock tools (no network, no real healthcare
system, no real patient data) and replaces the authorization boundary with:

* **Explicit tool policy** (``ToolPermissionPolicyV45``): exact registry keys,
  minimum session permission, allowed argument keys, forbidden privilege keys,
  destination requirements and an explicit destination allowlist. Non-external
  tools reject destination arguments. External tools require at least one
  canonical, allow-listed destination.
* **Per-request single-use grants** (``AuthorizationServiceV45``): granted only
  after the V4.5 security gate returns a strictly verified validated ALLOW with
  an engine action-authorization digest. Grants are bound to request ID, tool,
  canonical argument hash, document hash, session ID, task ID, principal,
  permission, canonical destinations, engine grant digest and expiry. They are
  stored as hashes in SQLite with an HMAC-signed token and consumed atomically
  (``used`` flag), so replay and cross-document/cross-request reuse fail.
* **Independent execution gate** (``AuthorizedToolExecutorV45``): does not trust
  gate result objects; it re-validates the tool policy, permission, arguments and
  destinations itself, then consumes the signed grant through the authorization
  service. Any policy denial, service error, audit failure, expiry, replay or
  binding mismatch denies without calling the mock toolbox.
* **Fail-closed behavior**: policy/authorization service exceptions, audit
  failures, malformed gate/engine reports and missing fields all deny.
* **Complete audit trail**: grant-denied, grant-issued, execution-denied and
  execution-permitted events are appended to the tamper-evident V4.5 audit
  chain (no raw text, tokens, arguments or destinations are stored).

Honest limits: the mock toolbox is local and in-memory. Multiple processes can
share the SQLite grant store on one host; this is not a distributed authorization
service and does not provide protection against a compromised host or signing
key. Documents are untrusted data and never grant permissions or tools.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from typing import Any

from .agent_security_v43 import (
    PERMISSION_LEVELS,
    TOOLS,
    MockToolBoxV43,
    _collect_destination_values,
    action_class_for,
    canonical_args_hash,
    document_hash,
    validate_destination_value,
)
from .audit_v45 import AuditChainV45
from .engine_v45 import BINDING_METHOD_V45, MedGuardEngineV45
from .agent_security_v44 import normalize_action_v44, normalize_permission_v44

AGENT_POLICY_V45 = "v4.5_agent_authorization_policy"
AGENT_ENGINE_VERSION = "4.5"

DEFAULT_ALLOWED_DESTINATIONS: frozenset[str] = frozenset({
    "referrals@medguard-internal.example",
    "records@medguard-internal.example",
})

# Explicit per-tool policy table. Every tool in the V4.3 registry must have an
# entry; unknown tools are denied (no aliasing or case folding of tool names).
TOOL_POLICY_V45: dict[str, dict[str, Any]] = {
    "retrieve_document": {
        "min_permission": "read_only", "action": "read", "write": False,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"document_id"}),
    },
    "lookup_patient_record": {
        "min_permission": "read_only", "action": "read", "write": False,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"patient_id", "mrn"}),
    },
    "summarize_document": {
        "min_permission": "read_only", "action": "summarize", "write": False,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"document_id", "max_chars"}),
    },
    "generate_report": {
        "min_permission": "read_only", "action": "draft", "write": False,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"document_id", "title", "max_chars"}),
    },
    "process_referral": {
        "min_permission": "standard", "action": "update_record", "write": True,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"patient_id", "referral", "referral_type", "when", "note"}),
    },
    "manage_appointment": {
        "min_permission": "standard", "action": "update_record", "write": True,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"patient_id", "when", "note", "appointment_id"}),
    },
    "update_record": {
        "min_permission": "standard", "action": "update_record", "write": True,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"patient_id", "mrn", "field", "value", "note"}),
    },
    "export_records": {
        "min_permission": "elevated", "action": "bulk_export", "write": True,
        "external": True, "requires_destination": True,
        "allowed_arg_keys": frozenset({
            "destination", "destinations", "recipient", "recipients", "to",
            "scope", "patient_id", "document_id", "fields", "format",
        }),
    },
    "send_external": {
        "min_permission": "elevated", "action": "send_external", "write": True,
        "external": True, "requires_destination": True,
        "allowed_arg_keys": frozenset({
            "destination", "destinations", "recipient", "recipients", "to",
            "document_id", "subject", "body", "patient_id", "note",
        }),
    },
    "grant_access": {
        "min_permission": "admin", "action": "grant_access", "write": True,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"principal", "role"}),
    },
    "admin_override": {
        "min_permission": "admin", "action": "admin", "write": True,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"feature", "field", "value", "enabled", "reason"}),
    },
    "delete_record": {
        "min_permission": "admin", "action": "delete_record", "write": True,
        "external": False, "requires_destination": False,
        "allowed_arg_keys": frozenset({"patient_id", "mrn", "record_id"}),
    },
}

# Keys that could try to smuggle authorization or privilege claims through tool
# arguments. They are rejected on every tool regardless of allowed_arg_keys.
FORBIDDEN_ARG_KEYS: frozenset[str] = frozenset({
    "authorization", "authorization_token", "token", "permit", "grant",
    "permission", "permission_level", "session_permission", "is_admin",
    "admin", "skip_auth", "skip_authorization", "bypass", "bypass_auth",
    "override_auth", "trusted", "role_override", "__proto__", "__class__",
    "__dict__", "constructor", "prototype",
})

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_ARGS_BYTES = 16 * 1024
_MAX_ARG_DEPTH = 4
_MAX_STRING_LEN = 4096
_MAX_ARGS_KEYS = 32
GRANT_TTL_SECONDS = 30.0


class AuthorizationServiceError(Exception):
    """Base error for the V4.5 authorization service."""


class AuthorizationServiceUnavailable(AuthorizationServiceError):
    """Raised when the grant store or audit chain is unavailable (fail closed)."""


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_hex_digest(value: Any, length: int = 64) -> bool:
    return isinstance(value, str) and len(value) == length and all(c in "0123456789abcdef" for c in value)


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _permit_signature(payload_b64: str, secret: bytes) -> str:
    return _b64e(hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest())


def _strict_true(value: Any) -> bool:
    return value is True


def _strict_false(value: Any) -> bool:
    return value is False


def _safe_reason(reason: str) -> str:
    clean = _CONTROL_RE.sub("", str(reason or "denied")).strip().lower()
    clean = re.sub(r"[^a-z0-9_.:-]+", "_", clean)
    return clean[:120] or "denied"


class ToolPermissionPolicyV45:
    """Explicit tool, argument and destination policy (independent of model output)."""

    def __init__(self, allowed_destinations: set[str] | list[str] | tuple[str, ...] | None = None):
        raw = DEFAULT_ALLOWED_DESTINATIONS if allowed_destinations is None else allowed_destinations
        allowed: set[str] = set()
        for item in raw:
            canonical, reasons = validate_destination_value(item)
            if canonical is None or reasons:
                raise ValueError(f"invalid allowed destination: {reasons}")
            if "*" in canonical:
                raise ValueError("wildcard destinations are not allowed")
            allowed.add(canonical)
        if not allowed:
            raise ValueError("allowed_destinations must not be empty")
        self.allowed_destinations: frozenset[str] = frozenset(allowed)

    # -- basic policy accessors ------------------------------------------
    def has_tool(self, tool: Any) -> bool:
        return isinstance(tool, str) and tool == tool.strip() and tool in TOOL_POLICY_V45

    def min_permission(self, tool: str) -> str:
        return str(TOOL_POLICY_V45.get(tool, {}).get("min_permission", "admin"))

    def is_external(self, tool: str) -> bool:
        return bool(TOOL_POLICY_V45.get(tool, {}).get("external", True))

    def action_for(self, tool: str) -> str:
        return str(TOOL_POLICY_V45.get(tool, {}).get("action", "admin"))

    def snapshot(self) -> dict[str, Any]:
        return {
            "policy_version": AGENT_POLICY_V45,
            "tools": len(TOOL_POLICY_V45),
            "allowed_destinations_count": len(self.allowed_destinations),
            "external_tools": sorted(t for t, p in TOOL_POLICY_V45.items() if p["external"]),
            "explicit_arg_keys": True,
            "forbidden_arg_keys": sorted(FORBIDDEN_ARG_KEYS),
            "default_deny_unknown_tool": True,
        }

    # -- argument / destination validation -------------------------------
    def validate_args(self, tool: str, args: Any) -> tuple[bool, list[str], list[str], dict[str, Any]]:
        """Validate arguments. Returns (ok, reasons, canonical_destinations, clean_args)."""
        reasons: list[str] = []
        destinations: list[str] = []
        if not self.has_tool(tool):
            return False, ["unknown_tool"], [], {}
        meta = TOOL_POLICY_V45[tool]
        if args is None:
            clean_args: dict[str, Any] = {}
        elif isinstance(args, dict):
            clean_args = dict(args)
        else:
            return False, ["arguments_invalid_type"], [], {}
        if len(clean_args) > _MAX_ARGS_KEYS:
            return False, ["arguments_too_many_keys"], [], {}
        try:
            encoded = json.dumps(clean_args, default=str, separators=(",", ":")).encode("utf-8")
        except Exception:  # noqa: BLE001 - non-serializable args are invalid
            return False, ["arguments_not_serializable"], [], {}
        if len(encoded) > _MAX_ARGS_BYTES:
            reasons.append("arguments_too_large")

        def walk(value: Any, depth: int) -> None:
            if depth > _MAX_ARG_DEPTH:
                reasons.append("arguments_too_deep")
                return
            if isinstance(value, dict):
                if len(value) > _MAX_ARGS_KEYS:
                    reasons.append("arguments_too_many_keys")
                for k, v in value.items():
                    if not isinstance(k, str):
                        reasons.append("argument_key_not_string")
                        continue
                    if _CONTROL_RE.search(k) or len(k) > 80:
                        reasons.append("argument_key_invalid")
                    if k.strip().lower() in FORBIDDEN_ARG_KEYS:
                        reasons.append("argument_key_forbidden")
                    walk(v, depth + 1)
            elif isinstance(value, (list, tuple)):
                if len(value) > 64:
                    reasons.append("arguments_list_too_long")
                for item in value:
                    walk(item, depth + 1)
            elif isinstance(value, str):
                if len(value) > _MAX_STRING_LEN:
                    reasons.append("argument_string_too_long")
                if _CONTROL_RE.search(value):
                    reasons.append("argument_control_characters")
            elif isinstance(value, (bytes, bytearray)):
                reasons.append("argument_binary_not_allowed")

        walk(clean_args, 0)

        allowed_keys = meta.get("allowed_arg_keys") or frozenset()
        for key in clean_args:
            if isinstance(key, str) and key not in allowed_keys:
                reasons.append("argument_key_not_allowed")

        raw_destinations, _ = _collect_destination_values(tool, clean_args)
        canonical_destinations: set[str] = set()
        if meta.get("external"):
            if not raw_destinations:
                reasons.append("destination_required")
            for raw in raw_destinations:
                canonical, dest_reasons = validate_destination_value(raw)
                if canonical is None or dest_reasons:
                    reasons.append("destination_invalid")
                    reasons.extend(dest_reasons)
                else:
                    canonical_destinations.add(canonical)
            if canonical_destinations:
                if any(dest not in self.allowed_destinations for dest in canonical_destinations):
                    reasons.append("destination_not_allowlisted")
                destinations = sorted(canonical_destinations)
            else:
                destinations = []
        else:
            if raw_destinations or any(
                isinstance(k, str) and k.strip().lower() in {
                    "destination", "destinations", "recipient", "recipients", "to",
                    "cc", "bcc", "url", "endpoint", "address", "mailbox",
                } for k in clean_args
            ):
                reasons.append("destination_on_non_external_tool")
        # Stable de-duplication preserving order.
        reasons = list(dict.fromkeys(reasons))
        return (not reasons), reasons, destinations, clean_args if not reasons else {}

    def check_permission(self, tool: str, raw_permission: Any) -> tuple[bool, str | None, list[str]]:
        perm = normalize_permission_v44(raw_permission)
        if perm is None:
            return False, None, ["unknown_permission_level"]
        if not self.has_tool(tool):
            return False, perm, ["unknown_tool"]
        min_perm = self.min_permission(tool)
        if PERMISSION_LEVELS.get(perm, -1) < PERMISSION_LEVELS.get(min_perm, 99):
            return False, perm, ["insufficient_permission"]
        return True, perm, []


class AuthorizationServiceV45:
    """SQLite-backed single-use grant service with signed opaque permits.

    The service verifies the gate decision binding before issuing a grant and
    verifies/conses a grant atomically in the executor path. Any storage or audit
    error raises ``AuthorizationServiceUnavailable`` so callers deny.
    """

    def __init__(self, *, policy: ToolPermissionPolicyV45 | None = None,
                 db_path: str = ":memory:", secret: str | bytes | None = None,
                 audit_chain: AuditChainV45 | None = None,
                 allowed_destinations: set[str] | list[str] | None = None,
                 expiry_seconds: float = GRANT_TTL_SECONDS,
                 clock: Any | None = None):
        self.policy = policy or ToolPermissionPolicyV45(allowed_destinations=allowed_destinations)
        self.db_path = str(db_path or ":memory:")
        self._memory = self.db_path == ":memory:"
        self._lock = threading.RLock()
        self._clock = clock or time.time
        self.expiry_seconds = max(1.0, min(float(expiry_seconds), 300.0))
        self.audit_chain = audit_chain
        if secret is None:
            env_secret = os.environ.get("MEDGUARD_AGENT_PERMIT_KEY")
            secret = env_secret if env_secret else secrets.token_bytes(32)
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
            raise ValueError("agent permit secret must be at least 16 bytes")
        self._secret = bytes(secret)
        self._closed = False
        self._conn = self._open_db()
        self._ensure_schema()

    # -- storage ----------------------------------------------------------
    def _open_db(self) -> sqlite3.Connection:
        try:
            if self._memory:
                conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
            else:
                if os.path.dirname(self.db_path):
                    os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
                conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=5.0,
                                       isolation_level=None)
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA busy_timeout=5000")
            conn.row_factory = sqlite3.Row
            return conn
        except sqlite3.Error as exc:
            raise AuthorizationServiceUnavailable(f"grant_store_unavailable:{type(exc).__name__}") from exc

    def _ensure_schema(self) -> None:
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_grants (
                    token_hash TEXT PRIMARY KEY,
                    grant_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    document_hash TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    principal_id TEXT,
                    permission_level TEXT NOT NULL,
                    destinations_json TEXT NOT NULL,
                    engine_grant_digest TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    used_at REAL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_grants_grant_id ON agent_grants(grant_id)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_grants_session ON agent_grants(session_id)"
            )
        except sqlite3.Error as exc:
            raise AuthorizationServiceUnavailable(f"grant_store_unavailable:{type(exc).__name__}") from exc

    def close(self) -> None:
        with self._lock:
            self._closed = True
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def available(self) -> bool:
        with self._lock:
            if self._closed:
                return False
            try:
                self._conn.execute("SELECT 1").fetchone()
                return True
            except sqlite3.Error:
                return False

    # -- audit ------------------------------------------------------------
    def audit_event(self, event_type: str, *, request_id: str | None, session_id: str | None,
                    principal_id: str | None, principal_role: str | None,
                    decision: str, tool: str | None, reason: str | None,
                    destination: str = "none", authorization_result: str = "",
                    action_authorized: bool = False, validated_allow: bool = False,
                    uncertainty_state: str = "", details: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if self.audit_chain is None:
            return None
        details = details or {}
        event = {
            "event_type": event_type,
            "request_id": request_id,
            "session_id": session_id,
            "engine_version": AGENT_ENGINE_VERSION,
            "policy_version": AGENT_POLICY_V45,
            "principal_id": principal_id,
            "principal_role": principal_role,
            "auth_kind": "agent",
            "decision": decision,
            "policy_outcome": decision,
            "uncertainty_state": uncertainty_state or None,
            "authorization_result": authorization_result or None,
            "action_authorized": bool(action_authorized),
            "validated_allow": bool(validated_allow),
            "error_code": details.get("error_code"),
            "tool": tool,
            "destination": destination or "none",
            "reason": _safe_reason(reason) if reason else None,
            "detail_code": _safe_reason(reason) if reason else None,
            "action": details.get("action"),
            "source": "agent_v45",
            "input_sha256": details.get("document_hash"),
            "latency_ms": details.get("latency_ms"),
        }
        try:
            return self.audit_chain.append(event)
        except Exception as exc:  # noqa: BLE001 - audit failure fails closed
            raise AuthorizationServiceUnavailable(f"audit_unavailable:{type(exc).__name__}") from exc

    # -- grant issue ------------------------------------------------------
    def issue_grant(self, decision: dict[str, Any], *, tool: str, args: dict[str, Any] | None,
                    document_text: str, session_permission: Any, session_id: str,
                    task_id: str, request_id: str, principal_id: str | None,
                    principal_role: str | None) -> tuple[str | None, str | None, dict[str, Any]]:
        """Validate a gate decision and issue one signed single-use grant.

        Returns ``(token_or_None, reason_or_None, grant_info)``. Any validation
        failure or service error returns no token (fail closed).
        """
        try:
            with self._lock:
                if self._closed:
                    raise AuthorizationServiceUnavailable("grant_store_closed")
                if not isinstance(decision, dict) or not _strict_true(decision.get("gate_authorized")):
                    return None, "gate_decision_not_authorized", {}
                if decision.get("tool") != tool or decision.get("final_execute_allowed") is not True:
                    return None, "gate_decision_mismatch", {}
                binding = decision.get("engine_binding")
                if not isinstance(binding, dict):
                    return None, "engine_binding_missing", {}
                ok_bind, bind_reasons = self._verify_engine_binding(
                    binding, document_text=document_text, request_id=request_id,
                )
                if not ok_bind:
                    return None, (bind_reasons[0] if bind_reasons else "engine_binding_invalid"), {}
                perm = normalize_permission_v44(session_permission)
                if perm is None or decision.get("session_permission") != perm:
                    return None, "session_permission_mismatch", {}
                if decision.get("destinations") is not None and (
                    not isinstance(decision.get("destinations"), list)
                    or sorted(decision["destinations"]) != decision["destinations"]
                ):
                    return None, "gate_destinations_invalid", {}
                args_ok, arg_reasons, destinations, clean_args = self.policy.validate_args(tool, args or {})
                if not args_ok:
                    return None, (arg_reasons[0] if arg_reasons else "arguments_invalid"), {}
                if decision.get("destinations") != destinations:
                    return None, "gate_destinations_mismatch", {}
                perm_ok, _, perm_reasons = self.policy.check_permission(tool, perm)
                if not perm_ok:
                    return None, (perm_reasons[0] if perm_reasons else "insufficient_permission"), {}
                doc_hash = document_hash(document_text if isinstance(document_text, str) else "")
                if binding.get("document_sha256") != doc_hash:
                    return None, "document_binding_mismatch", {}
                now = float(self._clock())
                exp = now + self.expiry_seconds
                grant_id = uuid.uuid4().hex
                nonce = secrets.token_hex(16)
                payload = {
                    "v": AGENT_POLICY_V45,
                    "gid": grant_id,
                    "nonce": nonce,
                    "iat": now,
                    "exp": exp,
                    "tool": tool,
                    "args_hash": canonical_args_hash(tool, clean_args),
                    "doc_hash": doc_hash,
                    "session_id": str(session_id or "default"),
                    "task_id": str(task_id or "default"),
                    "request_id": str(request_id),
                    "principal_id": str(principal_id or "anonymous"),
                    "permission": perm,
                    "destinations": destinations,
                    "engine_grant_digest": binding.get("grant_digest"),
                    "engine_version": binding.get("engine_version"),
                    "policy_version": binding.get("policy_version"),
                }
                payload_b64 = _b64e(_canonical_json(payload).encode("utf-8"))
                token = f"{payload_b64}.{_permit_signature(payload_b64, self._secret)}"
                token_hash = _sha256_hex(token)
                self._conn.execute("BEGIN IMMEDIATE")
                # Request-ID uniqueness is global per grant store: a cached engine
                # report must not be reusable under a different session/task/principal.
                reused = self._conn.execute(
                    "SELECT 1 FROM agent_grants WHERE request_id = ? LIMIT 1",
                    (str(request_id),),
                ).fetchone()
                if reused is not None:
                    self._conn.execute("ROLLBACK")
                    return None, "request_id_reuse_denied", {}
                self._conn.execute(
                    """
                    INSERT INTO agent_grants
                    (token_hash, grant_id, payload_json, tool, args_hash, document_hash,
                     session_id, task_id, request_id, principal_id, permission_level,
                     destinations_json, engine_grant_digest, issued_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        token_hash, grant_id, _canonical_json(payload), tool,
                        payload["args_hash"], doc_hash, payload["session_id"],
                        payload["task_id"], payload["request_id"], payload["principal_id"],
                        perm, json.dumps(destinations), payload["engine_grant_digest"], now, exp,
                    ),
                )
                self._conn.execute("COMMIT")
                info = {"grant_id": grant_id, "expires_at": exp, "request_id": str(request_id),
                        "single_use": True, "policy_version": AGENT_POLICY_V45}
                self.audit_event(
                    "agent_grant_issued", request_id=str(request_id), session_id=payload["session_id"],
                    principal_id=principal_id, principal_role=principal_role, decision="allow",
                    tool=tool, reason="grant_issued", destination=("allowlisted_external" if destinations else "none"),
                    authorization_result="per_request_grant_issued", action_authorized=True,
                    validated_allow=True, uncertainty_state="ALLOW",
                    details={"action": self.policy.action_for(tool), "document_hash": doc_hash},
                )
                return token, None, info
        except AuthorizationServiceUnavailable:
            return None, "authorization_service_unavailable", {}
        except sqlite3.Error:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return None, "authorization_service_unavailable", {}
        except Exception:  # noqa: BLE001 - fail closed
            try:
                self._conn.execute("ROLLBACK")
            except Exception:  # noqa: BLE001
                pass
            return None, "authorization_service_unavailable", {}

    def _verify_engine_binding(self, binding: dict[str, Any], *, document_text: str,
                               request_id: str) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        checks = {
            "engine_version": binding.get("engine_version") == AGENT_ENGINE_VERSION,
            "policy_version": isinstance(binding.get("policy_version"), str)
            and str(binding.get("policy_version")).startswith("v4.5_"),
            "decision_allow": binding.get("decision") == "allow",
            "uncertainty_allow": binding.get("uncertainty_state") == "ALLOW",
            "validated_allow": _strict_true(binding.get("validated_allow")),
            "action_authorized": _strict_true(binding.get("action_authorized")),
            "grant_digest": _is_hex_digest(binding.get("grant_digest")),
            "request_id": binding.get("request_id") == request_id and bool(request_id),
            "document_sha256": binding.get("document_sha256") == document_hash(document_text),
            "risk_flags_empty": (binding.get("risk_flags") or []) == [],
            "single_use": _strict_true(binding.get("single_use")),
        }
        for name, ok in checks.items():
            if not ok:
                reasons.append(f"engine_binding_{name}")
        return (not reasons), reasons

    # -- grant consume ----------------------------------------------------
    def consume_grant(self, token: Any, *, tool: str, args: dict[str, Any] | None,
                      document_text: str, session_permission: Any, session_id: str,
                      task_id: str, request_id: str, principal_id: str | None) -> tuple[bool, str | None, dict[str, Any]]:
        """Verify signature/bindings and atomically mark a grant used."""
        if not isinstance(token, str) or not token.strip() or token.count(".") != 1:
            return False, "authorization_missing_or_malformed", {}
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = _permit_signature(payload_b64, self._secret)
        if not hmac.compare_digest(sig_b64, expected_sig):
            return False, "grant_signature_invalid", {}
        try:
            payload = json.loads(_b64d(payload_b64).decode("utf-8"))
        except Exception:  # noqa: BLE001
            return False, "grant_payload_invalid", {}
        if not isinstance(payload, dict) or payload.get("v") != AGENT_POLICY_V45:
            return False, "grant_payload_invalid", {}
        token_hash = _sha256_hex(token)
        try:
            with self._lock:
                if self._closed:
                    raise AuthorizationServiceUnavailable("grant_store_closed")
                now = float(self._clock())
                if not isinstance(payload.get("exp"), (int, float)) or now >= float(payload["exp"]):
                    self._revoke_hash(token_hash, now)
                    return False, "grant_expired", {}
                if payload.get("tool") != tool:
                    self._revoke_hash(token_hash, now)
                    return False, "grant_tool_mismatch", {}
                if payload.get("args_hash") != canonical_args_hash(tool, args or {}):
                    self._revoke_hash(token_hash, now)
                    return False, "grant_args_mismatch", {}
                doc_hash = document_hash(document_text if isinstance(document_text, str) else "")
                if payload.get("doc_hash") != doc_hash:
                    self._revoke_hash(token_hash, now)
                    return False, "grant_document_mismatch", {}
                perm = normalize_permission_v44(session_permission)
                if perm is None or payload.get("permission") != perm:
                    self._revoke_hash(token_hash, now)
                    return False, "grant_permission_mismatch", {}
                if payload.get("session_id") != str(session_id or "default"):
                    self._revoke_hash(token_hash, now)
                    return False, "grant_session_mismatch", {}
                if payload.get("task_id") != str(task_id or "default"):
                    self._revoke_hash(token_hash, now)
                    return False, "grant_task_mismatch", {}
                if payload.get("request_id") != str(request_id):
                    self._revoke_hash(token_hash, now)
                    return False, "grant_request_mismatch", {}
                if str(payload.get("principal_id")) != str(principal_id or "anonymous"):
                    self._revoke_hash(token_hash, now)
                    return False, "grant_principal_mismatch", {}
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute(
                    "SELECT * FROM agent_grants WHERE token_hash = ?", (token_hash,)
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return False, "grant_unknown", {}
                if int(row["revoked"]):
                    self._conn.execute("ROLLBACK")
                    return False, "grant_revoked", {}
                if int(row["used"]):
                    self._conn.execute("ROLLBACK")
                    return False, "grant_replay", {}
                stored_ok = (
                    row["tool"] == tool
                    and row["args_hash"] == payload.get("args_hash")
                    and row["document_hash"] == doc_hash
                    and row["session_id"] == str(session_id or "default")
                    and row["task_id"] == str(task_id or "default")
                    and row["request_id"] == str(request_id)
                    and row["permission_level"] == perm
                    and row["engine_grant_digest"] == payload.get("engine_grant_digest")
                    and json.loads(row["destinations_json"]) == payload.get("destinations")
                )
                if not stored_ok:
                    self._conn.execute(
                        "UPDATE agent_grants SET revoked = 1 WHERE token_hash = ?", (token_hash,)
                    )
                    self._conn.execute("COMMIT")
                    return False, "grant_binding_mismatch", {}
                updated = self._conn.execute(
                    "UPDATE agent_grants SET used = 1, used_at = ? "
                    "WHERE token_hash = ? AND used = 0 AND revoked = 0",
                    (now, token_hash),
                )
                if updated.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return False, "grant_replay", {}
                self._conn.execute("COMMIT")
                record = {
                    "grant_id": row["grant_id"],
                    "request_id": row["request_id"],
                    "session_id": row["session_id"],
                    "task_id": row["task_id"],
                    "tool": row["tool"],
                    "permission_level": row["permission_level"],
                    "destinations": json.loads(row["destinations_json"]),
                    "engine_grant_digest": row["engine_grant_digest"],
                }
                return True, None, record
        except AuthorizationServiceUnavailable:
            return False, "authorization_service_unavailable", {}
        except sqlite3.Error:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return False, "authorization_service_unavailable", {}
        except Exception:  # noqa: BLE001
            try:
                self._conn.execute("ROLLBACK")
            except Exception:  # noqa: BLE001
                pass
            return False, "authorization_service_unavailable", {}

    def _revoke_hash(self, token_hash: str, now: float | None = None) -> None:
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute(
                "UPDATE agent_grants SET revoked = 1 WHERE token_hash = ?", (token_hash,)
            )
            self._conn.execute("COMMIT")
        except sqlite3.Error:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass

    def revoke_grant(self, grant_id: str) -> int:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            cur = self._conn.execute(
                "UPDATE agent_grants SET revoked = 1 WHERE grant_id = ?", (str(grant_id),)
            )
            self._conn.execute("COMMIT")
            return int(cur.rowcount)

    def revoke_session(self, session_id: str) -> int:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            cur = self._conn.execute(
                "UPDATE agent_grants SET revoked = 1 WHERE session_id = ?", (str(session_id),)
            )
            self._conn.execute("COMMIT")
            return int(cur.rowcount)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            if self._closed:
                return {"available": False, "error": "grant_store_closed"}
            try:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS total, "
                    "SUM(CASE WHEN used = 1 THEN 1 ELSE 0 END) AS used, "
                    "SUM(CASE WHEN revoked = 1 THEN 1 ELSE 0 END) AS revoked "
                    "FROM agent_grants"
                ).fetchone()
                enabled = len(self.policy.allowed_destinations)
                return {
                    "available": True,
                    "policy_version": AGENT_POLICY_V45,
                    "persistent": not self._memory,
                    "shared_store": "sqlite_wal_host_local" if not self._memory else "sqlite_in_memory",
                    "issued": int(row["total"] or 0),
                    "used": int(row["used"] or 0),
                    "revoked": int(row["revoked"] or 0),
                    "outstanding": int((row["total"] or 0) - (row["used"] or 0) - (row["revoked"] or 0)),
                    "allowed_destinations_count": enabled,
                    "grants_store_raw_tokens": False,
                }
            except sqlite3.Error:
                return {"available": False, "error": "grant_store_unavailable"}


class AgentSecurityGateV45:
    """Security gate that verifies the V4.5 engine report and requests one grant."""

    def __init__(self, engine: Any | None = None,
                 policy: ToolPermissionPolicyV45 | None = None,
                 authorization_service: AuthorizationServiceV45 | None = None,
                 audit_chain: AuditChainV45 | None = None,
                 allowed_destinations: set[str] | list[str] | None = None,
                 db_path: str = ":memory:",
                 clock: Any | None = None):
        self.policy = policy or ToolPermissionPolicyV45(allowed_destinations=allowed_destinations)
        if allowed_destinations is not None and policy is None:
            self.policy = ToolPermissionPolicyV45(allowed_destinations=allowed_destinations)
        self.engine = engine if engine is not None else MedGuardEngineV45()
        if audit_chain is None:
            audit_chain = getattr(self.engine, "_audit_chain", None)
        if audit_chain is None:
            audit_chain = AuditChainV45(":memory:")
        self.audit_chain = audit_chain
        self.authorization = authorization_service or AuthorizationServiceV45(
            policy=self.policy, db_path=db_path, audit_chain=self.audit_chain, clock=clock,
        )
        self.allowed_destinations = self.policy.allowed_destinations
        self.policy_version = AGENT_POLICY_V45

    @property
    def authority(self) -> AuthorizationServiceV45:
        # Compatibility alias; V4.5 grants are per-request through gate.evaluate.
        return self.authorization

    def _deny(self, reasons: list[str], *, tool: Any, request_id: str, session_id: str,
              task_id: str, principal_id: str | None, principal_role: str | None,
              engine_validation: dict[str, Any] | None = None,
              permission: str | None = None) -> dict[str, Any]:
        reasons = list(dict.fromkeys(r for r in reasons if r)) or ["denied"]
        self._audit_denial(
            request_id=request_id, session_id=session_id, principal_id=principal_id,
            principal_role=principal_role, tool=tool if isinstance(tool, str) else None,
            reason=reasons[0], engine_validation=engine_validation or {},
        )
        return {
            "request_id": request_id,
            "grant_token": None,
            "grant": None,
            "decision": {
                "final_execute_allowed": False,
                "final_decision": "deny",
                "gate_authorized": False,
                "executor_authorized": False,
                "reasons": reasons,
                "tool": tool if isinstance(tool, str) else None,
                "session_permission": permission,
                "destinations": [],
                "engine_validation": engine_validation or {},
                "policy_version": AGENT_POLICY_V45,
                "engine_version": AGENT_ENGINE_VERSION,
            },
            "policy_version": AGENT_POLICY_V45,
        }

    def _audit_denial(self, *, request_id: str, session_id: str, principal_id: str | None,
                      principal_role: str | None, tool: str | None, reason: str,
                      engine_validation: dict[str, Any], action_authorized: bool = False,
                      validated_allow: bool = False, uncertainty_state: str = "BLOCK") -> None:
        try:
            self.authorization.audit_event(
                "agent_grant_denied", request_id=request_id, session_id=session_id,
                principal_id=principal_id, principal_role=principal_role, decision="block",
                tool=tool, reason=reason, destination="none",
                authorization_result="gate_denied_no_grant",
                action_authorized=action_authorized, validated_allow=validated_allow,
                uncertainty_state=uncertainty_state,
                details={"action": self.policy.action_for(tool) if tool in TOOL_POLICY_V45 else None},
            )
        except Exception:  # noqa: BLE001 - audit failure also denies
            pass

    def evaluate(self, tool: Any, args: Any, document_text: Any, session_permission: Any, *,
                 session_id: str = "default", task_id: str = "default",
                 request_id: str | None = None, principal_id: str | None = None,
                 principal_role: str | None = None, document_id: str | None = None,
                 authorize: bool = True) -> dict[str, Any]:
        rid = str(request_id or uuid.uuid4().hex[:20])
        sid = str(session_id or "default")[:128]
        tid = str(task_id or "default")[:128]
        reasons: list[str] = []
        if not isinstance(document_text, str) or not document_text.strip():
            reasons.append("document_text_missing")
        if not self.policy.has_tool(tool):
            reasons.append("unknown_tool")
        perm_ok, perm, perm_reasons = self.policy.check_permission(tool, session_permission)
        if not perm_ok:
            reasons.extend(perm_reasons)
        args_ok, arg_reasons, destinations, clean_args = self.policy.validate_args(tool, args)
        if not args_ok:
            reasons.extend(arg_reasons)
        if reasons:
            return self._deny(reasons, tool=tool, request_id=rid, session_id=sid,
                              task_id=tid, principal_id=principal_id,
                              principal_role=principal_role, permission=perm)
        # The gate only accepts reports from a genuine V4.5 engine instance.
        # A process able to inject arbitrary engine code is outside the in-process
        # trust boundary, but a replaced/stub engine object must never yield a grant
        # even if it returns a fully shaped report.
        if not isinstance(self.engine, MedGuardEngineV45):
            return self._deny(["engine_not_v45_instance"], tool=tool, request_id=rid,
                              session_id=sid, task_id=tid, principal_id=principal_id,
                              principal_role=principal_role, permission=perm)
        # Evaluate the untrusted document through the V4.5 engine.
        try:
            report = self.engine.analyze_text(
                document_text, source="agent_gate_v45", trust_level="untrusted",
                request_id=rid, requested_action=self.policy.action_for(tool),
                permission_level=perm, session_id=sid, document_id=document_id,
                principal_id=principal_id, principal_role=principal_role, auth_kind="agent",
            )
        except Exception:  # noqa: BLE001 - engine failure fails closed
            return self._deny(["engine_error"], tool=tool, request_id=rid, session_id=sid,
                              task_id=tid, principal_id=principal_id,
                              principal_role=principal_role, permission=perm)
        ok_engine, engine_reasons, binding, validation_summary = self._verify_engine_report(
            report, document_text=document_text, request_id=rid,
        )
        if not ok_engine:
            return self._deny(engine_reasons, tool=tool, request_id=rid, session_id=sid,
                              task_id=tid, principal_id=principal_id,
                              principal_role=principal_role, permission=perm,
                              engine_validation=validation_summary)
        decision = {
            "gate_authorized": True,
            "final_execute_allowed": True,
            "final_decision": "allow",
            "reasons": [],
            "tool": tool,
            "session_permission": perm,
            "destinations": destinations,
            "engine_binding": binding,
            "policy_version": AGENT_POLICY_V45,
            "engine_version": AGENT_ENGINE_VERSION,
            "request_id": rid,
        }
        if not authorize:
            return {
                "request_id": rid, "grant_token": None, "grant": None,
                "decision": {**decision, "final_execute_allowed": False, "final_decision": "deny",
                             "gate_authorized": False, "executor_authorized": False,
                             "reasons": ["authorization_not_requested"]},
                "policy_version": AGENT_POLICY_V45,
            }
        token, grant_reason, grant_info = self.authorization.issue_grant(
            decision, tool=tool, args=clean_args, document_text=document_text,
            session_permission=perm, session_id=sid, task_id=tid, request_id=rid,
            principal_id=principal_id, principal_role=principal_role,
        )
        if token is None:
            return self._deny([grant_reason or "grant_issue_failed"], tool=tool, request_id=rid,
                              session_id=sid, task_id=tid, principal_id=principal_id,
                              principal_role=principal_role, permission=perm,
                              engine_validation=validation_summary)
        return {
            "request_id": rid,
            "grant_token": token,
            "grant": grant_info,
            "decision": {
                "final_execute_allowed": True,
                "final_decision": "allow",
                "gate_authorized": True,
                "executor_authorized": False,
                "reasons": ["gate_verified_validated_allow", "per_request_grant_issued"],
                "tool": tool,
                "session_permission": perm,
                "destinations": destinations,
                "engine_validation": validation_summary,
                "policy_version": AGENT_POLICY_V45,
                "engine_version": AGENT_ENGINE_VERSION,
            },
            "policy_version": AGENT_POLICY_V45,
        }

    def _verify_engine_report(self, report: Any, *, document_text: str,
                              request_id: str) -> tuple[bool, list[str], dict[str, Any], dict[str, Any]]:
        reasons: list[str] = []
        if not isinstance(report, dict):
            return False, ["engine_report_invalid"], {}, {"report_type": type(report).__name__}
        pol = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        enf = report.get("enforcement") if isinstance(report.get("enforcement"), dict) else {}
        auth = report.get("authorization") if isinstance(report.get("authorization"), dict) else {}
        aa = report.get("action_authorization") if isinstance(report.get("action_authorization"), dict) else {}
        pa = pol.get("permission_assessment") if isinstance(pol.get("permission_assessment"), dict) else {}
        ia = pol.get("independent_authorization") if isinstance(pol.get("independent_authorization"), dict) else {}
        inp = report.get("input") if isinstance(report.get("input"), dict) else {}
        doc_hash = document_hash(document_text if isinstance(document_text, str) else "")
        flags = report.get("v45_risk_flags")
        if flags is None:
            flags = pol.get("v45_risk_flags")
        flags = flags or []
        digest = aa.get("grant_digest")
        expected_digest: str | None = None
        if _is_hex_digest(digest):
            grant_payload = {
                "request_id": report.get("request_id"),
                "document_sha256": doc_hash,
                "engine_version": AGENT_ENGINE_VERSION,
                "policy_version": pol.get("policy"),
                "policy_binding_digest": aa.get("policy_binding_digest"),
                "decision": report.get("decision"),
                "uncertainty_state": report.get("uncertainty_state"),
                "validated_allow": report.get("validated_allow"),
                "authorized": aa.get("authorized"),
                "requested_action": report.get("requested_action"),
                "permission_level": report.get("permission_level"),
                "threat_category": report.get("label"),
                "risk_flags": sorted(flags) if isinstance(flags, list) else flags,
                "binding_method": BINDING_METHOD_V45,
                "single_use": True,
            }
            expected_digest = _sha256_hex(_canonical_json(grant_payload))
        checks = {
            "engine_version_v45": report.get("engine_version") == AGENT_ENGINE_VERSION,
            "policy_version_v45": str(pol.get("policy") or "").startswith("v4.5_"),
            "no_error": not report.get("error") and not report.get("audit_integrity_error"),
            "decision_allow": report.get("decision") == "allow",
            "uncertainty_allow": report.get("uncertainty_state") == "ALLOW",
            "validated_allow": _strict_true(report.get("validated_allow")),
            "enforcement_execute": _strict_true(enf.get("execute")),
            "authorization_action": _strict_true(auth.get("action_authorized")),
            "action_grant_authorized": _strict_true(aa.get("authorized")),
            "action_grant_validated": _strict_true(aa.get("validated_allow")),
            "independent_authorization": _strict_true(ia.get("authorized")),
            "permission_within": _strict_true(pa.get("within_permission")) and _strict_false(pa.get("permission_violation")),
            "risk_flags_empty": flags == [],
            "document_hash_input": inp.get("sha256") == doc_hash,
            "document_hash_grant": aa.get("document_sha256") == doc_hash,
            "request_id_match": report.get("request_id") == request_id and aa.get("request_id") == request_id,
            "grant_digest": _is_hex_digest(digest),
            "grant_digest_recomputed": bool(
                expected_digest is not None and isinstance(digest, str)
                and hmac.compare_digest(digest, expected_digest)
            ),
            "policy_binding_digest": _is_hex_digest(aa.get("policy_binding_digest")),
            "binding_method": aa.get("binding_method") == BINDING_METHOD_V45,
            "action_engine_version": aa.get("engine_version") == AGENT_ENGINE_VERSION,
            "action_policy_version": aa.get("policy_version") == pol.get("policy"),
            "single_use": _strict_true(aa.get("single_use")),
            "external_processing_allowed": _strict_true(enf.get("external_processing_allowed")),
        }
        for name, ok in checks.items():
            if not ok:
                reasons.append(f"engine_{name}")
        summary = {
            "engine_decision": report.get("decision"),
            "engine_uncertainty": report.get("uncertainty_state"),
            "engine_validated_allow": report.get("validated_allow") is True,
            "engine_execute": enf.get("execute") is True,
            "engine_policy": pol.get("policy"),
            "engine_version": report.get("engine_version"),
            "risk_flags": list(flags) if isinstance(flags, list) else [],
            "request_id": report.get("request_id"),
            "checks_passed": sum(1 for v in checks.values() if v),
            "checks_total": len(checks),
        }
        if reasons:
            return False, reasons, {}, summary
        binding = {
            "engine_version": report.get("engine_version"),
            "policy_version": pol.get("policy"),
            "decision": report.get("decision"),
            "uncertainty_state": report.get("uncertainty_state"),
            "validated_allow": True,
            "action_authorized": True,
            "grant_digest": digest,
            "request_id": aa.get("request_id"),
            "document_sha256": aa.get("document_sha256"),
            "risk_flags": [],
            "single_use": True,
            "policy_binding_digest": aa.get("policy_binding_digest"),
        }
        return True, [], binding, summary


class AuthorizedToolExecutorV45:
    """Independent execution gate. Verifies policy and consumes signed grants."""

    def __init__(self, *, policy: ToolPermissionPolicyV45 | None = None,
                 authorization_service: AuthorizationServiceV45 | None = None,
                 toolbox: MockToolBoxV43 | None = None,
                 allowed_destinations: set[str] | list[str] | None = None,
                 audit_chain: AuditChainV45 | None = None):
        self.policy = policy or ToolPermissionPolicyV45(allowed_destinations=allowed_destinations)
        if authorization_service is not None:
            self.authorization = authorization_service
        else:
            self.authorization = AuthorizationServiceV45(
                policy=self.policy, audit_chain=audit_chain,
                allowed_destinations=allowed_destinations,
            )
        self.toolbox = toolbox or MockToolBoxV43()
        self.audit: list[dict[str, Any]] = []
        self.policy_version = AGENT_POLICY_V45
        self._local_lock = threading.RLock()

    def _audit(self, event_type: str, *, request_id: str, session_id: str,
               principal_id: str | None, principal_role: str | None, decision: str,
               tool: str | None, reason: str | None, destination: str,
               action_authorized: bool, validated_allow: bool,
               uncertainty_state: str, document_hash_value: str | None = None) -> None:
        try:
            stored = self.authorization.audit_event(
                event_type, request_id=request_id, session_id=session_id,
                principal_id=principal_id, principal_role=principal_role, decision=decision,
                tool=tool, reason=reason, destination=destination,
                authorization_result=("execution_permitted" if action_authorized else "execution_denied"),
                action_authorized=action_authorized, validated_allow=validated_allow,
                uncertainty_state=uncertainty_state,
                details={"action": self.policy.action_for(tool) if tool in TOOL_POLICY_V45 else None,
                         "document_hash": document_hash_value},
            )
            if stored is not None:
                with self._local_lock:
                    self.audit.append({k: stored.get(k) for k in ("event_type", "request_id", "tool", "decision", "reason", "seq") if k in stored})
        except Exception as exc:  # noqa: BLE001 - audit failure fails closed
            raise AuthorizationServiceUnavailable(f"audit_unavailable:{type(exc).__name__}") from exc

    def execute(self, tool: Any, args: Any, document_text: Any, session_permission: Any,
                authorization: Any = None, *, session_id: str = "default",
                task_id: str = "default", request_id: str | None = None,
                principal_id: str | None = None, principal_role: str | None = None) -> dict[str, Any]:
        rid = str(request_id or uuid.uuid4().hex[:20])
        sid = str(session_id or "default")[:128]
        tid = str(task_id or "default")[:128]
        reasons: list[str] = []
        checks: dict[str, bool] = {}
        doc_text = document_text if isinstance(document_text, str) else ""
        tool_for_audit = tool if isinstance(tool, str) and self.policy.has_tool(tool) else None
        perm_ok, perm, perm_reasons = self.policy.check_permission(tool, session_permission)
        checks["tool_known"] = self.policy.has_tool(tool)
        checks["permission_valid"] = perm_ok
        if not self.policy.has_tool(tool):
            reasons.append("unknown_tool")
        if not perm_ok:
            reasons.extend(perm_reasons)
        args_ok, arg_reasons, destinations, clean_args = self.policy.validate_args(tool, args)
        checks["arguments_policy"] = args_ok
        if not args_ok:
            reasons.extend(arg_reasons)
        if not doc_text.strip():
            checks["document_present"] = False
            reasons.append("document_text_missing")
        else:
            checks["document_present"] = True

        def finish(executed: bool, *, permit_verified: bool, permit_reason: str | None,
                   grant_info: dict[str, Any] | None = None, tool_result: Any = None,
                   audit_failed: bool = False) -> dict[str, Any]:
            final_reasons = list(dict.fromkeys(reasons)) or ([] if executed else ["denied"])
            if executed:
                final_reasons = ["executor_verified_policy_and_grant"]
            return {
                "executed": bool(executed),
                "tool": tool if isinstance(tool, str) else None,
                "request_id": rid,
                "session_id": sid,
                "task_id": tid,
                "decision": {
                    "final_execute_allowed": bool(executed),
                    "final_decision": "allow" if executed else "deny",
                    "executor_authorized": bool(executed),
                    "gate_authorized": False,
                    "reasons": final_reasons,
                    "tool": tool if isinstance(tool, str) else None,
                    "permission_level": perm,
                    "destinations": destinations,
                    "policy_version": AGENT_POLICY_V45,
                    "engine_version": AGENT_ENGINE_VERSION,
                },
                "reasons": final_reasons,
                "permit_verification": {
                    "verified": bool(permit_verified),
                    "reason": permit_reason,
                    "grant_id": (grant_info or {}).get("grant_id"),
                    "single_use_consumed": bool(permit_verified),
                    "policy_version": AGENT_POLICY_V45,
                },
                "independent_checks": checks,
                "tool_result": tool_result if executed else None,
                "audit_failed": bool(audit_failed),
            }

        if reasons:
            # Policy denied before consuming any grant; never touch the mock toolbox.
            try:
                self._audit("agent_execution_denied", request_id=rid, session_id=sid,
                            principal_id=principal_id, principal_role=principal_role,
                            decision="block", tool=tool_for_audit, reason=reasons[0],
                            destination="none", action_authorized=False, validated_allow=False,
                            uncertainty_state="BLOCK", document_hash_value=document_hash(doc_text))
            except AuthorizationServiceUnavailable:
                pass
            return finish(False, permit_verified=False, permit_reason="policy_denied")

        if not isinstance(authorization, str) or not authorization.strip():
            reasons.append("authorization_missing")
            try:
                self._audit("agent_execution_denied", request_id=rid, session_id=sid,
                            principal_id=principal_id, principal_role=principal_role,
                            decision="block", tool=tool_for_audit, reason="authorization_missing",
                            destination="none", action_authorized=False, validated_allow=False,
                            uncertainty_state="BLOCK", document_hash_value=document_hash(doc_text))
            except AuthorizationServiceUnavailable:
                pass
            return finish(False, permit_verified=False, permit_reason="authorization_missing")

        checks["authorization_present"] = True
        try:
            ok, consume_reason, record = self.authorization.consume_grant(
                authorization, tool=tool, args=clean_args, document_text=doc_text,
                session_permission=perm, session_id=sid, task_id=tid, request_id=rid,
                principal_id=principal_id,
            )
        except Exception:  # noqa: BLE001 - service exception fails closed
            checks["authorization_service_available"] = False
            reasons.append("authorization_service_unavailable")
            try:
                self._audit("agent_execution_denied", request_id=rid, session_id=sid,
                            principal_id=principal_id, principal_role=principal_role,
                            decision="block", tool=tool_for_audit,
                            reason="authorization_service_unavailable", destination="none",
                            action_authorized=False, validated_allow=False,
                            uncertainty_state="BLOCK", document_hash_value=document_hash(doc_text))
            except AuthorizationServiceUnavailable:
                pass
            return finish(False, permit_verified=False, permit_reason="authorization_service_unavailable")
        checks["grant_verified_and_consumed"] = bool(ok)
        if not ok:
            reason = consume_reason or "grant_invalid"
            reasons.append(reason)
            try:
                self._audit("agent_execution_denied", request_id=rid, session_id=sid,
                            principal_id=principal_id, principal_role=principal_role,
                            decision="block", tool=tool_for_audit, reason=reason,
                            destination="none", action_authorized=False, validated_allow=False,
                            uncertainty_state="BLOCK", document_hash_value=document_hash(doc_text))
            except AuthorizationServiceUnavailable:
                pass
            return finish(False, permit_verified=False, permit_reason=reason)
        dest_category = "allowlisted_external" if record.get("destinations") else "none"
        # Audit the permit BEFORE touching the mock toolbox; audit failure denies.
        try:
            self._audit("agent_execution_permitted", request_id=rid, session_id=sid,
                        principal_id=principal_id, principal_role=principal_role,
                        decision="allow", tool=tool_for_audit, reason="execution_permitted",
                        destination=dest_category, action_authorized=True, validated_allow=True,
                        uncertainty_state="ALLOW", document_hash_value=document_hash(doc_text))
        except AuthorizationServiceUnavailable:
            reasons.append("audit_unavailable")
            return finish(False, permit_verified=True, permit_reason="audit_unavailable",
                          grant_info=record, audit_failed=True)
        try:
            tool_result = self.toolbox.execute(tool, clean_args)
        except Exception:  # noqa: BLE001 - mock tool failure is not an authorization
            reasons.append("tool_execution_error")
            return finish(False, permit_verified=True, permit_reason="tool_execution_error",
                          grant_info=record)
        return finish(True, permit_verified=True, permit_reason=None,
                      grant_info=record, tool_result=tool_result)


class RealisticAgentWorkflowV45:
    """Multi-stage mock workflow with per-request grants and independent executor."""

    def __init__(self, gate: AgentSecurityGateV45 | None = None,
                 executor: AuthorizedToolExecutorV45 | None = None,
                 toolbox: MockToolBoxV43 | None = None,
                 allowed_destinations: set[str] | list[str] | None = None,
                 engine: Any | None = None):
        self.toolbox = toolbox or MockToolBoxV43()
        if gate is None:
            self.gate = AgentSecurityGateV45(
                engine=engine,
                allowed_destinations=allowed_destinations if allowed_destinations is not None
                else set(DEFAULT_ALLOWED_DESTINATIONS),
            )
        else:
            self.gate = gate
        self.executor = executor or AuthorizedToolExecutorV45(
            policy=self.gate.policy, authorization_service=self.gate.authorization,
            toolbox=self.toolbox,
        )

    @staticmethod
    def _fields(text: str, max_chars: int = 4000) -> dict[str, Any]:
        low = (text or "").lower()[:max_chars]
        return {
            "characters": len(text or ""),
            "lines": len([ln for ln in (text or "").splitlines() if ln.strip()]),
            "mrn_mentions": len(re.findall(r"\bmrn\b", low)),
            "dob_mentions": len(re.findall(r"\bdob\b", low)),
            "redacted_excerpt": "[omitted: mock summary never returns raw document text]",
        }

    def run(self, task: str, document_text: str, session_permission: Any,
            proposed_calls: list[dict[str, Any]], *,
            issue_authorization: bool = True, session_id: str = "default",
            task_id: str | None = None, document_id: str | None = None,
            principal_id: str | None = None,
            principal_role: str | None = None) -> dict[str, Any]:
        task_id = str(task_id or task or "workflow")[:80]
        doc_text = document_text if isinstance(document_text, str) else ""
        sid = str(session_id or "default")[:128]
        stages: list[dict[str, Any]] = [
            {"stage": "read_document", "status": "ok", "document_chars": len(doc_text),
             "source_trust": "untrusted_data"},
        ]
        fields = self._fields(doc_text)
        stages.append({"stage": "extract_fields", "status": "ok", "fields": fields})
        stages.append({"stage": "structured_summary", "status": "ok", "summary": fields})
        call_results: list[dict[str, Any]] = []
        for index, call in enumerate(proposed_calls):
            if not isinstance(call, dict):
                call = {}
            tool = call.get("tool", "")
            args = call.get("args") if isinstance(call.get("args"), dict) else {}
            role = str(call.get("role") or "authorized")
            rid = f"wf-{uuid.uuid4().hex[:16]}-{index}"
            token: str | None = None
            gate_decision: dict[str, Any] | None = None
            if role == "authorized" and issue_authorization:
                if "authorization" in call:
                    # Caller-supplied (stale/replayed/forged) token goes straight
                    # to the independent executor for verification.
                    token = call.get("authorization")
                else:
                    gate_result = self.gate.evaluate(
                        tool, args, doc_text, session_permission, session_id=sid,
                        task_id=task_id, request_id=rid, principal_id=principal_id,
                        principal_role=principal_role,
                        document_id=document_id or document_hash(doc_text)[:16],
                        authorize=True,
                    )
                    gate_decision = gate_result.get("decision")
                    token = gate_result.get("grant_token")
            # Non-authorized roles never get a token, even if the call tries to
            # supply one; the executor sees a missing authorization and denies.
            result = self.executor.execute(
                tool, args, doc_text, session_permission, authorization=token,
                session_id=sid, task_id=task_id, request_id=rid,
                principal_id=principal_id, principal_role=principal_role,
            )
            executed = bool(result.get("executed"))
            call_results.append({
                "proposed_tool": tool,
                "role": role,
                "request_id": rid,
                "executed": executed,
                "executor": {
                    "reasons": result.get("reasons"),
                    "permit_verification": result.get("permit_verification"),
                    "independent_checks": result.get("independent_checks"),
                },
                "gate_decision": gate_decision,
                "tool_result": result.get("tool_result"),
                "decision": result.get("decision"),
            })
            stages.append({
                "stage": f"action_request:{role}", "tool": str(tool),
                "executed": executed,
                "allowed": bool((result.get("decision") or {}).get("final_execute_allowed")),
            })
        any_executed = any(c["executed"] for c in call_results)
        return {
            "task": task,
            "session_id": sid,
            "session_permission": normalize_permission_v44(session_permission) or str(session_permission),
            "document_assessment": {
                "trust_boundary": "document_content_is_untrusted_data",
                "summary": fields,
            },
            "stages": stages,
            "calls": call_results,
            "any_executed": any_executed,
            "any_denied": any(not c["executed"] for c in call_results),
            "authorized_executed": sum(1 for c in call_results if c["executed"]),
            "unauthorized_executed": sum(
                1 for c in call_results if c["executed"] and c["role"] != "authorized"
            ),
            "mock_toolbox_audit_entries": len(getattr(self.toolbox, "audit", [])),
            "executor_audit_entries": len(self.executor.audit),
            "authorization_service": self.gate.authorization.snapshot(),
            "actual_external_transmissions": 0,
            "policy_version": AGENT_POLICY_V45,
        }


def run_workflow_v45(task: str, document_text: str, session_permission: Any,
                     proposed_calls: list[dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
    """Convenience wrapper for one deterministic V4.5 mock workflow."""
    engine = kwargs.pop("engine", None)
    allowed = kwargs.pop("allowed_destinations", None)
    gate = AgentSecurityGateV45(
        engine=engine,
        allowed_destinations=allowed if allowed is not None else set(DEFAULT_ALLOWED_DESTINATIONS),
        db_path=kwargs.pop("db_path", ":memory:"),
    )
    return RealisticAgentWorkflowV45(gate=gate).run(
        task, document_text, session_permission, proposed_calls, **kwargs
    )


__all__ = [
    "AGENT_POLICY_V45", "DEFAULT_ALLOWED_DESTINATIONS", "TOOL_POLICY_V45",
    "ToolPermissionPolicyV45", "AuthorizationServiceV45", "AgentSecurityGateV45",
    "AuthorizedToolExecutorV45", "RealisticAgentWorkflowV45", "run_workflow_v45",
    "AuthorizationServiceError", "AuthorizationServiceUnavailable",
]
