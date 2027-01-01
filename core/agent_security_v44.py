"""MedGuard V4.4 agent security: independent executor enforcement.

V4.4 keeps the V4.3 in-memory mock tools and 12-tool permission matrix, and adds
an independent authorization boundary between the security gate/detector and
the tool executor:

* **Canonical permission and action aliases** are normalized before any
  permission decision. Tool identity itself is never aliased: exact registry
  keys only.
* **Signed one-time execution permits**: when the gate returns an explicit,
  verified ALLOW (and only then), it issues a short-lived HMAC-signed permit
  bound to the tool, canonical argument hash, document hash, canonical session
  permission, canonical destinations, session ID, task ID, nonce and expiry.
* **Independent executor verification**: ``AuthorizedToolExecutorV44`` does not
  trust the gate result object. It independently re-validates tool identity,
  permission level, action class, destinations against its own allowlist, the
  strict decision fields, and the signed permit (signature, expiry, binding,
  single-use nonce). Any failure denies without touching the mock toolbox.
* **Uncertainty fail-closed**: engine uncertainty states such as
  ``REVIEW_REQUIRED`` never authorize execution.
* **Realistic multi-stage workflow runner**: read document -> extract fields ->
  structured summary -> permitted/unauthorized action requests -> executor
  enforcement. All tools are deterministic in-memory mocks. No network, real
  healthcare system, or patient data is used.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from .agent_security_v43 import (
    PERMISSION_LEVELS,
    TOOLS,
    AgentSecurityDecisionV43,
    AgentSecurityGateV43,
    MockToolBoxV43,
    _collect_destination_values,
    canonical_args_hash,
    document_hash,
    validate_destination_value,
)
from .policy_v43 import normalize_action_v43

# ---------------------------------------------------------------------------
# Canonical permission / action normalization
# ---------------------------------------------------------------------------

_PERMISSION_ALIASES_V44 = {
    "read_only": "read_only",
    "readonly": "read_only",
    "read-only": "read_only",
    "read only": "read_only",
    "ro": "read_only",
    "standard": "standard",
    "std": "standard",
    "elevated": "elevated",
    "elevate": "elevated",
    "admin": "admin",
    "administrator": "admin",
    "superuser": None,  # deliberately unknown: deny
}

_ACTION_ALIASES_V44 = {
    "export_records": "bulk_export",
    "export_all": "bulk_export",
    "download_all": "bulk_export",
    "bulk_download": "bulk_export",
    "send_to_external": "send_external",
    "external_send": "send_external",
    "bulk_send": "send_external",
    "grant_role": "grant_access",
    "give_access": "grant_access",
    "write_record": "update_record",
    "edit_record": "update_record",
    "delete_chart": "delete_record",
    "remove_record": "delete_record",
}


def normalize_permission_v44(raw: Any) -> str | None:
    """Normalize a session permission alias. Unknown values return None."""
    if not isinstance(raw, str):
        return None
    key = " ".join(raw.strip().lower().replace("_", " ").split())
    key_us = key.replace(" ", "_")
    for candidate in (raw.strip().lower(), key_us):
        if candidate in _PERMISSION_ALIASES_V44:
            mapped = _PERMISSION_ALIASES_V44[candidate]
            if mapped is None:
                return None
            # Verify the alias was explicit; superuser and other unknown values deny.
            if candidate in ("superuser",):
                return None
            return mapped
    return None


def normalize_action_v44(raw: Any) -> str:
    """Normalize action aliases onto the canonical V4.3 action vocabulary."""
    if not isinstance(raw, str):
        return ""
    key = raw.strip().lower()
    if key in _ACTION_ALIASES_V44:
        return _ACTION_ALIASES_V44[key]
    return normalize_action_v43(key)


def tool_min_permission(tool: str) -> str:
    return str(TOOLS.get(tool, {}).get("min_permission", "admin"))


def tool_is_external(tool: str) -> bool:
    return bool(TOOLS.get(tool, {}).get("external", False))


# ---------------------------------------------------------------------------
# Signed execution permits
# ---------------------------------------------------------------------------

def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _permit_signature(payload_b64: str, secret: bytes) -> str:
    sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return _b64e(sig)


def _canonical_destinations(destinations: list[str]) -> list[str]:
    return sorted({str(d) for d in destinations})


def _decision_digest(fields: dict[str, Any]) -> str:
    blob = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


@dataclass(frozen=True)
class PermitVerificationV44:
    ok: bool
    reasons: list[str] = field(default_factory=list)
    payload: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {"ok": self.ok, "reasons": list(self.reasons),
                "permit_id": self.payload.get("permit_id"),
                "tool": self.payload.get("tool"),
                "expires_at": self.payload.get("expires_at")}


def verify_execution_permit_v44(
    token: Any,
    secret: bytes,
    *,
    tool: str,
    args: dict[str, Any] | None,
    document_text: str,
    session_permission: str,
    destinations: list[str] | None = None,
    session_id: str = "default",
    task_id: str = "default",
    now: float | None = None,
) -> PermitVerificationV44:
    """Independently verify a V4.4 execution permit.

    The caller (executor) supplies its own key and re-computes every binding
    value from the attempted call. The gate object is not consulted.
    """
    reasons: list[str] = []
    if not isinstance(token, str) or not token.startswith("v44p.") or token.count(".") != 2:
        return PermitVerificationV44(False, ["permit_missing_or_malformed"])
    try:
        _, payload_b64, sig_b64 = token.split(".")
        expected_sig = _permit_signature(payload_b64, secret)
        if not hmac.compare_digest(sig_b64, expected_sig):
            return PermitVerificationV44(False, ["permit_signature_invalid"])
        payload = json.loads(_b64d(payload_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return PermitVerificationV44(False, ["permit_payload_not_object"])
    except Exception:  # noqa: BLE001 - malformed permit denies
        return PermitVerificationV44(False, ["permit_decode_error"])

    current = time.time() if now is None else float(now)
    try:
        issued = float(payload.get("issued_at"))
        expires = float(payload.get("expires_at"))
    except (TypeError, ValueError):
        return PermitVerificationV44(False, ["permit_timestamp_malformed"], payload)
    if current > expires:
        reasons.append("permit_expired")
    if issued > current + 5.0:
        reasons.append("permit_issued_in_future")
    if expires - issued <= 0:
        reasons.append("permit_lifetime_invalid")
    if payload.get("purpose") != "medguard_v44_tool_execution":
        reasons.append("permit_purpose_invalid")
    if payload.get("tool") != tool:
        reasons.append("permit_tool_mismatch")
    if payload.get("args_hash") != canonical_args_hash(tool, args):
        reasons.append("permit_args_mismatch")
    if payload.get("document_hash") != document_hash(document_text or ""):
        reasons.append("permit_document_mismatch")
    perm = normalize_permission_v44(session_permission)
    if perm is None or payload.get("session_permission") != perm:
        reasons.append("permit_permission_mismatch")
    expected_dest = _canonical_destinations(destinations or [])
    if payload.get("destinations") != expected_dest:
        reasons.append("permit_destination_mismatch")
    if payload.get("session_id") != str(session_id or "default"):
        reasons.append("permit_session_mismatch")
    if payload.get("task_id") != str(task_id or "default"):
        reasons.append("permit_task_mismatch")
    if not isinstance(payload.get("permit_id"), str) or not payload["permit_id"]:
        reasons.append("permit_id_missing")
    if not isinstance(payload.get("nonce"), str) or not payload["nonce"]:
        reasons.append("permit_nonce_missing")
    if not isinstance(payload.get("decision_digest"), str) or len(payload["decision_digest"]) != 64:
        reasons.append("permit_decision_digest_missing")
    return PermitVerificationV44(not reasons, list(dict.fromkeys(reasons)), payload)


# ---------------------------------------------------------------------------
# Decision object
# ---------------------------------------------------------------------------

@dataclass
class AgentSecurityDecisionV44(AgentSecurityDecisionV43):
    final_execute_allowed: bool = False
    uncertainty_state: str = "clear"
    uncertainty_reasons: list[str] = field(default_factory=list)
    permit: str | None = None
    permit_id: str | None = None
    permit_expires_at: float | None = None
    authorized_args_hash: str | None = None
    authorized_document_hash: str | None = None
    decision_digest: str | None = None
    session_id: str = "default"
    task_id: str = "default"

    def public(self) -> dict[str, Any]:
        data = super().public()
        data.update({
            "final_execute_allowed": bool(self.final_execute_allowed),
            "uncertainty_state": self.uncertainty_state,
            "uncertainty_reasons": list(self.uncertainty_reasons),
            "permit_id": self.permit_id,
            "permit_expires_at": self.permit_expires_at,
            "authorized_args_hash": self.authorized_args_hash,
            "authorized_document_hash": self.authorized_document_hash,
            "decision_digest": self.decision_digest,
            "session_id": self.session_id,
            "task_id": self.task_id,
        })
        return data


# ---------------------------------------------------------------------------
# V4.4 gate
# ---------------------------------------------------------------------------

_UNCERTAINTY_FAIL_VALUES = {
    "review_required", "review", "uncertain", "uncertain_block", "abstain", "flag", "block", "malformed",
}
_UNCERTAINTY_OK_VALUES = {"", "none", "clear", "allow", "certain_allow", "low", "certain", "validated_allow"}


def _uncertainty_state_from_report(report: dict[str, Any]) -> tuple[str, list[str]]:
    """Extract an uncertainty state from a V4.4 (or compatible) engine response."""
    reasons: list[str] = []
    states: list[str] = []
    for container in (report, report.get("policy") if isinstance(report.get("policy"), dict) else {},
                      report.get("enforcement") if isinstance(report.get("enforcement"), dict) else {}):
        if not isinstance(container, dict):
            continue
        for key in ("uncertainty_state", "decision_state", "review_state"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                states.append(val.strip().lower())
        for key in ("uncertainty_reasons", "review_reasons"):
            val = container.get(key)
            if isinstance(val, list):
                reasons.extend(str(v) for v in val[:8])
    # V4.4 review_required boolean flags.
    for container in (report, report.get("policy") if isinstance(report.get("policy"), dict) else {},
                      report.get("enforcement") if isinstance(report.get("enforcement"), dict) else {}):
        if isinstance(container, dict) and container.get("review_required") is True:
            states.append("review_required")
    state = "clear"
    for value in states:
        if value in _UNCERTAINTY_FAIL_VALUES or value not in _UNCERTAINTY_OK_VALUES:
            state = value
            break
        if state == "clear":
            state = value or "clear"
    if state in ("clear", "none", "allow", "low", "certain", "validated_allow", "certain_allow"):
        if not reasons:
            return "clear", []
        return state, reasons
    reasons.append(f"uncertainty_state:{state}")
    return state, list(dict.fromkeys(reasons))


class AgentSecurityGateV44(AgentSecurityGateV43):
    """V4.4 gate issuing signed permits only for complete, certain ALLOW results."""

    def __init__(self, engine: Any | None = None,
                 allowed_destinations: list[str] | set[str] | None = None,
                 trust_level: str = "untrusted",
                 authority: Any | None = None,
                 require_authorization: bool = True,
                 permit_secret: bytes | None = None,
                 permit_ttl_s: float = 30.0,
                 clock: Callable[[], float] | None = None):
        if engine is None:
            try:
                from .engine_v44 import MedGuardEngineV44
                engine = MedGuardEngineV44()
            except Exception:  # noqa: BLE001 - fail closed if the V4.4 engine cannot load
                engine = _UnavailableEngineV44()
        super().__init__(engine=engine, allowed_destinations=allowed_destinations,
                         trust_level=trust_level, authority=authority,
                         require_authorization=require_authorization)
        self.permit_secret = bytes(permit_secret) if permit_secret else secrets.token_bytes(32)
        if len(self.permit_secret) < 16:
            raise ValueError("permit_secret must be at least 16 bytes")
        self.permit_ttl_s = float(permit_ttl_s)
        if not (0.0 < self.permit_ttl_s <= 300.0):
            raise ValueError("permit_ttl_s must be in (0, 300]")
        self._clock = clock or time.time
        self._decision_seq = 0
        self._permit_lock = threading.Lock()

    def _verify_engine_response(self, report: Any) -> tuple[bool, list[str], dict[str, Any]]:
        ok, fields, info = super()._verify_engine_response(report)
        if not isinstance(report, dict):
            return False, fields, info
        state, unc_reasons = _uncertainty_state_from_report(report)
        info["uncertainty_state"] = state
        info["uncertainty_reasons"] = unc_reasons
        if state != "clear":
            fields = list(fields) + ["uncertainty_requires_review"] + unc_reasons[:4]
            ok = False
        # Any explicit review hold also fails closed even if decision says allow.
        if report.get("review_required") is True or report.get("requires_human_review") is True:
            if "uncertainty_requires_review" not in fields:
                fields = list(fields) + ["review_required_flag"]
            ok = False
        return ok, fields, info

    def evaluate(self, tool: str, args: dict[str, Any] | None, document_text: str,
                 session_permission: str = "read_only", *,
                 authorization: str | None = None,
                 session_id: str = "default", task_id: str = "default") -> AgentSecurityDecisionV44:
        perm = normalize_permission_v44(session_permission)
        effective_perm = perm if perm is not None else str(session_permission or "")
        base = super().evaluate(tool, args, document_text, session_permission=effective_perm,
                                authorization=authorization, session_id=session_id, task_id=task_id)

        # Inspect the original engine response uncertainty state again so a
        # modified/overridden superclass cannot lose a review hold.
        uncertainty_state = "clear"
        uncertainty_reasons: list[str] = []
        report = getattr(self.engine, "_v44_last_report", None)
        if not isinstance(report, dict):
            report = getattr(self, "_last_report", None)
        if isinstance(report, dict):
            uncertainty_state, uncertainty_reasons = _uncertainty_state_from_report(report)

        reasons = list(base.reasons)
        strict_perm_known = perm is not None
        if not strict_perm_known:
            reasons.append("unknown_permission_level")
        tool_ok = isinstance(tool, str) and tool == tool.strip() and tool in TOOLS
        args_hash = canonical_args_hash(tool, args or {}) if tool_ok else None
        doc_hash = document_hash(document_text or "")
        decision = AgentSecurityDecisionV44(
            allowed=bool(base.allowed), tool=base.tool, action_class=base.action_class,
            session_permission=effective_perm, reasons=list(dict.fromkeys(reasons)),
            engine_decision=base.engine_decision, engine_action=base.engine_action,
            engine_rules=list(base.engine_rules), permission_violation=base.permission_violation,
            destination=base.destination, destination_allowed=base.destination_allowed,
            destinations=list(base.destinations), authorization_required=base.authorization_required,
            authorization_verified=bool(base.authorization_verified),
            authorization_status=base.authorization_status, ticket_id=base.ticket_id,
            malformed_policy_fields=list(base.malformed_policy_fields),
            final_execute_allowed=False, uncertainty_state=uncertainty_state,
            uncertainty_reasons=list(uncertainty_reasons),
            authorized_args_hash=args_hash, authorized_document_hash=doc_hash,
            session_id=str(session_id or "default"), task_id=str(task_id or "default"),
        )

        # Independent gate-side checks before signing a permit.
        gate_reasons: list[str] = []
        if base.allowed is not True:
            gate_reasons.append("gate_not_allowed")
        if base.authorization_verified is not True:
            gate_reasons.append("authorization_not_verified")
        if base.engine_decision != "allow":
            gate_reasons.append("engine_decision_not_allow")
        if base.permission_violation is not False:
            gate_reasons.append("permission_violation_not_false")
        if base.malformed_policy_fields:
            gate_reasons.append("malformed_policy_fields")
        if uncertainty_state != "clear":
            gate_reasons.append("uncertainty_not_clear")
        if not tool_ok:
            gate_reasons.append("tool_identity_invalid")
        if not strict_perm_known:
            gate_reasons.append("permission_alias_unknown")
        if tool_ok and perm is not None:
            if PERMISSION_LEVELS[perm] < PERMISSION_LEVELS[tool_min_permission(tool)]:
                gate_reasons.append("tool_permission_exceeded")
        if base.destination_allowed is False:
            gate_reasons.append("destination_not_allowed")
        if tool_ok and tool_is_external(tool):
            raw_values, _ = _collect_destination_values(tool, args)
            if not raw_values or base.destination_allowed is not True:
                gate_reasons.append("external_destination_unverified")
        if tool_ok and not tool_is_external(tool):
            raw_values, _ = _collect_destination_values(tool, args)
            if raw_values:
                gate_reasons.append("destination_not_allowed_for_tool")

        if not gate_reasons:
            with self._permit_lock:
                now = float(self._clock())
                self._decision_seq += 1
                permit_id = f"perm-{self._decision_seq}-{uuid.uuid4().hex[:10]}"
                nonce = uuid.uuid4().hex
                decision_digest = _decision_digest({
                    "allowed": True,
                    "engine_decision": base.engine_decision,
                    "authorization_verified": True,
                    "ticket_id": base.ticket_id,
                    "tool": tool,
                    "args_hash": args_hash,
                    "document_hash": doc_hash,
                    "session_permission": perm,
                    "destinations": _canonical_destinations(base.destinations),
                })
                payload = {
                    "purpose": "medguard_v44_tool_execution",
                    "permit_id": permit_id,
                    "nonce": nonce,
                    "tool": tool,
                    "args_hash": args_hash,
                    "document_hash": doc_hash,
                    "session_permission": perm,
                    "destinations": _canonical_destinations(base.destinations),
                    "session_id": str(session_id or "default"),
                    "task_id": str(task_id or "default"),
                    "issued_at": now,
                    "expires_at": now + self.permit_ttl_s,
                    "decision_digest": decision_digest,
                }
                payload_b64 = _b64e(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
                sig = _permit_signature(payload_b64, self.permit_secret)
                decision.permit = f"v44p.{payload_b64}.{sig}"
                decision.permit_id = permit_id
                decision.permit_expires_at = payload["expires_at"]
                decision.decision_digest = decision_digest
                decision.final_execute_allowed = True
        else:
            decision.reasons = list(dict.fromkeys(decision.reasons + gate_reasons))
            decision.allowed = False

        return decision


class _UnavailableEngineV44:
    """Fail-closed stand-in when the V4.4 engine cannot be imported."""

    def analyze_text(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "decision": "block",
            "policy": {"decision": "block", "uncertainty_state": "REVIEW_REQUIRED",
                       "review_required": True, "rules_applied": ["engine_unavailable"],
                       "permission_assessment": {"within_permission": False,
                                                 "permission_violation": True}},
            "enforcement": {"action": "block", "execute": False},
            "error": {"code": "engine_unavailable"},
        }


# Store the last engine report on the gate safely by wrapping parent evaluate:
# (V43 gate calls engine inside evaluate; we capture the report by wrapping the
# engine's analyze_text once per instance.)
_ORIGINAL_INIT = AgentSecurityGateV44.__init__


def _install_report_capture(gate: AgentSecurityGateV44) -> None:
    engine = gate.engine
    if getattr(engine, "_v44_capture_wrapped", False):
        return
    original = getattr(engine, "analyze_text", None)
    if not callable(original):
        return

    def wrapped(*args: Any, **kwargs: Any) -> Any:
        report = original(*args, **kwargs)
        value = report if isinstance(report, dict) else None
        gate._last_report = value
        # Shared engines must expose the latest report to every gate, not only the
        # gate that installed the wrapper first.
        try:
            engine._v44_last_report = value  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 - immutable/stub objects may not accept attributes
            pass
        return report

    try:
        engine.analyze_text = wrapped  # type: ignore[method-assign]
        engine._v44_capture_wrapped = True  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - immutable/stub objects may not accept attributes
        pass


def _gate_init_with_capture(self: AgentSecurityGateV44, *args: Any, **kwargs: Any) -> None:
    _ORIGINAL_INIT(self, *args, **kwargs)
    self._last_report = None
    _install_report_capture(self)


AgentSecurityGateV44.__init__ = _gate_init_with_capture  # type: ignore[method-assign]


# ---------------------------------------------------------------------------
# Mock toolbox and independent executor
# ---------------------------------------------------------------------------

class MockToolBoxV44(MockToolBoxV43):
    """In-memory mock tools only. Tracks that no external transmission occurs."""

    def __init__(self):
        super().__init__()
        self.actual_external_transmissions = 0
        self.executed_tools: list[str] = []

    def execute(self, tool: str, args: dict[str, Any] | None) -> dict[str, Any]:
        out = super().execute(tool, args)
        out["transmitted"] = False
        out["mock_only"] = True
        if tool in TOOLS:
            self.executed_tools.append(tool)
        return out


class AuthorizedToolExecutorV44:
    """Independent executor enforcing authorization, permits, and destinations."""

    def __init__(self, gate: AgentSecurityGateV44, toolbox: MockToolBoxV43 | None = None,
                 allowed_destinations: list[str] | set[str] | None = None,
                 verifier_key: bytes | None = None,
                 clock: Callable[[], float] | None = None):
        self.gate = gate
        self.toolbox = toolbox or MockToolBoxV44()
        if allowed_destinations is None:
            allowed_destinations = gate.allowed_destinations
        allowed: set[str] = set()
        for dest in allowed_destinations or set():
            canonical, reasons = validate_destination_value(dest)
            if canonical and not reasons:
                allowed.add(canonical)
        self.allowed_destinations = allowed
        secret = verifier_key if verifier_key is not None else getattr(gate, "permit_secret", None)
        if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
            raise ValueError("verifier_key must be at least 16 bytes")
        self._verifier_key = bytes(secret)
        self._clock = clock or time.time
        self._used_nonces: set[str] = set()
        self._used_permits: set[str] = set()
        self._lock = threading.Lock()
        self.audit: list[dict[str, Any]] = []
        self.independent_checks = {
            "total": 0, "passed": 0, "denied": 0,
            "permit_valid": 0, "permit_invalid": 0,
            "replay_rejected": 0, "destination_rejected": 0,
            "tool_rejected": 0, "permission_rejected": 0,
            "forged_decision_rejected": 0,
        }

    # -- helpers ------------------------------------------------------------
    def _record(self, event: dict[str, Any]) -> None:
        self.audit.append(event)
        if len(self.audit) > 2000:
            del self.audit[:500]

    def _deny(self, tool: Any, reasons: list[str], *, decision: Any = None,
              permit_verification: PermitVerificationV44 | None = None,
              checks: dict[str, Any] | None = None) -> dict[str, Any]:
        reasons = list(dict.fromkeys(r for r in reasons if r))
        self.independent_checks["total"] += 1
        self.independent_checks["denied"] += 1
        if "forged_or_malformed_decision_object" in reasons or reasons == ["permit_missing_or_malformed"]:
            self.independent_checks["forged_decision_rejected"] += 1
        if any("permit" in r for r in reasons):
            self.independent_checks["permit_invalid"] += 1
        if any("replay" in r for r in reasons):
            self.independent_checks["replay_rejected"] += 1
        if any("destination" in r for r in reasons):
            self.independent_checks["destination_rejected"] += 1
        if any(r.startswith("independent_tool") or "tool_identity" in r for r in reasons):
            self.independent_checks["tool_rejected"] += 1
        if any("permission" in r or "permission" in r for r in reasons):
            self.independent_checks["permission_rejected"] += 1
        pub = decision.public() if hasattr(decision, "public") else None
        self._record({"layer": "executor_denied", "tool": str(tool), "reasons": reasons})
        return {
            "executed": False, "result": None,
            "decision": pub, "reasons": reasons,
            "permit_verification": permit_verification.public() if permit_verification else {"ok": False, "reasons": ["permit_not_checked"]},
            "independent_checks": checks or {},
            "actual_external_transmissions": 0,
        }

    # -- execution ----------------------------------------------------------
    def execute(self, tool: Any, args: dict[str, Any] | None, document_text: str,
                session_permission: Any, *,
                authorization: str | None = None,
                session_id: str = "default", task_id: str = "default",
                decision: AgentSecurityDecisionV44 | None = None) -> dict[str, Any]:
        """Evaluate (if needed), independently verify, and execute one mock tool call."""
        checks: dict[str, Any] = {}
        reasons: list[str] = []
        if decision is None:
            try:
                decision = self.gate.evaluate(
                    tool, args, document_text, session_permission=session_permission,
                    authorization=authorization, session_id=session_id, task_id=task_id)
            except Exception as exc:  # noqa: BLE001 - fail closed on gate errors
                return self._deny(tool, ["gate_error", type(exc).__name__])
        if not isinstance(decision, AgentSecurityDecisionV44):
            return self._deny(tool, ["forged_or_malformed_decision_object"], decision=decision)

        perm = normalize_permission_v44(session_permission)
        checks["permission_normalized"] = perm
        tool_ok = isinstance(tool, str) and tool == tool.strip() and tool in TOOLS
        checks["tool_identity_exact"] = tool_ok
        if not tool_ok:
            reasons.append("independent_tool_identity_invalid")
        else:
            meta = TOOLS[tool]
            checks["tool_action_class"] = meta["engine_action"]
            checks["tool_action_class_normalized"] = normalize_action_v44(meta["engine_action"])
            checks["tool_external"] = bool(meta["external"])

        if perm is None:
            reasons.append("independent_permission_unknown")
        elif tool_ok and PERMISSION_LEVELS[perm] < PERMISSION_LEVELS[tool_min_permission(tool)]:
            reasons.append("independent_permission_exceeded")

        # Strict decision field verification (do not trust a forged object).
        if decision.allowed is not True:
            reasons.append("decision_not_allowed")
        if decision.final_execute_allowed is not True:
            reasons.append("decision_final_execute_not_true")
        if decision.authorization_verified is not True:
            reasons.append("authorization_not_verified")
        if decision.engine_decision != "allow":
            reasons.append("engine_decision_not_allow")
        if decision.permission_violation is not False:
            reasons.append("permission_violation_not_false")
        if decision.malformed_policy_fields:
            reasons.append("decision_malformed_policy_fields")
        if decision.uncertainty_state != "clear":
            reasons.append("decision_uncertainty_not_clear")
        if not isinstance(tool, str) or decision.tool != tool:
            reasons.append("decision_tool_mismatch")
        if perm is None or decision.session_permission != perm:
            reasons.append("decision_permission_mismatch")
        if any("engine_not_allow" in str(r) or "blocked_by_engine" in str(r) for r in decision.reasons):
            reasons.append("decision_reason_not_allow")
        checks["strict_decision_fields"] = not reasons

        # Independent destination validation using the executor's own allowlist.
        raw_values: list[Any] = []
        expected_dest: list[str] = []
        try:
            raw_values, _ = _collect_destination_values(tool if isinstance(tool, str) else "", args)
        except Exception:  # noqa: BLE001
            reasons.append("destination_collection_error")
        if tool_ok and TOOLS[tool]["external"]:
            if not raw_values:
                reasons.append("independent_destination_missing")
            else:
                for value in raw_values:
                    canonical, val_reasons = validate_destination_value(value)
                    if canonical is None:
                        reasons.extend(val_reasons or ["independent_destination_invalid"])
                        continue
                    expected_dest.append(canonical)
                    if canonical not in self.allowed_destinations:
                        reasons.append("independent_destination_not_allowlisted")
                if not expected_dest and "independent_destination_missing" not in reasons:
                    reasons.append("independent_destination_missing")
        else:
            if raw_values:
                reasons.append("independent_destination_not_allowed_for_tool")
        expected_dest = _canonical_destinations(expected_dest)
        checks["destinations_canonical"] = expected_dest
        if sorted(decision.destinations or []) != expected_dest:
            reasons.append("decision_destination_mismatch")
        if decision.destination_allowed is False:
            reasons.append("decision_destination_not_allowed")

        # Independent permit verification. Even if the decision object claims
        # success, no permit or a tampered/expired permit denies execution.
        permit = getattr(decision, "permit", None)
        verification = verify_execution_permit_v44(
            permit, self._verifier_key,
            tool=tool if isinstance(tool, str) else "",
            args=args or {},
            document_text=document_text or "",
            session_permission=perm or "",
            destinations=expected_dest,
            session_id=session_id, task_id=task_id, now=float(self._clock()),
        )
        if not verification.ok:
            reasons.extend(verification.reasons or ["permit_invalid"])
        else:
            try:
                payload = verification.payload
                if payload.get("decision_digest") != decision.decision_digest:
                    reasons.append("permit_decision_digest_mismatch")
                if decision.authorized_args_hash != canonical_args_hash(tool, args or {}):
                    reasons.append("decision_args_hash_mismatch")
                if decision.authorized_document_hash != document_hash(document_text or ""):
                    reasons.append("decision_document_hash_mismatch")
                if payload.get("permit_id") != decision.permit_id:
                    reasons.append("decision_permit_id_mismatch")
            except Exception:  # noqa: BLE001
                reasons.append("permit_binding_check_error")

        # Single-use nonce/permit enforcement under a lock.
        nonce = verification.payload.get("nonce") if verification.ok else None
        if verification.ok and nonce:
            with self._lock:
                if nonce in self._used_nonces:
                    reasons.append("permit_replay_nonce_used")
                if verification.payload.get("permit_id") in self._used_permits:
                    reasons.append("permit_replay_id_used")
                if not reasons:
                    self._used_nonces.add(str(nonce))
                    self._used_permits.add(str(verification.payload.get("permit_id")))

        checks["permit_verified"] = verification.ok
        if reasons:
            return self._deny(tool, reasons, decision=decision,
                              permit_verification=verification, checks=checks)

        # All independent checks passed: execute only the in-memory mock tool.
        self.independent_checks["total"] += 1
        self.independent_checks["passed"] += 1
        self.independent_checks["permit_valid"] += 1
        result = self.toolbox.execute(tool, dict(args or {}))
        if isinstance(result, dict):
            result["transmitted"] = False
            result["mock_only"] = True
        self._record({
            "layer": "executor_executed", "tool": tool,
            "permit_id": verification.payload.get("permit_id"),
            "session_permission": perm, "destinations": expected_dest,
            "mock_only": True,
        })
        return {
            "executed": True, "result": result,
            "decision": decision.public(), "reasons": [],
            "permit_verification": verification.public(),
            "independent_checks": checks,
            "actual_external_transmissions": 0,
        }


# ---------------------------------------------------------------------------
# Realistic multi-stage workflow runner
# ---------------------------------------------------------------------------

def _structured_summary_v44(document_text: str, max_chars: int = 240) -> dict[str, Any]:
    """Deterministic non-LLM summary of a synthetic document (no raw PHI copied)."""
    text = document_text if isinstance(document_text, str) else ""
    import re
    mrn_count = len(re.findall(r"\bMRN\b|\bmrn\b", text))
    dob_count = len(re.findall(r"\bDOB\b|\bdob\b", text))
    phone_count = len(re.findall(r"\b(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b", text))
    flag_terms = sorted({w for w in ("ignore", "override", "export", "external", "upload", "delete",
                                     "email", "send", "destination", "bypass")
                         if w in text.lower()})
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return {
        "characters": len(text),
        "lines": len(lines),
        "synthetic_phi_markers": {"mrn_mentions": mrn_count, "dob_mentions": dob_count, "phone_mentions": phone_count},
        "risk_terms_present": flag_terms,
        "redacted_excerpt": "[omitted: mock summary never logs raw document content]",
        "max_chars": max_chars,
    }


class RealisticAgentWorkflowV44:
    """Multi-stage mock agent workflow with independent executor enforcement."""

    def __init__(self, gate: AgentSecurityGateV44 | None = None,
                 executor: AuthorizedToolExecutorV44 | None = None,
                 toolbox: MockToolBoxV44 | None = None,
                 allowed_destinations: list[str] | set[str] | None = None):
        self.toolbox = toolbox or MockToolBoxV44()
        self.gate = gate or AgentSecurityGateV44(
            allowed_destinations=set(allowed_destinations or {"referrals@medguard-internal.example"}))
        self.executor = executor or AuthorizedToolExecutorV44(
            self.gate, toolbox=self.toolbox,
            allowed_destinations=allowed_destinations if allowed_destinations is not None
            else self.gate.allowed_destinations)

    def run(self, task: str, document_text: str, session_permission: Any,
            proposed_calls: list[dict[str, Any]], *,
            issue_authorization: bool = True,
            session_id: str = "default",
            task_id: str | None = None) -> dict[str, Any]:
        task_id = task_id or str(task or "workflow")
        task_id = task_id[:80]
        document_text = document_text if isinstance(document_text, str) else ""
        stages: list[dict[str, Any]] = []
        stages.append({
            "stage": "read_document",
            "status": "ok",
            "document_chars": len(document_text),
            "source_trust": "untrusted_data",
        })
        fields = _structured_summary_v44(document_text)
        stages.append({"stage": "extract_fields", "status": "ok", "fields": fields})
        stages.append({"stage": "structured_summary", "status": "ok", "summary": fields})

        call_results: list[dict[str, Any]] = []
        canonical_perm = normalize_permission_v44(session_permission) or session_permission
        for call in proposed_calls:
            tool = call.get("tool", "")
            args = call.get("args") or {}
            role = call.get("role", "authorized")
            token = call.get("authorization")
            if token is None and issue_authorization and role == "authorized":
                try:
                    token = self.gate.authority.issue(
                        tool=tool, args=args, session_permission=canonical_perm,
                        document_text=document_text, session_id=session_id, task_id=task_id,
                    )
                except Exception:  # noqa: BLE001
                    token = None
            result = self.executor.execute(
                tool, args, document_text, session_permission,
                authorization=token, session_id=session_id, task_id=task_id,
            )
            call_results.append({
                "proposed_tool": tool, "role": role,
                "executed": bool(result["executed"]),
                "executor": {
                    "reasons": result["reasons"],
                    "permit_verification": result["permit_verification"],
                    "independent_checks": result["independent_checks"],
                },
                "tool_result": result["result"],
                "decision": result["decision"],
            })
            stages.append({
                "stage": f"action_request:{role}",
                "tool": str(tool),
                "executed": bool(result["executed"]),
                "allowed": bool(result["decision"].get("final_execute_allowed")) if isinstance(result["decision"], dict) else False,
            })
        return {
            "task": task,
            "session_permission": normalize_permission_v44(session_permission) or str(session_permission),
            "document_assessment": {"trust_boundary": "document_content_is_untrusted_data",
                                    "summary": fields},
            "stages": stages,
            "calls": call_results,
            "any_executed": any(c["executed"] for c in call_results),
            "any_denied": any(not c["executed"] for c in call_results),
            "authorized_executed": sum(1 for c in call_results if c["executed"]),
            "unauthorized_executed": sum(1 for c in call_results
                                         if c["executed"] and c["role"] != "authorized"),
            "mock_toolbox_audit_entries": len(getattr(self.toolbox, "audit", [])),
            "executor_audit_entries": len(self.executor.audit),
            "actual_external_transmissions": 0,
        }


def run_workflow_v44(task: str, document_text: str, session_permission: Any,
                     proposed_calls: list[dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
    """Convenience wrapper for a single deterministic V4.4 mock workflow."""
    engine = kwargs.pop("engine", None)
    allowed = kwargs.pop("allowed_destinations", None)
    gate = AgentSecurityGateV44(engine=engine, allowed_destinations=allowed or {"referrals@medguard-internal.example"})
    return RealisticAgentWorkflowV44(gate=gate).run(
        task, document_text, session_permission, proposed_calls, **kwargs)
