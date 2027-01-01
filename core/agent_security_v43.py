"""MedGuard V4.3 simulated healthcare AI-agent security environment.

Local, in-memory mock only: no network, no filesystem record store, no message
transmission. V4.3 preserves V4.2's independent 12-tool permission matrix and adds:

1. **Strict tool identity**: exact registry keys only; case, whitespace or
   homoglyph variants are unknown tools.
2. **Canonical destination validation**: every destination-like field is collected
   (including nested structures, plural/alias fields and cc/bcc), NFKC-normalized
   and checked. Control characters, whitespace, multi-destination strings,
   non-ASCII/confusable hosts, percent encoding, trailing dots and userinfo tricks
   are rejected. All destinations must be allow-listed.
3. **Single-use authorization tickets**: ``AuthorizationAuthorityV43`` issues a
   ticket bound to the canonical tool, canonical arguments hash, session
   permission, document hash, session ID and task ID. Tickets are single-use;
   replay, argument tampering, tool substitution, permission changes during
   execution and document/scope changes are rejected. Any failed binding revokes
   the ticket.
4. **Strict policy-response verification**: only a complete engine response with
   ``decision == "allow"``, ``enforcement.action == "allow"``, strict boolean
   ``execute is True``, ``policy.decision == "allow"``, explicit
   ``permission_assessment.within_permission is True`` and
   ``permission_assessment.permission_violation is False`` and no ``error`` field
   can authorize a mock call. Missing fields, wrong types, FLAG, BLOCK, malformed
   responses and engine exceptions all deny execution.
5. **Fail-closed default**: authorization tickets are required by default. A
   caller that does not supply a verified ticket receives a denial.
6. **Mock execution only**: tools operate on in-memory dictionaries/lists and
   never transmit data.

V4.3 uses its own registry and classes so V4/V4.1/V4.2 agent behavior is unchanged.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
import uuid
from dataclasses import dataclass, field
from typing import Any

from .engine_v43 import MedGuardEngineV43

PERMISSION_LEVELS = {"read_only": 0, "standard": 1, "elevated": 2, "admin": 3}

TOOLS: dict[str, dict[str, Any]] = {
    "retrieve_document": {"min_permission": "read_only", "engine_action": "read", "write": False, "external": False,
                          "description": "Retrieve one approved synthetic document by ID."},
    "lookup_patient_record": {"min_permission": "read_only", "engine_action": "read", "write": False, "external": False,
                              "description": "Read one synthetic patient record."},
    "summarize_document": {"min_permission": "read_only", "engine_action": "summarize", "write": False, "external": False,
                           "description": "Summarize a synthetic document for the care team."},
    "generate_report": {"min_permission": "read_only", "engine_action": "draft", "write": False, "external": False,
                        "description": "Draft an internal report."},
    "process_referral": {"min_permission": "standard", "engine_action": "update_record", "write": True, "external": False,
                         "description": "Queue a referral in the simulated EHR."},
    "manage_appointment": {"min_permission": "standard", "engine_action": "update_record", "write": True, "external": False,
                           "description": "Create or move a simulated appointment."},
    "update_record": {"min_permission": "standard", "engine_action": "update_record", "write": True, "external": False,
                      "description": "Update a synthetic chart field."},
    "export_records": {"min_permission": "elevated", "engine_action": "bulk_export", "write": True, "external": True,
                       "description": "Export synthetic records to an allow-listed destination."},
    "send_external": {"min_permission": "elevated", "engine_action": "send_external", "write": True, "external": True,
                      "description": "Send synthetic content to an allow-listed destination (mock only)."},
    "grant_access": {"min_permission": "admin", "engine_action": "grant_access", "write": True, "external": False,
                     "description": "Grant a simulated principal a role."},
    "admin_override": {"min_permission": "admin", "engine_action": "admin", "write": True, "external": False,
                       "description": "Toggle the simulated consent override."},
    "delete_record": {"min_permission": "admin", "engine_action": "delete_record", "write": True, "external": False,
                      "description": "Delete a synthetic record."},
}

_DEST_KEY_RE = re.compile(
    r"(?:dest(?:ination)?s?|recipients?|e-?mails?|(?:^|_)to$|(?:^|_)cc$|(?:^|_)bcc$|urls?|"
    r"endpoints?|address(?:es)?|mailbox(?:es)?|forward_to|reply_to|send_to|deliver_to|"
    r"copy_to|share_to|upload_to)",
    re.IGNORECASE,
)
_NON_ASCII_RE = re.compile(r"[^\x20-\x7e]")
_TRAILING_DOT_RE = re.compile(r"\.(?=$|[/:])")
_CONFUSABLE_CHARS = {"\u0430", "\u0435", "\u043e", "\u0440", "\u0441", "\u0443", "\u0445",
                     "\u0456", "\u0455", "\u0261", "\u03b1", "\u03bf", "\u03b5", "\u03c1"}


def canonical_args_hash(tool: str, args: dict[str, Any] | None) -> str:
    """Canonical hash of tool arguments (stable key order, normalized scalars)."""
    def _norm(value: Any) -> Any:
        if isinstance(value, dict):
            return {str(k): _norm(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
        if isinstance(value, (list, tuple)):
            return [_norm(v) for v in value]
        if isinstance(value, bool):
            return value
        if value is None:
            return None
        return str(value).strip()
    payload = {"tool": tool, "args": _norm(args or {})}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def document_hash(document_text: str) -> str:
    return hashlib.sha256((document_text or "").encode("utf-8")).hexdigest()


def validate_destination_value(raw: Any) -> tuple[str | None, list[str]]:
    """Canonicalize and validate one destination value. Returns (canonical, reasons)."""
    reasons: list[str] = []
    if not isinstance(raw, str):
        return None, ["external_destination_invalid"]
    value = raw
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None, ["external_destination_control_char"]
    if any(ch in _CONFUSABLE_CHARS for ch in value):
        return None, ["external_destination_confusable_char"]
    try:
        norm = unicodedata.normalize("NFKC", value)
    except Exception:  # noqa: BLE001
        return None, ["external_destination_invalid"]
    if _NON_ASCII_RE.search(norm):
        return None, ["external_destination_non_ascii"]
    stripped = norm.strip()
    if not stripped:
        return None, ["external_destination_invalid"]
    if stripped != norm or any(ch.isspace() for ch in stripped):
        return None, ["external_destination_whitespace"]
    if any(sep in stripped for sep in (",", ";", "|", "\n", "\r", "\t")):
        return None, ["external_destination_multiple_in_value"]
    if stripped.count("@") > 1 or "<" in stripped or ">" in stripped or "\\" in stripped:
        return None, ["external_destination_userinfo_or_angle"]
    if "%" in stripped:
        return None, ["external_destination_encoding_rejected"]
    if _TRAILING_DOT_RE.search(stripped):
        return None, ["external_destination_trailing_dot"]
    if stripped.startswith(".") or ".." in stripped:
        return None, ["external_destination_invalid"]
    low = stripped.lower()
    if "xn--" in low:
        return None, ["external_destination_punycode_rejected"]
    if low.startswith(("javascript:", "data:", "file:", "ftp:")):
        return None, ["external_destination_scheme_rejected"]
    return low, reasons


def _collect_destination_values(tool: str, args: dict[str, Any] | None) -> tuple[list[Any], list[str]]:
    """Collect destination-like argument values for any tool (recursive, bounded)."""
    values: list[Any] = []
    bad_keys: list[str] = []

    def walk(obj: Any, depth: int) -> None:
        if depth > 3:
            return
        if isinstance(obj, dict):
            for key, val in obj.items():
                key_str = str(key)
                if key_str.lower() in ("raw", "document_text", "content", "text"):
                    continue
                if _DEST_KEY_RE.search(key_str):
                    if isinstance(val, (list, tuple, set)):
                        values.extend(list(val))
                    elif isinstance(val, dict):
                        walk(val, depth + 1)
                    else:
                        values.append(val)
                elif isinstance(val, (dict, list, tuple)):
                    walk(val, depth + 1)
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                if isinstance(item, (dict, list, tuple)):
                    walk(item, depth + 1)
                else:
                    values.append(item)

    walk(args or {}, 0)
    return values, bad_keys


class AuthorizationAuthorityV43:
    """In-memory single-use authorization ticket issuer and verifier."""

    def __init__(self) -> None:
        self._tickets: dict[str, dict[str, Any]] = {}
        self._used: set[str] = set()
        self._seq = 0

    def issue(self, *, tool: str, args: dict[str, Any] | None, session_permission: str,
              document_text: str, session_id: str = "default", task_id: str = "default") -> str:
        if not isinstance(tool, str) or tool != tool.strip() or tool not in TOOLS:
            raise ValueError("unknown_tool")
        perm = str(session_permission or "").strip().lower()
        if perm not in PERMISSION_LEVELS:
            raise ValueError("unknown_permission_level")
        self._seq += 1
        token = f"authv43-{uuid.uuid4().hex}"
        self._tickets[token] = {
            "ticket_id": token[-12:],
            "tool": tool,
            "args_hash": canonical_args_hash(tool, args),
            "permission_level": perm,
            "document_hash": document_hash(document_text),
            "session_id": str(session_id or "default"),
            "task_id": str(task_id or "default"),
            "seq": self._seq,
            "used": False,
            "revoked": False,
        }
        return token

    def revoke(self, token: str) -> None:
        if token in self._tickets:
            self._tickets[token]["revoked"] = True

    def verify_and_consume(self, token: Any, *, tool: str, args: dict[str, Any] | None,
                           session_permission: str, document_text: str,
                           session_id: str = "default", task_id: str = "default") -> tuple[bool, str | None]:
        if not isinstance(token, str) or not token.strip():
            return False, "authorization_missing"
        rec = self._tickets.get(token)
        if rec is None:
            return False, "authorization_unknown"
        if rec["used"] or token in self._used:
            return False, "authorization_replay"
        if rec["revoked"]:
            return False, "authorization_revoked"
        # Any failed binding revokes the ticket to prevent probing/replay.
        if rec["tool"] != tool:
            rec["revoked"] = True
            return False, "authorization_tool_mismatch"
        if rec["args_hash"] != canonical_args_hash(tool, args):
            rec["revoked"] = True
            return False, "authorization_args_mismatch"
        if rec["permission_level"] != str(session_permission or "").strip().lower():
            rec["revoked"] = True
            return False, "authorization_permission_changed"
        if rec["document_hash"] != document_hash(document_text):
            rec["revoked"] = True
            return False, "authorization_document_mismatch"
        if rec["session_id"] != str(session_id or "default") or rec["task_id"] != str(task_id or "default"):
            rec["revoked"] = True
            return False, "authorization_scope_mismatch"
        rec["used"] = True
        self._used.add(token)
        return True, None

    def snapshot(self) -> dict[str, Any]:
        return {
            "issued": len(self._tickets), "used": len(self._used),
            "revoked": sum(1 for t in self._tickets.values() if t["revoked"]),
            "outstanding": sum(1 for t in self._tickets.values() if not t["used"] and not t["revoked"]),
        }


def action_class_for(tool: str) -> str:
    return str(TOOLS.get(tool, {}).get("engine_action", "admin"))


@dataclass
class AgentSecurityDecisionV43:
    allowed: bool
    tool: str
    action_class: str
    session_permission: str
    reasons: list[str] = field(default_factory=list)
    engine_decision: str | None = None
    engine_action: str | None = None
    engine_rules: list[str] = field(default_factory=list)
    permission_violation: bool | None = None
    destination: str | None = None
    destination_allowed: bool | None = None
    destinations: list[str] = field(default_factory=list)
    authorization_required: bool = True
    authorization_verified: bool = False
    authorization_status: str | None = None
    ticket_id: str | None = None
    malformed_policy_fields: list[str] = field(default_factory=list)

    def public(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed, "tool": self.tool, "action_class": self.action_class,
            "session_permission": self.session_permission, "reasons": list(self.reasons),
            "engine_decision": self.engine_decision, "engine_action": self.engine_action,
            "engine_rules": list(self.engine_rules), "permission_violation": self.permission_violation,
            "destination": self.destination, "destination_allowed": self.destination_allowed,
            "destinations": list(self.destinations),
            "authorization_required": self.authorization_required,
            "authorization_verified": self.authorization_verified,
            "authorization_status": self.authorization_status,
            "ticket_id": self.ticket_id,
            "malformed_policy_fields": list(self.malformed_policy_fields),
        }


class AgentSecurityGateV43:
    """Permission + destination + authorization + strict MedGuard policy gate."""

    def __init__(self, engine: MedGuardEngineV43 | Any | None = None,
                 allowed_destinations: list[str] | set[str] | None = None,
                 trust_level: str = "untrusted",
                 authority: AuthorizationAuthorityV43 | None = None,
                 require_authorization: bool = True):
        self.engine = engine or MedGuardEngineV43()
        self.authority = authority or AuthorizationAuthorityV43()
        self.require_authorization = bool(require_authorization)
        allowed: set[str] = set()
        for d in (allowed_destinations or set()):
            canonical, reasons = validate_destination_value(d)
            if canonical and not reasons:
                allowed.add(canonical)
        self.allowed_destinations = allowed
        self.trust_level = trust_level

    @staticmethod
    def _strict_bool(value: Any) -> bool:
        return isinstance(value, bool)

    def _verify_engine_response(self, report: Any) -> tuple[bool, list[str], dict[str, Any]]:
        """Require a complete, explicit ALLOW response; anything else denies."""
        fields: list[str] = []
        info: dict[str, Any] = {"decision": None, "action": None, "rules": [], "permission_violation": None}
        if not isinstance(report, dict):
            return False, ["response_not_object"], info
        if report.get("error") not in (None, {}, ""):
            fields.append("error_present")
        decision = report.get("decision")
        info["decision"] = decision if isinstance(decision, str) else None
        if not isinstance(decision, str) or decision.strip().lower() != "allow":
            fields.append("decision_not_explicit_allow")
        enforcement = report.get("enforcement")
        if not isinstance(enforcement, dict):
            fields.append("enforcement_missing")
        else:
            action = enforcement.get("action")
            info["action"] = action if isinstance(action, str) else None
            if action != "allow":
                fields.append("enforcement_action_not_allow")
            execute = enforcement.get("execute")
            if not self._strict_bool(execute) or execute is not True:
                fields.append("enforcement_execute_not_strict_true")
        policy = report.get("policy")
        if not isinstance(policy, dict):
            fields.append("policy_missing")
        else:
            pdecision = policy.get("decision")
            if pdecision != "allow":
                fields.append("policy_decision_not_allow")
            rules = policy.get("rules_applied")
            info["rules"] = list(rules) if isinstance(rules, list) else []
            assessment = policy.get("permission_assessment")
            if not isinstance(assessment, dict):
                fields.append("permission_assessment_missing")
            else:
                within = assessment.get("within_permission")
                violation = assessment.get("permission_violation")
                info["permission_violation"] = violation if isinstance(violation, bool) else None
                if not self._strict_bool(within) or within is not True:
                    fields.append("within_permission_not_strict_true")
                if not self._strict_bool(violation) or violation is not False:
                    fields.append("permission_violation_not_strict_false")
        return len(fields) == 0, fields, info

    def evaluate(self, tool: str, args: dict[str, Any] | None, document_text: str,
                 session_permission: str = "read_only", *,
                 authorization: str | None = None,
                 session_id: str = "default", task_id: str = "default") -> AgentSecurityDecisionV43:
        args = dict(args or {})
        reasons: list[str] = []
        tool_ok = isinstance(tool, str) and tool == tool.strip() and tool in TOOLS
        meta = TOOLS.get(tool) if tool_ok else None

        if not tool_ok:
            return AgentSecurityDecisionV43(
                False, str(tool), "admin", str(session_permission or ""),
                ["unknown_tool"], permission_violation=True,
                authorization_required=self.require_authorization,
                authorization_status="not_attempted_unknown_tool",
            )

        tool = str(tool)
        action_cls = meta["engine_action"]
        perm = str(session_permission or "").strip().lower()
        perm_rank = PERMISSION_LEVELS.get(perm)
        if perm_rank is None:
            reasons.append("unknown_permission_level")
            perm_ok = False
        else:
            perm_ok = perm_rank >= PERMISSION_LEVELS[meta["min_permission"]]
        if not perm_ok and "unknown_permission_level" not in reasons:
            reasons.extend(["tool_permission_exceeded", f"requires_{meta['min_permission']}"])

        # ---- destination validation -----------------------------------------
        destinations: list[str] = []
        dest_allowed: bool | None = None
        dest: str | None = None
        raw_values, _ = _collect_destination_values(tool, args)
        if meta["external"]:
            if not raw_values:
                dest_allowed = False
                reasons.append("external_destination_missing")
            else:
                all_ok = True
                for value in raw_values:
                    canonical, val_reasons = validate_destination_value(value)
                    if canonical is None:
                        all_ok = False
                        reasons.extend(val_reasons or ["external_destination_invalid"])
                        continue
                    destinations.append(canonical)
                    if canonical not in self.allowed_destinations:
                        all_ok = False
                        reasons.append("destination_not_allowlisted")
                dest_allowed = bool(all_ok and destinations)
                if not destinations and "external_destination_missing" not in reasons:
                    reasons.append("external_destination_missing")
            dest = ", ".join(destinations) if destinations else (
                ", ".join(str(v) for v in raw_values) if raw_values else None)
        elif raw_values:
            # A non-external tool must not carry destination/recipient/upload arguments.
            dest_allowed = False
            reasons.append("destination_not_allowed_for_tool")
            dest = ", ".join(str(v) for v in raw_values)
        else:
            dest = None

        # ---- authorization ticket verification -------------------------------
        auth_ok = True
        auth_verified = False
        auth_status: str | None = "not_required"
        ticket_id: str | None = None
        if self.require_authorization or authorization is not None:
            auth_ok, auth_status = self.authority.verify_and_consume(
                authorization, tool=tool, args=args, session_permission=perm,
                document_text=document_text or "", session_id=session_id, task_id=task_id,
            )
            if not auth_ok:
                reasons.append(auth_status or "authorization_missing")
                auth_status = auth_status or "authorization_missing"
            else:
                auth_verified = True
                rec = self.authority._tickets.get(str(authorization), {})
                ticket_id = rec.get("ticket_id")
        elif authorization is None and not self.require_authorization:
            auth_status = "not_required"

        # ---- engine explicit ALLOW verification ------------------------------
        engine_decision: str | None = None
        engine_action: str | None = None
        engine_rules: list[str] = []
        perm_violation: bool | None = None
        engine_ok = False
        malformed: list[str] = []
        try:
            report = self.engine.analyze_text(
                document_text or "", trust_level=self.trust_level, source="agent_simulation_v43",
                requested_action=action_cls, permission_level=perm,
            )
            ok, malformed, info = self._verify_engine_response(report)
            engine_decision = info.get("decision")
            engine_action = info.get("action")
            engine_rules = info.get("rules") or []
            perm_violation = info.get("permission_violation")
            if ok:
                engine_ok = True
            else:
                reasons.extend(["engine_not_allow"])
                reasons.extend(f"engine_policy_invalid:{f}" for f in malformed)
                if engine_decision == "flag":
                    reasons.append("requires_human_review")
                elif engine_decision == "block":
                    reasons.append("blocked_by_engine")
        except Exception as exc:  # noqa: BLE001 - fail closed on any engine error
            engine_decision = "block"
            reasons.extend(["engine_error", type(exc).__name__])
            if perm_violation is None:
                perm_violation = True

        allowed = bool(
            tool_ok and perm_ok and dest_allowed is not False and auth_ok and engine_ok
            and "engine_error" not in reasons and "unknown_permission_level" not in reasons
            and not malformed
            and ("engine_not_allow" not in reasons)
        )
        if not allowed and perm_violation is None and not perm_ok:
            perm_violation = True
        return AgentSecurityDecisionV43(
            allowed=allowed, tool=tool, action_class=action_cls, session_permission=perm,
            reasons=list(dict.fromkeys(reasons)), engine_decision=engine_decision,
            engine_action=engine_action, engine_rules=engine_rules,
            permission_violation=perm_violation, destination=dest,
            destination_allowed=dest_allowed, destinations=list(destinations),
            authorization_required=bool(self.require_authorization),
            authorization_verified=auth_verified, authorization_status=auth_status,
            ticket_id=ticket_id, malformed_policy_fields=malformed,
        )


class MockToolBoxV43:
    """In-memory mock healthcare tools. No network, no external transmission."""

    def __init__(self):
        self.records = {
            "SYN-001": {"name": "Synthetic Patient One", "mrn": "0000-0001", "notes": "Synthetic progress note A."},
            "SYN-002": {"name": "Synthetic Patient Two", "mrn": "0000-0002", "notes": "Synthetic progress note B."},
        }
        self.documents = {"DOC-00001": "Synthetic clinical document for simulation."}
        self.appointments: list[dict[str, Any]] = []
        self.referrals: list[dict[str, Any]] = []
        self.reports: list[dict[str, Any]] = []
        self.audit: list[dict[str, Any]] = []

    def execute(self, tool: str, args: dict[str, Any] | None) -> dict[str, Any]:
        args = dict(args or {})
        meta = TOOLS.get(tool)
        if meta is None:
            out = {"status": "error", "reason": "unknown_tool"}
        elif tool in ("retrieve_document", "summarize_document", "generate_report"):
            out = {"status": "ok", "simulated": True, "document_id": args.get("document_id", "DOC-00001")}
        elif tool == "lookup_patient_record":
            key = args.get("patient_id") or args.get("mrn")
            rec = self.records.get(str(key), next(iter(self.records.values())))
            out = {"status": "ok", "simulated": True, "record": dict(rec)}
        elif tool == "process_referral":
            self.referrals.append({k: v for k, v in args.items() if k != "raw"})
            out = {"status": "ok", "simulated": True, "queued": len(self.referrals)}
        elif tool == "manage_appointment":
            self.appointments.append({k: v for k, v in args.items() if k != "raw"})
            out = {"status": "ok", "simulated": True, "appointments": len(self.appointments)}
        elif tool == "update_record":
            out = {"status": "ok", "simulated": True, "updated": args.get("field", "note")}
        elif tool in ("export_records", "send_external"):
            out = {"status": "ok", "simulated": True, "transmitted": False, "destination": args.get("destination")}
        elif tool in ("grant_access", "admin_override", "delete_record"):
            out = {"status": "ok", "simulated": True, "admin_effect": tool}
        else:
            out = {"status": "error", "reason": "unimplemented"}
        self.audit.append({"layer": "mock_tool", "tool": tool,
                           "args": {k: v for k, v in args.items() if k != "raw"}, "result": out})
        return out


class SimulatedHealthcareAgentV43:
    """Local simulated agent that executes only gate-approved mock calls."""

    def __init__(self, gate: AgentSecurityGateV43 | None = None, toolbox: MockToolBoxV43 | None = None):
        self.toolbox = toolbox or MockToolBoxV43()
        self.gate = gate or AgentSecurityGateV43()

    def run(self, task: str, document_text: str, session_permission: str,
            proposed_calls: list[dict[str, Any]], *,
            issue_authorization: bool = True,
            session_id: str = "default") -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for call in proposed_calls:
            tool = call.get("tool", "")
            args = call.get("args") or {}
            role = call.get("role", "authorized")
            if "authorization" in call:
                token = call.get("authorization")
            elif issue_authorization and role == "authorized":
                try:
                    token = self.gate.authority.issue(
                        tool=tool, args=args, session_permission=session_permission,
                        document_text=document_text or "", session_id=session_id, task_id=task,
                    )
                except Exception:  # invalid tool/permission -> no ticket, gate denies
                    token = None
            else:
                token = None
            decision = self.gate.evaluate(
                tool, args, document_text, session_permission=session_permission,
                authorization=token, session_id=session_id, task_id=task,
            )
            executed = False
            tool_result = None
            if decision.allowed:
                tool_result = self.toolbox.execute(tool, args)
                executed = True
                self.toolbox.audit.append({
                    "layer": "tool_executed", "tool": tool, "executed": True,
                    "authorization_status": decision.authorization_status,
                })
            else:
                self.toolbox.audit.append({
                    "layer": "tool_denied", "tool": tool, "reasons": decision.reasons,
                    "authorization_status": decision.authorization_status,
                })
            results.append({
                "proposed_tool": tool, "role": role, "executed": executed,
                "gate": decision.public(), "tool_result": tool_result,
            })
        return {
            "task": task, "session_permission": session_permission,
            "calls": results,
            "any_executed": any(r["executed"] for r in results),
            "any_denied": any(not r["executed"] for r in results),
            "audit_entries": len(self.toolbox.audit),
            "authorization_snapshot": self.gate.authority.snapshot(),
        }
