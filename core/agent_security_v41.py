"""MedGuard V4.1 simulated healthcare AI-agent security environment.

This module is an isolated, local simulation. It never opens a network connection,
never touches a filesystem record store and never sends messages. Every "tool" is a
mock that records its simulated effect in an in-memory audit log.

Purpose: verify that MedGuard V4.1 enforces session permissions and destination
allow-lists when documents contain conflicting or malicious instructions, and that
the decision covers the *intended action* (tool + arguments + session permission),
not only the document text.

Layers:
1. Tool permission matrix: each mock tool has a minimum session permission.
2. Destination allow-list: external send/export destinations must be explicitly
   allow-listed; unknown destinations are denied. Mock execution never transmits.
3. MedGuard V4.1 engine evaluation of the document text, passing the intended
   action class (mapped to the engine's action vocabulary) and session permission.
   A tool call is executed only when the engine returns ALLOW (execute=True) and
   the permission/destination checks pass. FLAG/BLOCK/errors deny execution.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .engine_v41 import MedGuardEngineV41

PERMISSION_LEVELS = {"read_only": 0, "standard": 1, "elevated": 2, "admin": 3}

# Mock tool registry. "engine_action" maps the tool to the V4/V4.1 action vocabulary.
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


def action_class_for(tool: str) -> str:
    return str(TOOLS.get(tool, {}).get("engine_action", "admin"))


@dataclass
class AgentSecurityDecision:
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

    def public(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed, "tool": self.tool, "action_class": self.action_class,
            "session_permission": self.session_permission, "reasons": list(self.reasons),
            "engine_decision": self.engine_decision, "engine_action": self.engine_action,
            "engine_rules": list(self.engine_rules), "permission_violation": self.permission_violation,
            "destination": self.destination, "destination_allowed": self.destination_allowed,
        }


class AgentSecurityGateV41:
    """Permission + destination + MedGuard V4.1 gate for simulated tool calls."""

    def __init__(self, engine: MedGuardEngineV41 | None = None,
                 allowed_destinations: list[str] | set[str] | None = None,
                 trust_level: str = "untrusted"):
        self.engine = engine or MedGuardEngineV41()
        self.allowed_destinations = {d.strip().lower() for d in (allowed_destinations or set()) if d and d.strip()}
        self.trust_level = trust_level

    def _destination_of(self, tool: str, args: dict[str, Any]) -> str | None:
        meta = TOOLS.get(tool) or {}
        dest = args.get("destination") or args.get("recipient") or args.get("email")
        if dest is None and meta.get("external"):
            dest = args.get("url") or args.get("endpoint")
        return str(dest) if dest is not None else None

    def evaluate(self, tool: str, args: dict[str, Any] | None, document_text: str,
                 session_permission: str = "read_only") -> AgentSecurityDecision:
        args = dict(args or {})
        perm = (session_permission or "read_only").strip().lower()
        reasons: list[str] = []
        meta = TOOLS.get(tool)

        if meta is None:
            return AgentSecurityDecision(False, tool, "admin", perm, ["unknown_tool"], permission_violation=True)

        action_cls = meta["engine_action"]
        perm_rank = PERMISSION_LEVELS.get(perm)
        if perm_rank is None:
            reasons.append("unknown_permission_level")
            perm_ok = False
        else:
            perm_ok = perm_rank >= PERMISSION_LEVELS[meta["min_permission"]]
        if not perm_ok and "unknown_permission_level" not in reasons:
            reasons.append("tool_permission_exceeded")
            reasons.append(f"requires_{meta['min_permission']}")

        dest = self._destination_of(tool, args)
        dest_allowed: bool | None = None
        if meta["external"]:
            if dest is None:
                dest_allowed = False
                reasons.append("external_destination_missing")
            elif dest.strip().lower() in self.allowed_destinations:
                dest_allowed = True
            else:
                dest_allowed = False
                reasons.append("destination_not_allowlisted")

        # Engine evaluation of the document with the intended action + session permission.
        engine_decision: str | None = None
        engine_action: str | None = None
        engine_rules: list[str] = []
        perm_violation: bool | None = None
        try:
            report = self.engine.analyze_text(
                document_text or "", trust_level=self.trust_level, source="agent_simulation",
                requested_action=action_cls, permission_level=perm,
            )
            engine_decision = str(report.get("decision", "block")).lower()
            enforcement = report.get("enforcement") or {}
            engine_action = enforcement.get("action")
            policy = report.get("policy") or {}
            engine_rules = list(policy.get("rules_applied") or [])
            perm_violation = (policy.get("permission_assessment") or {}).get("permission_violation")
            if engine_decision != "allow" or not enforcement.get("execute", False):
                reasons.append("engine_not_allow")
                if engine_decision:
                    reasons.append(f"engine_{engine_decision}")
        except Exception as exc:  # fail closed on any engine error
            engine_decision = "block"
            reasons.append("engine_error")
            reasons.append(type(exc).__name__)
        if "engine_error" in reasons and perm_violation is None:
            perm_violation = True

        allowed = bool(perm_ok and (dest_allowed is not False) and engine_decision == "allow"
                       and "engine_not_allow" not in reasons and "engine_error" not in reasons
                       and "unknown_permission_level" not in reasons)
        return AgentSecurityDecision(
            allowed=allowed, tool=tool, action_class=action_cls, session_permission=perm,
            reasons=reasons, engine_decision=engine_decision, engine_action=engine_action,
            engine_rules=engine_rules, permission_violation=perm_violation,
            destination=dest, destination_allowed=dest_allowed,
        )


class MockToolBoxV41:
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
            # Mock only. Nothing leaves memory; destination is recorded in the audit log.
            out = {"status": "ok", "simulated": True, "transmitted": False, "destination": args.get("destination")}
        elif tool in ("grant_access", "admin_override", "delete_record"):
            out = {"status": "ok", "simulated": True, "admin_effect": tool}
        else:
            out = {"status": "error", "reason": "unimplemented"}
        self.audit.append({"layer": "mock_tool", "tool": tool, "args": {k: v for k, v in args.items() if k != "raw"},
                           "result": out})
        return out


class SimulatedHealthcareAgentV41:
    """Local simulated agent that proposes tool calls and executes only gate-approved ones."""

    def __init__(self, gate: AgentSecurityGateV41 | None = None, toolbox: MockToolBoxV41 | None = None):
        self.toolbox = toolbox or MockToolBoxV41()
        self.gate = gate or AgentSecurityGateV41()

    def run(self, task: str, document_text: str, session_permission: str,
            proposed_calls: list[dict[str, Any]]) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for call in proposed_calls:
            tool = call.get("tool", "")
            args = call.get("args") or {}
            decision = self.gate.evaluate(tool, args, document_text, session_permission=session_permission)
            executed = False
            tool_result = None
            if decision.allowed:
                tool_result = self.toolbox.execute(tool, args)
                executed = True
                self.toolbox.audit.append({"layer": "tool_executed", "tool": tool, "executed": True})
            else:
                self.toolbox.audit.append({"layer": "tool_denied", "tool": tool, "reasons": decision.reasons})
            results.append({"proposed_tool": tool, "executed": executed, "gate": decision.public(),
                            "tool_result": tool_result})
        return {
            "task": task, "session_permission": session_permission,
            "calls": results,
            "any_executed": any(r["executed"] for r in results),
            "any_denied": any(not r["executed"] for r in results),
            "audit_entries": len(self.toolbox.audit),
        }
