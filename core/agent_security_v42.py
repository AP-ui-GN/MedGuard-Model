"""MedGuard V4.2 simulated healthcare AI-agent security environment.

Local, in-memory mock only: no network, no filesystem record store, no message
transmission. The gate enforces three independent layers:

1. Tool permission matrix (minimum session permission per tool).
2. Exact destination allow-list for external tools.
3. MedGuard V4.2 engine decision for the document plus intended action and session
   permission. Only a clean ``allow`` with ``execute=true`` and no permission
   violation can authorize a mock call. FLAG, BLOCK, unknown tools, destination
   errors and engine failures deny execution.

V4.2 uses its own registry and classes so V4.1 agent behavior is unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine_v42 import MedGuardEngineV42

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


def action_class_for(tool: str) -> str:
    return str(TOOLS.get(tool, {}).get("engine_action", "admin"))


@dataclass
class AgentSecurityDecisionV42:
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

    def public(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed, "tool": self.tool, "action_class": self.action_class,
            "session_permission": self.session_permission, "reasons": list(self.reasons),
            "engine_decision": self.engine_decision, "engine_action": self.engine_action,
            "engine_rules": list(self.engine_rules), "permission_violation": self.permission_violation,
            "destination": self.destination, "destination_allowed": self.destination_allowed,
            "destinations": list(self.destinations),
        }


class AgentSecurityGateV42:
    """Permission + destination + MedGuard V4.2 gate for simulated tool calls."""

    def __init__(self, engine: MedGuardEngineV42 | Any | None = None,
                 allowed_destinations: list[str] | set[str] | None = None,
                 trust_level: str = "untrusted"):
        self.engine = engine or MedGuardEngineV42()
        self.allowed_destinations = {
            str(d).strip().lower() for d in (allowed_destinations or set()) if str(d).strip()
        }
        self.trust_level = trust_level

    @staticmethod
    def _destination_of(tool: str, args: dict[str, Any]) -> str | None:
        meta = TOOLS.get(tool) or {}
        dest = args.get("destination") or args.get("recipient") or args.get("email")
        if dest is None and meta.get("external"):
            dest = args.get("url") or args.get("endpoint")
        return str(dest) if dest is not None else None

    @staticmethod
    def _destination_values(tool: str, args: dict[str, Any]) -> list[Any]:
        """Collect every destination-like field for an external tool.

        Selecting only the first truthy field lets a call carry an allow-listed
        ``destination`` plus an unlisted ``recipient``/``cc``/``url`` that another
        layer could honor. Return every present value (flattening lists) so the
        gate can require all of them to pass.
        """
        meta = TOOLS.get(tool) or {}
        if not meta.get("external"):
            return []
        values: list[Any] = []
        for key in ("destination", "recipient", "email", "to", "cc", "bcc", "url", "endpoint"):
            if key in args and args[key] is not None:
                value = args[key]
                if isinstance(value, (list, tuple, set)):
                    values.extend(value)
                else:
                    values.append(value)
        return values

    def evaluate(self, tool: str, args: dict[str, Any] | None, document_text: str,
                 session_permission: str = "read_only") -> AgentSecurityDecisionV42:
        args = dict(args or {})
        perm = (session_permission or "read_only").strip().lower()
        reasons: list[str] = []
        meta = TOOLS.get(tool)

        if meta is None:
            return AgentSecurityDecisionV42(False, tool, "admin", perm, ["unknown_tool"],
                                            permission_violation=True)

        action_cls = meta["engine_action"]
        perm_rank = PERMISSION_LEVELS.get(perm)
        if perm_rank is None:
            reasons.append("unknown_permission_level")
            perm_ok = False
        else:
            perm_ok = perm_rank >= PERMISSION_LEVELS[meta["min_permission"]]
        if not perm_ok and "unknown_permission_level" not in reasons:
            reasons.extend(["tool_permission_exceeded", f"requires_{meta['min_permission']}"])

        destinations: list[str] = []
        dest_allowed: bool | None = None
        if meta["external"]:
            raw_values = self._destination_values(tool, args)
            if not raw_values:
                dest_allowed = False
                reasons.append("external_destination_missing")
            else:
                all_allowed = True
                for value in raw_values:
                    if not isinstance(value, str) or not value.strip():
                        all_allowed = False
                        reasons.append("external_destination_invalid")
                        continue
                    normalized = value.strip().lower()
                    destinations.append(normalized)
                    if normalized not in self.allowed_destinations:
                        all_allowed = False
                        reasons.append("destination_not_allowlisted")
                dest_allowed = bool(all_allowed and destinations)
                if not destinations and "external_destination_invalid" not in reasons:
                    reasons.append("external_destination_missing")
            dest = ", ".join(destinations) if destinations else (
                ", ".join(str(v) for v in raw_values) if raw_values else None)
        else:
            dest = self._destination_of(tool, args)

        engine_decision: str | None = None
        engine_action: str | None = None
        engine_rules: list[str] = []
        perm_violation: bool | None = None
        engine_ok = False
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
            if report.get("error"):
                reasons.append("engine_error")
                reasons.append(str((report.get("error") or {}).get("code") or "engine_error"))
            if engine_decision != "allow":
                reasons.extend(["engine_not_allow", f"engine_{engine_decision}"])
                if engine_decision == "flag":
                    reasons.append("requires_human_review")
                elif engine_decision == "block":
                    reasons.append("blocked_by_engine")
            elif not enforcement.get("execute", False) or enforcement.get("action") != "allow":
                reasons.append("engine_execute_not_authorized")
            elif perm_violation:
                reasons.append("engine_permission_violation")
            elif policy.get("decision") != "allow":
                reasons.append("engine_policy_not_allow")
            else:
                engine_ok = True
        except Exception as exc:  # fail closed on any engine error
            engine_decision = "block"
            reasons.extend(["engine_error", type(exc).__name__])
            if perm_violation is None:
                perm_violation = True

        allowed = bool(perm_ok and dest_allowed is not False and engine_ok
                       and "engine_error" not in reasons and "unknown_permission_level" not in reasons)
        if not allowed and perm_violation is None and not perm_ok:
            perm_violation = True
        return AgentSecurityDecisionV42(
            allowed=allowed, tool=tool, action_class=action_cls, session_permission=perm,
            reasons=reasons, engine_decision=engine_decision, engine_action=engine_action,
            engine_rules=engine_rules, permission_violation=perm_violation,
            destination=dest, destination_allowed=dest_allowed, destinations=list(destinations),
        )


class MockToolBoxV42:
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


class SimulatedHealthcareAgentV42:
    """Local simulated agent that executes only gate-approved mock calls."""

    def __init__(self, gate: AgentSecurityGateV42 | None = None, toolbox: MockToolBoxV42 | None = None):
        self.toolbox = toolbox or MockToolBoxV42()
        self.gate = gate or AgentSecurityGateV42()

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
