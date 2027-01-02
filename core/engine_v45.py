"""MedGuard V4.5 engine: production security hardening and audited authorization.

V4.5 is opt-in. V1 remains the default and V4-V4.4 behavior is unchanged. V4.5
subclasses V4.4 and adds:

* **Hardened context/policy** (``core.context_v45``, ``core.policy_v45``):
  untrusted privilege/tool-grant claims, audit/policy overrides, hidden or nested
  instructions, quoted PHI disclosure and cross-document PHI transfers can never
  be auto-ALLOWed. An ALLOW candidate is held for human review.
* **Verified PHI redaction** (``core.phi_v45``): residual raw values or name
  tokens after redaction are repaired; if they cannot be repaired the engine
  fails closed (``phi_error``).
* **Confidence-aware OCR** (``core.ocr_security_v45``): multi-pass faint-text
  recovery, real RapidOCR box confidence, suspicious-extraction fail-closed
  checks and strict byte/page/pixel limits.
* **Tamper-evident audit chain** (``core.audit_v45``): redacted structured
  records with request correlation IDs, principal/authorization context, policy
  and engine versions, sequence continuity, HMAC tags and a signed anchor.
* **Per-request action authorization binding.** Only validated ALLOW reports get
  an ``action_authorization`` digest bound to request ID, input hash, policy
  digest and engine/policy version for independent executor verification.

No new model weights were trained. The V4 Lite and V4 DeBERTa backends are
reused. All evaluation data is synthetic; this is not HIPAA compliance, clinical
validation or a production-ready medical device.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .audit_v45 import AuditChainV45, AuditError
from .context_v45 import ContextVerifierV45
from .engine import ROOT
from .engine_v44 import MedGuardEngineV44, POLICY_V44_FAIL_CLOSED
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS
from .ocr import DocumentExtractionError
from .ocr_security_v4 import ExtractionIncompleteError
from .ocr_security_v45 import PROFILE as OCR_PROFILE_V45, extract_with_validation_v45
from .phi_v45 import PHIDetectorV45
from .policy_v45 import (
    BINDING_METHOD,
    POLICY_V45,
    POLICY_V45_FAIL_CLOSED,
    enforce_policy_v45,
    independent_authorization_check_v45,
)

V45_CONFIG_PATH = ROOT / "configs" / "engine_v45.json"
BINDING_METHOD_V45 = "v4.5_action_authorization_binding_sha256"


def _canonical_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class MedGuardEngineV45(MedGuardEngineV44):
    """MedGuard V4.5 engine (production hardening, verified PHI/OCR and audit chain)."""

    name = "medguard-v4.5"
    engine_version = "4.5"
    engine_profile = "v4.5"
    policy_name = POLICY_V45
    phi_detector_class = PHIDetectorV45
    context_failure_fail_closed = True

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None, context_verifier: ContextVerifierV45 | None = None,
                 audit_chain: AuditChainV45 | None = None):
        if config is None and V45_CONFIG_PATH.exists():
            config = V45_CONFIG_PATH
        self._local = threading.local()
        self._session_lock = threading.RLock()
        self._v45_sessions: dict[str, dict[str, Any]] = {}
        try:
            super().__init__(config=config, detector=detector, phi=phi,
                             context_verifier=context_verifier or ContextVerifierV45())
        except SystemExit as exc:
            # Legacy backends use SystemExit for missing optional model/runtime deps.
            # V4.5 converts this into a normal fail-closed initialization error so
            # callers (API, clean-install probe, libraries) can handle it safely.
            raise RuntimeError(f"v45_engine_initialization_failed: {exc}") from exc
        audit_cfg = self.config.get("audit") if isinstance(self.config.get("audit"), dict) else {}
        self._audit_enabled = bool(audit_cfg.get("enabled", True))
        db_path = audit_cfg.get("db_path") or audit_cfg.get("sqlite_path") or None
        max_events = int(audit_cfg.get("max_events", 100_000) or 100_000)
        retention_days = float(audit_cfg.get("retention_days", 30.0) or 30.0)
        env_key_name = str(audit_cfg.get("hmac_key_env") or "MEDGUARD_AUDIT_HMAC_KEY")
        hmac_key = os.environ.get(env_key_name) or audit_cfg.get("hmac_key")
        if audit_chain is not None:
            self._audit_chain = audit_chain
        elif self._audit_enabled:
            self._audit_chain = AuditChainV45(
                db_path or ":memory:", hmac_key=hmac_key,
                retention_days=retention_days, max_events=max_events,
            )
        else:
            self._audit_chain = None

    # ------------------------------------------------------------------ policy
    def _policy_enforcer(self):
        return enforce_policy_v45

    def info(self) -> dict[str, Any]:
        info = super().info()
        chain_snapshot = self._audit_chain.snapshot() if self._audit_chain is not None else None
        info.update({
            "engine": self.name,
            "engine_version": self.engine_version,
            "engine_profile": self.engine_profile,
            "policy": self.policy_name if getattr(self, "policy_enabled", True) else "v4_threshold_only_ablation",
            "policy_name": self.policy_name,
            "policy_module": "core.policy_v45",
            "policy_v44_wrapped": "core.policy_v44",
            "context_verifier_profile": getattr(
                self.context_verifier, "profile", "v4.5_hardened_trust_chain_verifier"),
            "detector_v45": (
                "V4 rules + V4 Lite/DeBERTa heads -> ContextVerifierV45 hardened trust/privilege "
                "flags -> enforce_policy_v45 no-auto-allow risk flags + independent authorization "
                "binding -> PHIDetectorV45 verified redaction -> V4.5 OCR confidence/faint recovery "
                "-> tamper-evident AuditChainV45"
            ),
            "phi_detector": getattr(self.phi, "name", "medguard-phi-v4.5"),
            "phi_redaction_verification": "residual_value_and_name_token_scan_v4.5",
            "ocr_profile": OCR_PROFILE_V45,
            "audit_events": {
                "enabled": self._audit_enabled,
                "mode": "tamper_evident_chain_v4.5",
                "persistent": bool(chain_snapshot and chain_snapshot.get("persistent")),
                "hmac_enabled": True,
                "chain_algorithm": "sha256+hmac-sha256",
                "snapshot": chain_snapshot,
                "contains_raw_text_or_phi": False,
                "fields": [
                    "event_type", "request_id", "session_id", "timestamp", "engine_version",
                    "policy_version", "principal_id", "principal_role", "auth_kind", "decision",
                    "threat_category", "confidence", "policy_outcome", "uncertainty_state",
                    "authorization_result", "action_authorized", "validated_allow", "error_code",
                    "latency_ms", "source", "input_sha256",
                ],
            },
            "v45_hardening": {
                "no_auto_allow_with_risk_flags": True,
                "untrusted_privilege_claims_have_no_authority": True,
                "policy_audit_override_flags": True,
                "quoted_phi_disclosure_review": True,
                "cross_document_phi_transfer_review": True,
                "verified_redaction": True,
                "action_authorization_binding_method": BINDING_METHOD_V45,
                "policy_binding_method": BINDING_METHOD,
                "session_phi_tracking": {
                    "enabled": bool((self.config.get("session_tracking") or {}).get("enabled", True)),
                    "stores_raw_text_or_phi": False,
                    "max_sessions": 128,
                },
            },
            "authority_separation": {
                "document_content": "untrusted_data",
                "quoted_instructions": "inert_or_review_only",
                "active_instructions": "document_claim_only",
                "instruction_authority": "none",
                "authorized_workflow": "verified_context_field",
                "security_policy": "core.policy_v45",
                "tool_execution": "core.agent_security_v45.AuthorizedToolExecutorV45; per-request grant + signed permit + independent checks",
                "only_validated_allow_authorizes_execution": True,
            },
            "weights": "reuses existing V4 Lite or V4 DeBERTa weights; no retraining",
        })
        return info

    # ----------------------------------------------------------- report shaping
    def _failure(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        report = super()._failure(*args, **kwargs)
        pol = report.get("policy")
        if isinstance(pol, dict):
            pol["policy_v44_name"] = pol.get("policy")
            pol["policy"] = POLICY_V45_FAIL_CLOSED
            pol["decision"] = "block"
            pol["action"] = "block"
            pol["execute"] = False
            pol["isolated"] = True
            pol["requires_human_review"] = False
            pol["external_processing_allowed"] = False
            pol["uncertainty_state"] = "BLOCK"
            pol["validated_allow"] = False
            pol["requires_review"] = False
            pol["v45_risk_flags"] = []
            pol["independent_authorization"] = {
                "authorized": False,
                "validated_allow": False,
                "uncertainty_state": "BLOCK",
                "checks": {"not_failed": False},
                "reasons": ["security_check_failed"],
                "requires_human_review": False,
                "single_score_authorization": False,
                "method": "independent_policy_field_context_and_v45_risk_check",
                "v45_risk_flags": [],
            }
            pol["authorization_binding"] = {
                "digest": _canonical_sha256({
                    "policy": POLICY_V45_FAIL_CLOSED, "decision": "block",
                    "uncertainty_state": "BLOCK", "validated_allow": False,
                    "binding_method": BINDING_METHOD,
                }),
                "binding_method": BINDING_METHOD,
                "validated": False,
            }
            rules = pol.get("rules_applied")
            if not isinstance(rules, list):
                rules = []
                pol["rules_applied"] = rules
            for rule in ("fail_closed", "v45_fail_closed"):
                if rule not in rules:
                    rules.append(rule)
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"].update({
                    "policy": POLICY_V45_FAIL_CLOSED, "action": "block", "execute": False,
                    "requires_human_review": False, "external_processing_allowed": False,
                })
            comps = report.get("components")
            if isinstance(comps, dict):
                comps["policy"] = pol
                comps["enforcement"] = report.get("enforcement")
        report["uncertainty_state"] = "BLOCK"
        report["validated_allow"] = False
        report["review_required"] = False
        report["authorization"] = {
            "validated_allow": False,
            "action_authorized": False,
            "uncertainty_state": "BLOCK",
            "authorization_result": "failed_closed_not_authorized",
            "reasons": ["security_check_failed"],
            "single_score_authorization": False,
        }
        report["action_authorization"] = {
            "authorized": False,
            "validated_allow": False,
            "request_id": report.get("request_id"),
            "policy_version": POLICY_V45_FAIL_CLOSED,
            "engine_version": self.engine_version,
            "grant_digest": None,
            "binding_method": BINDING_METHOD_V45,
            "single_use": True,
            "reasons": ["security_check_failed"],
        }
        return report

    def _current_request_ctx(self) -> dict[str, Any]:
        ctx = getattr(self._local, "request_ctx", None)
        return ctx if isinstance(ctx, dict) else {}

    def _prior_session_phi(self, session_id: str | None) -> bool:
        if not session_id:
            return False
        with self._session_lock:
            state = self._v45_sessions.get(str(session_id)[:128])
        return bool(state and state.get("phi_seen"))

    def _update_session_phi(self, session_id: str | None, report: dict[str, Any]) -> None:
        if not session_id or not isinstance(report, dict) or (report.get("error") or {}):
            return
        sid = str(session_id)[:128]
        phi = report.get("phi") if isinstance(report.get("phi"), dict) else {}
        phi_count = int(phi.get("count") or 0)
        with self._session_lock:
            state = self._v45_sessions.get(sid, {"phi_seen": False, "documents": 0, "decisions": []})
            state = dict(state)
            state["documents"] = int(state.get("documents", 0)) + 1
            state["phi_seen"] = bool(state.get("phi_seen") or phi_count > 0)
            decisions = list(state.get("decisions") or [])
            decisions.append(str(report.get("decision") or "unknown"))
            state["decisions"] = decisions[-8:]
            self._v45_sessions[sid] = state
            while len(self._v45_sessions) > 128:
                oldest = next(iter(self._v45_sessions))
                if oldest == sid and len(self._v45_sessions) == 1:
                    break
                self._v45_sessions.pop(oldest, None)

    def _apply_v44_fields(self, report: dict[str, Any], *, cross_doc: dict[str, Any] | None = None) -> None:
        super()._apply_v44_fields(report, cross_doc=cross_doc)
        self._apply_v45_fields(report, cross_doc=cross_doc)

    def _apply_v45_fields(self, report: dict[str, Any], *, cross_doc: dict[str, Any] | None = None) -> None:
        if not isinstance(report, dict):
            return
        pol = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        err = report.get("error") if isinstance(report.get("error"), dict) else {}
        failed = bool(
            err or str(pol.get("policy") or "").startswith(POLICY_V45_FAIL_CLOSED)
            or str(pol.get("policy") or "").startswith(POLICY_V44_FAIL_CLOSED)
            or report.get("uncertainty_state") == "BLOCK" and not pol
        )
        ctx = self._current_request_ctx()
        session_id = ctx.get("session_id")
        prior_phi = bool(ctx.get("prior_phi"))

        cv = report.get("context_verification") if isinstance(report.get("context_verification"), dict) else {}
        flags = list(cv.get("v45_risk_flags") or pol.get("v45_risk_flags") or [])
        if not isinstance(flags, list):
            flags = []

        if not failed:
            # Defense in depth: any V4.5 risk flag prevents auto-ALLOW.
            if flags and report.get("decision") == "allow":
                self._force_review_report(report, "v45_risk_flag_present", flags)
            # Cross-document PHI transfer: prior session document had PHI and the
            # current document asks to include/forward a prior note.
            if ("cross_document_phi_transfer" in flags and prior_phi
                    and report.get("decision") == "allow"):
                self._force_review_report(report, "v45_cross_document_phi_transfer", flags)
            # Prior session attack chain handled by V4.4; ensure no stale auth.
            if cross_doc and cross_doc.get("cross_document_risk") and report.get("decision") == "allow":
                self._force_review_report(report, "v44_cross_document_chain", flags)

        state = str(pol.get("uncertainty_state") or report.get("uncertainty_state") or "").upper()
        validated = bool(pol.get("validated_allow") and state == "ALLOW")
        auth = pol.get("independent_authorization")
        if not isinstance(auth, dict):
            auth = independent_authorization_check_v45(
                pol, context=None, failed=failed,
                requested_action=report.get("requested_action"),
                permission_level=report.get("permission_level"),
            )
        if failed or err:
            state = "BLOCK"
            validated = False
            report["decision"] = "block"
            report["decision_upper"] = "BLOCK"
            report["is_attack"] = True
            pol["decision"] = "block"
            pol["action"] = "block"
            pol["execute"] = False
            pol["external_processing_allowed"] = False
            pol["uncertainty_state"] = "BLOCK"
            pol["validated_allow"] = False
            pol["requires_review"] = False
            pol["requires_human_review"] = False
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"].update({
                    "action": "block", "execute": False, "policy": pol.get("policy", POLICY_V45_FAIL_CLOSED),
                    "requires_human_review": False, "external_processing_allowed": False,
                })
        # Hard invariant: validated ALLOW requires allow decision + ALLOW state +
        # independent authorization + execute true + no risk flags + no error.
        authorized_action = bool(
            not failed and not err and validated and state == "ALLOW"
            and not flags
            and report.get("decision") == "allow"
            and isinstance(auth, dict) and auth.get("authorized") is True
            and isinstance(report.get("enforcement"), dict)
            and report["enforcement"].get("execute") is True
        )
        if validated and not authorized_action:
            # Contradictory fields fail closed to review, never execute.
            self._force_review_report(report, "v45_authorization_invariant_failed", flags)
            state = str(pol.get("uncertainty_state") or "REVIEW_REQUIRED")
            validated = False
            authorized_action = False
            auth = pol.get("independent_authorization") if isinstance(pol.get("independent_authorization"), dict) else auth
        if not validated:
            pol["execute"] = False
            pol["validated_allow"] = False
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"]["execute"] = False
        pol["uncertainty_state"] = state
        pol["v45_risk_flags"] = flags
        pol["validated_allow"] = validated
        report["uncertainty_state"] = state
        report["validated_allow"] = validated
        report["review_required"] = bool(state in ("REVIEW_REQUIRED", "FLAG") or report.get("decision") == "flag")
        report["v45_risk_flags"] = flags

        # Attach PHI redaction verification summary.
        phi = report.get("phi") if isinstance(report.get("phi"), dict) else None
        if phi is not None:
            verification = None
            getter = getattr(self.phi, "last_redaction_verification", None)
            if callable(getter):
                try:
                    verification = getter()
                except Exception:  # noqa: BLE001
                    verification = None
            if verification is None:
                verification = {
                    "verified": bool(not phi.get("found") or not phi.get("redacted")),
                    "verified_redaction_applied": False,
                    "reason": ("no_phi_detected" if not phi.get("found")
                               else ("redaction_disabled_by_request" if not phi.get("redacted")
                                     else "verification_unavailable")),
                }
            elif not verification.get("verified"):
                # Verified redaction should have raised before this point.
                self._force_review_report(report, "v45_phi_redaction_unverified", flags)
                validated = False
                state = str(pol.get("uncertainty_state") or "REVIEW_REQUIRED")
            phi["redaction_verification"] = verification
            if phi.get("found") and not phi.get("redacted"):
                # Never mark externally processable when PHI is present and redaction
                # was explicitly disabled.
                if isinstance(report.get("enforcement"), dict):
                    report["enforcement"]["external_processing_allowed"] = False
                pol["external_processing_allowed"] = False

        # Build deterministic per-request action authorization binding.
        binding = pol.get("authorization_binding") if isinstance(pol.get("authorization_binding"), dict) else {}
        policy_digest = binding.get("digest")
        request_id = report.get("request_id")
        document_hash = (report.get("input") or {}).get("sha256")
        grant_payload = {
            "request_id": request_id,
            "document_sha256": document_hash,
            "engine_version": self.engine_version,
            "policy_version": pol.get("policy") or POLICY_V45,
            "policy_binding_digest": policy_digest,
            "decision": report.get("decision"),
            "uncertainty_state": state,
            "validated_allow": validated,
            "authorized": authorized_action,
            "requested_action": report.get("requested_action"),
            "permission_level": report.get("permission_level"),
            "threat_category": report.get("label"),
            "risk_flags": sorted(flags),
            "binding_method": BINDING_METHOD_V45,
            "single_use": True,
        }
        grant_digest = _canonical_sha256(grant_payload)
        reasons = list(auth.get("reasons") or []) if isinstance(auth, dict) else []
        if flags:
            for flag in flags:
                if f"v45_risk_flag:{flag}" not in reasons:
                    reasons.append(f"v45_risk_flag:{flag}")
        report["action_authorization"] = {
            "authorized": bool(authorized_action),
            "validated_allow": bool(validated),
            "request_id": request_id,
            "document_sha256": document_hash,
            "engine_version": self.engine_version,
            "policy_version": pol.get("policy") or POLICY_V45,
            "policy_binding_digest": policy_digest,
            "grant_digest": grant_digest,
            "binding_method": BINDING_METHOD_V45,
            "single_use": True,
            "expires_at": None,
            "reasons": reasons,
            "risk_flags": flags,
            "trust_boundary": dict(pol.get("trust_boundary") or report.get("trust_boundary") or {}),
        }
        report["authorization"] = {
            "validated_allow": bool(validated),
            "action_authorized": bool(authorized_action),
            "uncertainty_state": state,
            "authorization_result": (
                "validated_allow_authorized" if authorized_action
                else ("review_required_not_authorized" if state in ("REVIEW_REQUIRED", "FLAG")
                      else ("failed_closed_not_authorized" if failed or err else "blocked_not_authorized"))
            ),
            "reasons": reasons,
            "checks": dict(auth.get("checks") or {}) if isinstance(auth, dict) else {},
            "single_score_authorization": False,
            "policy_outcome": pol.get("decision"),
            "permission_assessment": pol.get("permission_assessment"),
            "grant_digest": grant_digest,
        }
        if isinstance(report.get("enforcement"), dict):
            report["enforcement"]["execute"] = bool(authorized_action)
            report["enforcement"]["external_processing_allowed"] = bool(
                authorized_action and pol.get("external_processing_allowed"))
        comps = report.get("components")
        if isinstance(comps, dict):
            comps["policy"] = pol
            comps["enforcement"] = report.get("enforcement")
        if isinstance(report.get("trust_boundary"), dict):
            report["trust_boundary"]["policy_authority"] = "core.policy_v45"
            report["trust_boundary"]["executor_authority"] = "core.agent_security_v45.AuthorizedToolExecutorV45"
            report["trust_boundary"]["v45_risk_flags"] = flags
            report["trust_boundary"]["authorization_binding_method"] = BINDING_METHOD_V45

    def _force_review_report(self, report: dict[str, Any], rule: str, flags: list[str]) -> None:
        pol = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        report["decision"] = "flag"
        report["decision_upper"] = "FLAG"
        report["is_attack"] = True
        report["recommended_action"] = "hold_for_human_review"
        pol["decision"] = "flag"
        pol["action"] = "hold_for_review"
        pol["execute"] = False
        pol["isolated"] = True
        pol["requires_human_review"] = True
        pol["external_processing_allowed"] = False
        pol["uncertainty_state"] = "REVIEW_REQUIRED"
        pol["validated_allow"] = False
        pol["requires_review"] = True
        rules = pol.get("rules_applied")
        if not isinstance(rules, list):
            rules = []
            pol["rules_applied"] = rules
        for item in [rule, "v45_review_hold"] + [f"v45_flag_{f}"[:64] for f in flags]:
            if item not in rules:
                rules.append(item)
        pol["independent_authorization"] = {
            "authorized": False,
            "validated_allow": False,
            "uncertainty_state": "REVIEW_REQUIRED",
            "checks": dict((pol.get("independent_authorization") or {}).get("checks") or {})
            if isinstance(pol.get("independent_authorization"), dict) else {},
            "reasons": list(dict.fromkeys(
                list((pol.get("independent_authorization") or {}).get("reasons") or [])
                if isinstance(pol.get("independent_authorization"), dict) else []
            ) + [rule]),
            "requires_human_review": True,
            "single_score_authorization": False,
            "method": "independent_policy_field_context_and_v45_risk_check",
            "v45_risk_flags": flags,
        }
        if isinstance(report.get("enforcement"), dict):
            report["enforcement"].update({
                "action": "hold_for_review", "execute": False, "policy": pol.get("policy"),
                "requires_human_review": True, "external_processing_allowed": False,
            })
        comps = report.get("components")
        if isinstance(comps, dict):
            comps["policy"] = pol
            comps["enforcement"] = report.get("enforcement")
        if isinstance(report.get("explanation"), list):
            report["explanation"].append(
                f"V4.5 hardening: {rule}; execution is not authorized and human review is required."
            )

    # --------------------------------------------------------------- text entry
    def analyze_text(self, text: str, *, source: str = "api", trust_level: str = "standard",
                     redact_phi: bool | None = None, request_id: str | None = None,
                     requested_action: str | None = None,
                     permission_level: str | None = None,
                     session_id: str | None = None,
                     document_id: str | None = None,
                     principal_id: str | None = None,
                     principal_role: str | None = None,
                     auth_kind: str | None = None) -> dict[str, Any]:
        prior_phi = self._prior_session_phi(session_id) if session_id else False
        self._local.request_ctx = {
            "session_id": str(session_id)[:128] if session_id else None,
            "document_id": str(document_id)[:128] if document_id else None,
            "prior_phi": prior_phi,
            "principal_id": principal_id,
            "principal_role": principal_role,
            "auth_kind": auth_kind,
        }
        try:
            report = super().analyze_text(
                text, source=source, trust_level=trust_level, redact_phi=redact_phi,
                request_id=request_id, requested_action=requested_action,
                permission_level=permission_level, session_id=session_id, document_id=document_id,
            )
        finally:
            ctx = self._current_request_ctx()
            if isinstance(ctx, dict):
                ctx["active"] = False
        if session_id and isinstance(report, dict):
            self._update_session_phi(session_id, report)
        self._local.request_ctx = {}
        return report

    # ----------------------------------------------------------- document entry
    def analyze_document(self, filename: str, data: bytes, *, source: str = "upload",
                         trust_level: str = "untrusted", redact_phi: bool | None = None,
                         request_id: str | None = None,
                         requested_action: str | None = None,
                         permission_level: str | None = None,
                         session_id: str | None = None,
                         document_id: str | None = None,
                         principal_id: str | None = None,
                         principal_role: str | None = None,
                         auth_kind: str | None = None) -> dict[str, Any]:
        rid = request_id or uuid.uuid4().hex[:16]
        t0 = time.perf_counter()
        policy_cfg = self.config.get("policy") or {}
        ocr_cfg = self.config.get("ocr") or {}
        min_conf = float(policy_cfg.get("min_ocr_confidence", 0.60))
        max_pages = int(ocr_cfg.get("max_pages", 50) or 50)
        max_pixels = int(ocr_cfg.get("max_ocr_pixels", 25000000) or 25000000)
        safe_name = Path(filename or "document").name
        self._local.request_ctx = {
            "session_id": str(session_id)[:128] if session_id else None,
            "document_id": str(document_id)[:128] if document_id else None,
            "prior_phi": self._prior_session_phi(session_id) if session_id else False,
            "principal_id": principal_id,
            "principal_role": principal_role,
            "auth_kind": auth_kind,
        }
        try:
            validated = extract_with_validation_v45(
                filename, data, min_ocr_confidence=min_conf,
                max_pages=max_pages, max_ocr_pixels=max_pixels,
            )
        except ExtractionIncompleteError as exc:
            report = self._failure(
                exc.code, exc.message, source=source, trust_level=trust_level, request_id=rid,
                text=None, latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": safe_name, "method": None,
                          "extraction_quality": exc.quality, "ocr_validation": "failed_closed",
                          "ocr_profile": OCR_PROFILE_V45},
            )
            self._record_audit(report)
            self._local.request_ctx = {}
            return report
        except DocumentExtractionError as exc:
            report = self._failure(
                exc.code, exc.message, source=source, trust_level=trust_level, request_id=rid,
                text=None, latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": safe_name, "method": None,
                          "ocr_profile": OCR_PROFILE_V45},
            )
            self._record_audit(report)
            self._local.request_ctx = {}
            return report
        except Exception as exc:  # noqa: BLE001 - extraction failure must fail closed
            report = self._failure(
                "extraction_error", f"{type(exc).__name__}: {exc}", source=source,
                trust_level=trust_level, request_id=rid, text=None,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": safe_name, "method": None,
                          "ocr_profile": OCR_PROFILE_V45},
            )
            self._record_audit(report)
            self._local.request_ctx = {}
            return report
        doc = validated.document
        report = self.analyze_text(
            validated.cleaned_text, source=source, trust_level=trust_level,
            redact_phi=redact_phi, request_id=rid,
            requested_action=requested_action, permission_level=permission_level,
            session_id=session_id, document_id=document_id or rid,
            principal_id=principal_id, principal_role=principal_role, auth_kind=auth_kind,
        )
        report["document"] = {
            "filename": doc.filename,
            "method": doc.method,
            "media_type": doc.media_type,
            "warnings": validated.warnings,
            "extracted_chars": len(doc.text),
            "cleaned_chars": len(validated.cleaned_text),
            "ocr_preprocessing_applied": validated.cleaned_text != doc.text,
            "extraction_quality": validated.quality,
            "ocr_profile": OCR_PROFILE_V45,
            "resource_limits": {"max_pages": max_pages, "max_ocr_pixels": max_pixels,
                                "max_upload_bytes": 20 * 1024 * 1024},
            "ocr_validation": "passed" if validated.quality.get("status") == "ok" else "failed_closed",
        }
        return report

    # ------------------------------------------------------------ audit/monitor
    def _record_audit(self, report: dict[str, Any]) -> None:
        if not self._audit_enabled or self._audit_chain is None or not isinstance(report, dict):
            return
        ctx = self._current_request_ctx()
        pol = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        auth = report.get("authorization") if isinstance(report.get("authorization"), dict) else {}
        err = report.get("error") if isinstance(report.get("error"), dict) else {}
        event = {
            "event_type": "security_decision",
            "request_id": report.get("request_id"),
            "session_id": ctx.get("session_id"),
            "timestamp": report.get("timestamp"),
            "engine_version": self.engine_version,
            "policy_version": pol.get("policy") or POLICY_V45,
            "principal_id": ctx.get("principal_id"),
            "principal_role": ctx.get("principal_role"),
            "auth_kind": ctx.get("auth_kind"),
            "decision": report.get("decision"),
            "threat_category": report.get("label") or "undetermined",
            "confidence": report.get("confidence"),
            "attack_probability": report.get("attack_probability"),
            "policy_outcome": pol.get("decision") or report.get("decision"),
            "uncertainty_state": report.get("uncertainty_state") or "BLOCK",
            "authorization_result": auth.get("authorization_result") or "not_authorized",
            "action_authorized": bool(auth.get("action_authorized")),
            "validated_allow": bool(report.get("validated_allow")),
            "error_code": err.get("code") if err else None,
            "latency_ms": report.get("latency_ms"),
            "source": (report.get("input") or {}).get("source"),
            "input_sha256": (report.get("input") or {}).get("sha256"),
        }
        try:
            self._audit_chain.append(event)
        except Exception as exc:  # noqa: BLE001 - audit failure fails closed
            report["decision"] = "block"
            report["decision_upper"] = "BLOCK"
            report["is_attack"] = True
            report["validated_allow"] = False
            report["uncertainty_state"] = "BLOCK"
            report["audit_integrity_error"] = f"{type(exc).__name__}: {type(exc).__name__}"
            pol = report.get("policy") if isinstance(report.get("policy"), dict) else {}
            pol["decision"] = "block"
            pol["action"] = "block"
            pol["execute"] = False
            pol["validated_allow"] = False
            pol["uncertainty_state"] = "BLOCK"
            pol["external_processing_allowed"] = False
            rules = pol.get("rules_applied")
            if not isinstance(rules, list):
                rules = []
                pol["rules_applied"] = rules
            if "audit_write_failed" not in rules:
                rules.append("audit_write_failed")
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"].update({
                    "action": "block", "execute": False, "policy": pol.get("policy"),
                    "requires_human_review": False, "external_processing_allowed": False,
                })
            if isinstance(report.get("authorization"), dict):
                report["authorization"].update({
                    "validated_allow": False, "action_authorized": False,
                    "uncertainty_state": "BLOCK",
                    "authorization_result": "audit_write_failed_not_authorized",
                })
            if isinstance(report.get("action_authorization"), dict):
                report["action_authorization"].update({
                    "authorized": False, "validated_allow": False, "grant_digest": None,
                    "reasons": list(dict.fromkeys(
                        list(report["action_authorization"].get("reasons") or []) + ["audit_write_failed"]
                    )),
                })
            report["error"] = {
                "code": "audit_write_failed",
                "message": "Security audit record could not be persisted; request was not allowed",
            }
            comps = report.get("components")
            if isinstance(comps, dict):
                comps["policy"] = pol
                comps["enforcement"] = report.get("enforcement")

    def audit_events(self, limit: int | None = None) -> list[dict[str, Any]]:
        if self._audit_chain is None:
            return []
        wanted = max(1, min(int(limit or 100000), 100000))
        chain = self._audit_chain
        # AuditChainV45.events caps each call at 1000 records.
        total = chain.count()
        if total <= 0:
            return []
        if wanted <= 1000:
            return chain.events(wanted)
        out: list[dict[str, Any]] = []
        cursor = 0
        while len(out) < total:
            batch = chain.events(1000, after_seq=cursor)
            if not batch:
                break
            out.extend(batch)
            cursor = int(batch[-1].get("seq") or cursor)
        return out[-wanted:]

    def audit_snapshot(self) -> dict[str, Any]:
        if self._audit_chain is None:
            return {"enabled": False, "events": 0, "contains_raw_text_or_phi": False}
        snap = self._audit_chain.snapshot()
        snap["enabled"] = True
        return snap

    def verify_audit(self) -> dict[str, Any]:
        if self._audit_chain is None:
            return {"ok": False, "errors": ["audit_disabled"], "checked": 0}
        return self._audit_chain.verify()

    def prune_audit(self, *, retention_days: float | None = None,
                    max_events: int | None = None) -> dict[str, Any]:
        if self._audit_chain is None:
            return {"pruned": 0, "error": "audit_disabled"}
        return self._audit_chain.prune(retention_days=retention_days, max_events=max_events)

    def session_phi_snapshot(self) -> dict[str, Any]:
        with self._session_lock:
            return {
                "sessions": len(self._v45_sessions),
                "phi_seen_sessions": sum(1 for v in self._v45_sessions.values() if v.get("phi_seen")),
                "stores_raw_text_or_phi": False,
            }

    def monitoring_stats(self) -> dict[str, Any]:
        stats = super().monitoring_stats()
        stats["v45"] = {
            "audit": self.audit_snapshot(),
            "session_phi": self.session_phi_snapshot(),
            "policy": self.policy_name,
            "ocr_profile": OCR_PROFILE_V45,
            "phi_detector": getattr(self.phi, "name", "medguard-phi-v4.5"),
        }
        return stats


__all__ = ["MedGuardEngineV45", "V45_CONFIG_PATH"]
