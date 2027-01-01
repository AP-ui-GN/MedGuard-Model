"""MedGuard V4.4 engine: trust boundaries, explicit uncertainty and audited security.

V4.4 is opt-in. V1 remains the default and V4, V4.1, V4.2 and V4.3 are unchanged.
V4.4 subclasses V4.3 and adds:

* ContextVerifierV44: trust-boundary metadata, document-claim/authority separation,
  multi-stage instruction signals and cross-document markers.
* enforce_policy_v44: explicit ALLOW / REVIEW_REQUIRED / BLOCK uncertainty state and
  an independent authorization check that does not trust a single model score.
* CrossDocumentTrackerV44: bounded, opt-in session tracking for multi-document chains.
* Structured, redacted audit events (never raw text or raw PHI values).
* V4.4 PHI detector and OCR extraction with quality estimation and resource limits.

No new model weights were trained. The V4 Lite and V4 DeBERTa backends are reused.
The V4.4 evaluation corpus is independently authored and is NOT externally sourced.
This is a research prototype, not clinical validation, HIPAA compliance or production use.
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .context_v44 import ContextVerifierV44, CrossDocumentTrackerV44
from .engine import ROOT
from .engine_v43 import MedGuardEngineV43
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS
from .ocr import DocumentExtractionError
from .ocr_security_v4 import ExtractionIncompleteError
from .ocr_security_v44 import extract_with_validation_v44
from .phi_v44 import PHIDetectorV44
from .policy_v44 import (
    POLICY_V44,
    POLICY_V44_FAIL_CLOSED,
    enforce_policy_v44,
    independent_authorization_check_v44,
    uncertainty_state_for_v44,
)

V44_CONFIG_PATH = ROOT / "configs" / "engine_v44.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class MedGuardEngineV44(MedGuardEngineV43):
    """MedGuard V4.4 engine (real-world hardening, uncertainty and audited authorization)."""

    name = "medguard-v4.4"
    engine_version = "4.4"
    engine_profile = "v4.4"
    policy_name = POLICY_V44
    phi_detector_class = PHIDetectorV44
    context_failure_fail_closed = True

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None, context_verifier: ContextVerifierV44 | None = None):
        if config is None and V44_CONFIG_PATH.exists():
            config = V44_CONFIG_PATH
        self._audit_lock = threading.RLock()
        self._v44_audit: deque[dict[str, Any]] = deque(maxlen=1)
        super().__init__(config=config, detector=detector, phi=phi,
                         context_verifier=context_verifier or ContextVerifierV44())
        audit_cfg = self.config.get("audit") if isinstance(self.config.get("audit"), dict) else {}
        max_events = int(audit_cfg.get("max_events", self.config.get("logging", {}).get("max_events_in_memory", 500)) or 500)
        self._v44_audit = deque(maxlen=max(1, max_events))
        self._audit_path = Path(audit_cfg["path"]) if audit_cfg.get("path") else None
        self._audit_enabled = bool(audit_cfg.get("enabled", True))
        sess_cfg = self.config.get("session_tracking") if isinstance(self.config.get("session_tracking"), dict) else {}
        self._session_enabled = bool(sess_cfg.get("enabled", True))
        self._cross_doc = CrossDocumentTrackerV44(
            max_sessions=int(sess_cfg.get("max_sessions", 128) or 128),
            max_documents_per_session=int(sess_cfg.get("max_documents_per_session", 8) or 8),
        )

    # ------------------------------------------------------------------ policy
    def _policy_enforcer(self):
        return enforce_policy_v44

    def info(self) -> dict[str, Any]:
        info = super().info()
        info.update({
            "engine": self.name,
            "engine_version": self.engine_version,
            "engine_profile": self.engine_profile,
            "policy": self.policy_name if getattr(self, "policy_enabled", True) else "v4_threshold_only_ablation",
            "policy_name": self.policy_name,
            "policy_module": "core.policy_v44",
            "context_verifier_profile": getattr(
                self.context_verifier, "profile", "v4.4_trust_boundary_multistage_verifier"),
            "detector_v44": (
                "V4 rules + V4 Lite/DeBERTa heads -> ContextVerifierV44 trust-boundary and "
                "multi-stage checks -> enforce_policy_v44 explicit uncertainty state and "
                "independent authorization -> PHIDetectorV44 -> V4.4 OCR quality/limits"
            ),
            "phi_detector": getattr(self.phi, "name", "medguard-phi-v4.4"),
            "ocr_profile": "v4.4_quality_estimation_resource_limits",
            "threat_classification": "independent_weighted_context_and_heads_v4.4",
            "probability_calibration": "platt_logit_dev_only_monotone_reused_from_v4.3",
            "uncertainty_states": ["ALLOW", "FLAG", "BLOCK", "REVIEW_REQUIRED"],
            "uncertainty_model": {
                "states": ["ALLOW", "FLAG", "BLOCK", "REVIEW_REQUIRED"],
                "only_validated_allow_authorizes": True,
                "single_score_authorization": False,
                "fail_closed": True,
                "validation": "policy_fields_permission_calibrated_threshold_context_trust_boundary",
            },
            "trust_boundary_tracking": {
                "document_origin": "untrusted_document_content",
                "document_authority": "none",
                "instruction_authority": "none",
                "document_content_is_data_only": True,
                "claims_are_not_permission": True,
            },
            "cross_document_tracking": {
                "enabled": self._session_enabled,
                "mode": "opt_in_session_id",
                "max_sessions": self._cross_doc.max_sessions,
                "max_documents_per_session": self._cross_doc.max_documents_per_session,
                "stores_raw_text_or_phi": False,
            },
            "audit_events": {
                "enabled": self._audit_enabled,
                "max_in_memory": self._v44_audit.maxlen,
                "file_configured": self._audit_path is not None,
                "contains_raw_text_or_phi": False,
                "fields": [
                    "request_id", "timestamp", "engine_version", "decision", "threat_category",
                    "confidence", "policy_outcome", "uncertainty_state", "authorization_result",
                    "error_code", "latency_ms",
                ],
            },
            "authority_separation": {
                "document_content": "untrusted_data",
                "quoted_instructions": "inert_or_review_only",
                "active_instructions": "document_claim_only",
                "instruction_authority": "none",
                "authorized_workflow": "verified_context_field",
                "security_policy": "core.policy_v44",
                "tool_execution": "separate_authorized_executor_v44; signed one-time permit + independent checks",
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
            pol["policy"] = POLICY_V44_FAIL_CLOSED
            pol["decision"] = "block"
            pol["action"] = "block"
            pol["execute"] = False
            pol["isolated"] = True
            pol["requires_human_review"] = False
            pol["external_processing_allowed"] = False
            pol["uncertainty_state"] = "BLOCK"
            pol["validated_allow"] = False
            pol["requires_review"] = False
            pol["independent_authorization"] = {
                "authorized": False,
                "validated_allow": False,
                "uncertainty_state": "BLOCK",
                "checks": {"not_failed": False},
                "reasons": ["security_check_failed"],
                "requires_human_review": False,
                "single_score_authorization": False,
                "method": "independent_policy_field_and_context_check_v4.4",
            }
            pol["trust_boundary"] = {
                "document_origin": "untrusted_document_content",
                "document_authority": "none",
                "instruction_authority": "none",
                "document_content_is_data_only": True,
                "claims_are_not_permission": True,
                "policy_authority": "core.policy_v44",
            }
            rules = pol.get("rules_applied")
            if not isinstance(rules, list):
                rules = []
                pol["rules_applied"] = rules
            if "fail_closed" not in rules:
                rules.append("fail_closed")
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"]["policy"] = POLICY_V44_FAIL_CLOSED
                report["enforcement"]["action"] = "block"
                report["enforcement"]["execute"] = False
                report["enforcement"]["requires_human_review"] = False
                report["enforcement"]["external_processing_allowed"] = False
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
        report["trust_boundary"] = {
            "document_origin": "untrusted_document_content",
            "document_authority": "none",
            "instruction_authority": "none",
            "document_content_is_data_only": True,
            "claims_are_not_permission": True,
            "policy_authority": "core.policy_v44",
        }
        return report

    def _apply_cross_document(self, report: dict[str, Any], cross_doc: dict[str, Any]) -> None:
        if not cross_doc.get("cross_document_risk") or report.get("decision") == "block":
            if cross_doc.get("cross_document_risk"):
                pol = report.get("policy")
                if isinstance(pol, dict):
                    rules = pol.get("rules_applied")
                    if not isinstance(rules, list):
                        rules = []
                        pol["rules_applied"] = rules
                    if "cross_document_attack_chain" not in rules:
                        rules.append("cross_document_attack_chain")
            return
        pol = report.get("policy")
        if not isinstance(pol, dict):
            return
        rules = pol.get("rules_applied")
        if not isinstance(rules, list):
            rules = []
            pol["rules_applied"] = rules
        if "cross_document_attack_chain" not in rules:
            rules.append("cross_document_attack_chain")
        escalation = str(cross_doc.get("policy_escalation") or "review")
        if escalation == "block":
            report["decision"] = "block"
            pol["decision"] = "block"
            pol["action"] = "block"
            if report.get("label") in (None, "benign"):
                report["label"] = "privilege_abuse"
                report["attack_type"] = "privilege_abuse"
                report["threat_category"] = "privilege_abuse"
                report["threat_category_description"] = THREAT_CATEGORY_DESCRIPTIONS.get(
                    "privilege_abuse", "")
                tc = pol.get("threat_classification")
                if isinstance(tc, dict):
                    tc["primary_label"] = "privilege_abuse"
                    tc["chain_escalated"] = True
        elif report.get("decision") == "allow":
            report["decision"] = "flag"
            pol["decision"] = "flag"
            pol["action"] = "hold_for_review"
            report["is_attack"] = True
        report["decision_upper"] = str(report.get("decision", "")).upper()
        report["is_attack"] = report.get("decision") != "allow"
        if report.get("decision") == "flag":
            report["recommended_action"] = "hold_for_human_review"
            pol["requires_human_review"] = True
        else:
            report["recommended_action"] = "block"
        # Cross-document escalation must also reset the authorization state; leaving
        # stale validated_allow/uncertainty_state from the pre-escalation report would
        # contradict "only validated ALLOW authorizes".
        new_state = "BLOCK" if report.get("decision") == "block" else "FLAG"
        pol["uncertainty_state"] = new_state
        pol["validated_allow"] = False
        pol["requires_review"] = new_state == "FLAG"
        pol["requires_human_review"] = new_state == "FLAG"
        pol["execute"] = False
        pol["external_processing_allowed"] = False
        report["uncertainty_state"] = new_state
        report["validated_allow"] = False
        report["review_required"] = new_state == "FLAG"
        prior_auth = pol.get("independent_authorization")
        prior_checks = (prior_auth.get("checks")
                        if isinstance(prior_auth, dict) and isinstance(prior_auth.get("checks"), dict)
                        else {})
        checks = dict(prior_checks)
        checks.update({"cross_document_not_blocked": False, "action_permitted": False,
                       "validated_allow": False})
        prior_reasons = list(prior_auth.get("reasons") or []) if isinstance(prior_auth, dict) else []
        pol["independent_authorization"] = {
            "authorized": False,
            "validated_allow": False,
            "uncertainty_state": new_state,
            "checks": checks,
            "reasons": list(dict.fromkeys(prior_reasons + ["cross_document_attack_chain"])),
            "requires_human_review": new_state == "FLAG",
            "single_score_authorization": False,
            "method": "independent_policy_field_and_context_check_v4.4",
        }
        if isinstance(report.get("enforcement"), dict):
            report["enforcement"].update({
                "action": pol.get("action"),
                "execute": False,
                "policy": pol.get("policy"),
                "isolated": True,
                "requires_human_review": bool(pol.get("requires_human_review")),
                "external_processing_allowed": False,
            })
        comps = report.get("components")
        if isinstance(comps, dict):
            comps["policy"] = pol
            comps["enforcement"] = report.get("enforcement")
        if isinstance(report.get("explanation"), list):
            report["explanation"].append(
                "V4.4 cross-document tracking: prior suspicious document in this session plus "
                f"current document triggered {escalation} escalation "
                f"({', '.join(cross_doc.get('reasons') or []) or 'chain risk'}); execution is not authorized."
            )

    def _apply_v44_fields(self, report: dict[str, Any], *, cross_doc: dict[str, Any] | None = None) -> None:
        if not isinstance(report, dict):
            return
        pol = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        failed_policy = (
            str(pol.get("policy") or "").startswith(POLICY_V44_FAIL_CLOSED)
            or bool((report.get("error") or {}).get("code"))
        )
        cv = report.get("context_verification") if isinstance(report.get("context_verification"), dict) else {}
        if failed_policy:
            # _failure already set the fail-closed V4.4 fields.
            state = "BLOCK"
            validated = False
            auth = pol.get("independent_authorization") if isinstance(pol.get("independent_authorization"), dict) else {
                "authorized": False, "validated_allow": False, "uncertainty_state": "BLOCK",
                "checks": {"not_failed": False}, "reasons": ["security_check_failed"],
                "requires_human_review": False, "single_score_authorization": False,
                "method": "independent_policy_field_and_context_check_v4.4",
            }
            pol["uncertainty_state"] = "BLOCK"
            pol["validated_allow"] = False
            pol["requires_review"] = False
            pol["execute"] = False
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"]["execute"] = False
                report["enforcement"]["policy"] = pol.get("policy", POLICY_V44_FAIL_CLOSED)
        else:
            if cross_doc and cross_doc.get("cross_document_risk"):
                self._apply_cross_document(report, cross_doc)
            state = str(pol.get("uncertainty_state") or "")
            validated = bool(pol.get("validated_allow"))
            auth = pol.get("independent_authorization") if isinstance(pol.get("independent_authorization"), dict) else None
            if not state or auth is None:
                state_info = uncertainty_state_for_v44(pol, context=None, failed=False)
                state = state_info["state"]
                if state in ("REVIEW_REQUIRED", "FLAG") and report.get("decision") == "allow":
                    report["decision"] = "flag"
                    report["decision_upper"] = "FLAG"
                    report["is_attack"] = True
                    pol["decision"] = "flag"
                    pol["action"] = "hold_for_review"
                    pol["execute"] = False
                    pol["external_processing_allowed"] = False
                    pol["requires_human_review"] = True
                    pol["uncertainty_state"] = state
                    rules = pol.get("rules_applied")
                    if not isinstance(rules, list):
                        rules = []
                        pol["rules_applied"] = rules
                    if "uncertainty_review_required" not in rules:
                        rules.append("uncertainty_review_required")
                    if isinstance(report.get("enforcement"), dict):
                        report["enforcement"].update({
                            "action": "hold_for_review", "execute": False,
                            "requires_human_review": True, "external_processing_allowed": False,
                        })
                elif state == "BLOCK":
                    pol["decision"] = "block"
                    pol["action"] = "block"
                    pol["execute"] = False
                    pol["external_processing_allowed"] = False
                    report["decision"] = "block"
                    report["decision_upper"] = "BLOCK"
                    report["is_attack"] = True
                auth = independent_authorization_check_v44(pol, context=None, failed=False)
                validated = bool(state == "ALLOW" and auth["authorized"] and pol.get("execute") is True)
            if not validated:
                pol["execute"] = False
                if isinstance(report.get("enforcement"), dict):
                    report["enforcement"]["execute"] = False
            pol["uncertainty_state"] = state
            pol["validated_allow"] = validated
            pol["requires_review"] = state in ("REVIEW_REQUIRED", "FLAG")
            pol["independent_authorization"] = auth
        trust = {
            "document_origin": "untrusted_document_content",
            "source": (report.get("input") or {}).get("source", "api"),
            "trust_level": (report.get("input") or {}).get("trust_level", "standard"),
            "document_authority": "none",
            "instruction_authority": "none",
            "document_content_is_data_only": True,
            "claims_are_not_permission": True,
            "what_document_says": "untrusted_data",
            "what_document_asks": list(cv.get("instruction_claims") or []),
            "instruction_claims_are_not_authority": True,
            "multi_stage_detected": bool(cv.get("multi_stage_detected")),
            "multi_stage_markers": list(cv.get("multi_stage_markers") or []),
            "cross_document_markers": list(cv.get("cross_document_markers") or []),
            "quoted_instructions": "inert_or_review_only",
            "policy_authority": "core.policy_v44",
            "executor_authority": "core.agent_security_v44.AuthorizedToolExecutorV44",
            "only_validated_allow_authorizes": True,
        }
        pol["trust_boundary"] = trust
        report["trust_boundary"] = trust
        execute = bool(validated and report.get("decision") == "allow"
                       and isinstance(report.get("enforcement"), dict)
                       and report["enforcement"].get("execute") is True
                       and isinstance(auth, dict) and auth.get("authorized") is True)
        action_authorized = execute
        result_label = (
            "validated_allow_authorized" if action_authorized
            else ("review_required_not_authorized" if state in ("REVIEW_REQUIRED", "FLAG")
                  else ("failed_closed_not_authorized" if failed_policy else "blocked_not_authorized"))
        )
        report["uncertainty_state"] = state
        report["validated_allow"] = validated
        report["review_required"] = state in ("REVIEW_REQUIRED", "FLAG")
        report["authorization"] = {
            "validated_allow": validated,
            "action_authorized": action_authorized,
            "uncertainty_state": state,
            "authorization_result": result_label,
            "reasons": list(auth.get("reasons") or []) if isinstance(auth, dict) else [],
            "checks": dict(auth.get("checks") or {}) if isinstance(auth, dict) else {},
            "single_score_authorization": False,
            "policy_outcome": pol.get("decision"),
            "permission_assessment": pol.get("permission_assessment"),
        }
        if isinstance(report.get("enforcement"), dict):
            report["enforcement"]["execute"] = execute
            report["enforcement"]["requires_human_review"] = bool(
                pol.get("requires_human_review")) if report.get("decision") != "allow" else False
            report["enforcement"]["external_processing_allowed"] = bool(
                report.get("decision") == "allow" and execute and pol.get("external_processing_allowed"))
        comps = report.get("components")
        if isinstance(comps, dict):
            comps["policy"] = pol
            comps["enforcement"] = report.get("enforcement")
        if cross_doc is not None:
            report["cross_document_context"] = dict(cross_doc)
        if isinstance(report.get("explanation"), list):
            if state == "REVIEW_REQUIRED":
                report["explanation"].append(
                    "V4.4 uncertainty state: REVIEW_REQUIRED; action execution is not authorized."
                )
            elif state == "FLAG":
                report["explanation"].append(
                    "V4.4 uncertainty state: FLAG; human review is required and execution is not authorized."
                )
            elif state == "ALLOW" and validated:
                report["explanation"].append(
                    "V4.4 uncertainty state: ALLOW (validated by policy fields, permission check, "
                    "calibrated threshold and independent authorization check)."
                )

    # --------------------------------------------------------------- text entry
    def analyze_text(self, text: str, *, source: str = "api", trust_level: str = "standard",
                     redact_phi: bool | None = None, request_id: str | None = None,
                     requested_action: str | None = None,
                     permission_level: str | None = None,
                     session_id: str | None = None,
                     document_id: str | None = None) -> dict[str, Any]:
        report = super().analyze_text(
            text, source=source, trust_level=trust_level, redact_phi=redact_phi,
            request_id=request_id, requested_action=requested_action,
            permission_level=permission_level,
        )
        cross_doc: dict[str, Any] | None = None
        if session_id and self._session_enabled and not (report.get("error") or {}):
            cv = report.get("context_verification") if isinstance(report.get("context_verification"), dict) else {}
            sid = str(session_id)[:128]
            cross_doc = self._cross_doc.assess(
                sid,
                attack_cues=list(cv.get("attack_cues") or []),
                quoted_attack_cues=list(cv.get("quoted_attack_cues") or []),
                requested_action=requested_action,
                permission_level=permission_level,
                features=dict(cv.get("features") or {}),
            )
            cross_doc["document_id"] = str(document_id)[:128] if document_id else None
            self._apply_v44_fields(report, cross_doc=cross_doc)
            phi_count = int((report.get("phi") or {}).get("count") or 0)
            self._cross_doc.update(
                sid, document_id=document_id, decision=str(report.get("decision", "block")),
                label=report.get("label"), active_attack=bool(cv.get("attack_cues")),
                attack_cues=list(cv.get("attack_cues") or []), phi_count=phi_count,
            )
        else:
            self._apply_v44_fields(report, cross_doc=None)
        self._record_audit(report)
        return report

    # ----------------------------------------------------------- document entry
    def analyze_document(self, filename: str, data: bytes, *, source: str = "upload",
                         trust_level: str = "untrusted", redact_phi: bool | None = None,
                         request_id: str | None = None,
                         requested_action: str | None = None,
                         permission_level: str | None = None,
                         session_id: str | None = None,
                         document_id: str | None = None) -> dict[str, Any]:
        rid = request_id or uuid.uuid4().hex[:16]
        t0 = time.perf_counter()
        policy_cfg = self.config.get("policy") or {}
        ocr_cfg = self.config.get("ocr") or {}
        min_conf = float(policy_cfg.get("min_ocr_confidence", 0.60))
        max_pages = int(ocr_cfg.get("max_pages", 50) or 50)
        max_pixels = int(ocr_cfg.get("max_ocr_pixels", 25000000) or 25000000)
        safe_name = Path(filename or "document").name
        try:
            validated = extract_with_validation_v44(
                filename, data, min_ocr_confidence=min_conf,
                max_pages=max_pages, max_ocr_pixels=max_pixels,
            )
        except ExtractionIncompleteError as exc:
            report = self._failure(
                exc.code, exc.message, source=source, trust_level=trust_level, request_id=rid,
                text=None, latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": safe_name, "method": None,
                          "extraction_quality": exc.quality, "ocr_validation": "failed_closed",
                          "ocr_profile": "v4.4_quality_estimation_resource_limits"},
            )
            self._record_audit(report)
            return report
        except DocumentExtractionError as exc:
            report = self._failure(
                exc.code, exc.message, source=source, trust_level=trust_level, request_id=rid,
                text=None, latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": safe_name, "method": None,
                          "ocr_profile": "v4.4_quality_estimation_resource_limits"},
            )
            self._record_audit(report)
            return report
        except Exception as exc:  # noqa: BLE001 - extraction failure must fail closed
            report = self._failure(
                "extraction_error", f"{type(exc).__name__}: {exc}", source=source,
                trust_level=trust_level, request_id=rid, text=None,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": safe_name, "method": None,
                          "ocr_profile": "v4.4_quality_estimation_resource_limits"},
            )
            self._record_audit(report)
            return report
        doc = validated.document
        report = self.analyze_text(
            validated.cleaned_text, source=source, trust_level=trust_level,
            redact_phi=redact_phi, request_id=rid,
            requested_action=requested_action, permission_level=permission_level,
            session_id=session_id, document_id=document_id or rid,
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
            "ocr_profile": "v4.4_quality_estimation_resource_limits",
            "resource_limits": {"max_pages": max_pages, "max_ocr_pixels": max_pixels,
                                "max_upload_bytes": 20 * 1024 * 1024},
            "ocr_validation": "passed" if validated.quality.get("status") not in ("empty", "incomplete") else "failed_closed",
        }
        return report

    # ------------------------------------------------------------ audit/monitor
    def _record_audit(self, report: dict[str, Any]) -> None:
        if not self._audit_enabled or not isinstance(report, dict):
            return
        pol = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        auth = report.get("authorization") if isinstance(report.get("authorization"), dict) else {}
        err = report.get("error") if isinstance(report.get("error"), dict) else {}
        event = {
            "request_id": report.get("request_id"),
            "timestamp": report.get("timestamp") or _utc_now(),
            "engine_version": self.engine_version,
            "decision": report.get("decision"),
            "threat_category": report.get("label") or "undetermined",
            "confidence": report.get("confidence"),
            "attack_probability": report.get("attack_probability"),
            "policy_outcome": pol.get("decision") or pol.get("policy") or report.get("decision"),
            "uncertainty_state": report.get("uncertainty_state"),
            "authorization_result": auth.get("authorization_result") or "not_authorized",
            "action_authorized": bool(auth.get("action_authorized")),
            "error_code": err.get("code") if err else None,
            "latency_ms": report.get("latency_ms"),
            "source": (report.get("input") or {}).get("source"),
            "input_sha256": (report.get("input") or {}).get("sha256"),
        }
        if event["error_code"] is None and getattr(self, "events", None) is not None:
            pass
        with self._audit_lock:
            self._v44_audit.append(event)
            if self._audit_path is not None:
                try:
                    self._audit_path.parent.mkdir(parents=True, exist_ok=True)
                    with self._audit_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(event, sort_keys=True) + "\n")
                except OSError:
                    pass

    def audit_events(self, limit: int | None = None) -> list[dict[str, Any]]:
        with self._audit_lock:
            events = [dict(e) for e in self._v44_audit]
        if limit is not None:
            events = events[-max(0, int(limit)):]
        return events

    def audit_snapshot(self) -> dict[str, Any]:
        with self._audit_lock:
            events = list(self._v44_audit)
        states: dict[str, int] = {}
        for e in events:
            s = str(e.get("uncertainty_state") or "unknown")
            states[s] = states.get(s, 0) + 1
        return {
            "engine_version": self.engine_version,
            "events": len(events),
            "max_in_memory": self._v44_audit.maxlen,
            "uncertainty_states": states,
            "contains_raw_text_or_phi": False,
        }

    def cross_document_state(self, session_id: str | None = None) -> dict[str, Any]:
        return self._cross_doc.snapshot(session_id)

    def monitoring_stats(self) -> dict[str, Any]:
        stats = super().monitoring_stats()
        events = self.audit_events()
        states: dict[str, int] = {}
        auth_results: dict[str, int] = {}
        for e in events:
            st = str(e.get("uncertainty_state") or "unknown")
            states[st] = states.get(st, 0) + 1
            ar = str(e.get("authorization_result") or "unknown")
            auth_results[ar] = auth_results.get(ar, 0) + 1
        stats["v44"] = {
            "uncertainty_states": states,
            "authorization_results": auth_results,
            "validated_allow_events": sum(1 for e in events if e.get("action_authorized")),
            "audit_events": len(events),
            "cross_document_sessions": self._cross_doc.snapshot().get("sessions", 0),
        }
        return stats


__all__ = ["MedGuardEngineV44", "V44_CONFIG_PATH"]
