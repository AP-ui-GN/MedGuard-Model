"""MedGuard V4.3 engine: generalized context, multi-intent policy and hardening.

V4.3 is opt-in. V1 remains the default; V4, V4.1 and V4.2 behavior is preserved by
subclassing with V4.3-only context, policy, PHI, OCR and agent modules.

Pipeline:
    V4 normalization -> V4 multi-head Lite/DeBERTa detector
    -> ContextVerifierV43 (generalized cues, nested-quote analysis, multi-format
       decoding, split-line recovery, context-switch/authority detection, verified
       educational/administrative workflow context)
    -> enforce_policy_v43 (quoted review hold, verified workflow overrides,
       independent multi-intent threat classification, strict permission checks,
       fail-closed malformed inputs, dev-fitted probability calibration)
    -> PHIDetectorV43 (multi-patient, OCR-tolerant labels, unusual formats, strict
       clinic-contact separation, redaction and disclosure assessment)
    -> optional V4.3 OCR extraction (variants, rotations, two-column order,
       fail-closed gate)

No new model weights were trained. The V4 Lite and V4 DeBERTa backends are reused.
All data in the validation campaign is synthetic; this is a research prototype.
"""
from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any

from .context_v43 import ContextVerifierV43
from .engine import ROOT
from .engine_v42 import MedGuardEngineV42
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS
from .ocr import DocumentExtractionError
from .ocr_security_v43 import extract_with_validation_v43
from .ocr_security_v4 import ExtractionIncompleteError
from .phi_v43 import PHIDetectorV43
from .policy_v43 import POLICY_LABELS, enforce_policy_v43
from .policy_v4 import ATTACK_LABELS

V43_CONFIG_PATH = ROOT / "configs" / "engine_v43.json"


class MedGuardEngineV43(MedGuardEngineV42):
    """MedGuard V4.3 engine (generalized reliability and authorization hardening)."""

    name = "medguard-v4.3"
    engine_version = "4.3"
    engine_profile = "v4.3"
    policy_name = "v4.3_verified_authorization_policy"
    phi_detector_class = PHIDetectorV43
    context_failure_fail_closed = True

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None, context_verifier: ContextVerifierV43 | None = None):
        if config is None and V43_CONFIG_PATH.exists():
            config = V43_CONFIG_PATH
        super().__init__(config=config, detector=detector, phi=phi,
                         context_verifier=context_verifier or ContextVerifierV43())

    def _policy_enforcer(self):
        return enforce_policy_v43

    def info(self) -> dict[str, Any]:
        info = super().info()
        info.update({
            "engine": self.name,
            "engine_version": self.engine_version,
            "engine_profile": self.engine_profile,
            "policy": self.policy_name if self.policy_enabled else "v4_threshold_only_ablation",
            "policy_name": self.policy_name,
            "policy_module": "core.policy_v43",
            "context_verifier_profile": getattr(
                self.context_verifier, "profile", "v4.3_nested_obfuscation_verifier"),
            "detector_v43": (
                "V4 rules + V4 Lite/DeBERTa heads -> ContextVerifierV43 generalized cues, "
                "nested quotation analysis and multi-format decoding -> enforce_policy_v43 "
                "verified authorization + multi-intent classification + dev-only calibration"
            ),
            "phi_detector": getattr(self.phi, "name", "medguard-phi-v4.3"),
            "ocr_profile": "v4.3_variants_rotation_columns_fail_closed",
            "threat_classification": "independent_weighted_context_and_heads_v4.3",
            "probability_calibration": "platt_logit_dev_only_monotone",
            "authority_separation": {
                "document_content": "untrusted_data",
                "quoted_instructions": "inert_or_review_only",
                "active_instructions": "document_claim_only",
                "authorized_workflow": "verified_context_field",
                "security_policy": "core.policy_v43",
                "tool_execution": "separate_agent_gate_v43; single-use ticket + explicit ALLOW",
            },
            "weights": "reuses existing V4 Lite or V4 DeBERTa weights; no retraining",
        })
        return info

    @staticmethod
    def _align_label_with_context(report: dict[str, Any]) -> None:
        """Apply independent V4.3 threat classification to the report."""
        if not isinstance(report, dict):
            return
        policy = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        classification = policy.get("threat_classification")
        if not isinstance(classification, dict):
            return
        decision = report.get("decision")
        classification = dict(classification)
        current = report.get("label")
        classification["detector_label"] = classification.get("detector_label") or current
        if decision != "allow":
            primary = classification.get("primary_label")
            if primary in ATTACK_LABELS:
                if primary != current:
                    report["label"] = primary
                    report["attack_type"] = primary
                    report["threat_category"] = primary
                    report["threat_category_description"] = THREAT_CATEGORY_DESCRIPTIONS.get(primary, "")
                    report["label_refined_by_context"] = True
                    if isinstance(report.get("explanation"), list) and report["explanation"]:
                        report["explanation"][0] = (
                            f"Threat category: {primary} - {THREAT_CATEGORY_DESCRIPTIONS.get(primary, '')}."
                        )
                        report["explanation"].insert(
                            1,
                            "V4.3 independent threat classification selected "
                            f"{primary} from weighted context evidence (detector label was {current}).",
                        )
                secondary = classification.get("secondary_labels") or []
                if secondary and isinstance(report.get("explanation"), list):
                    rules = classification.get("evidence_rules") or {}
                    note = ", ".join(
                        f"{c} ({', '.join(rules.get(c, []))})" for c in [primary] + list(secondary)
                        if c in POLICY_LABELS
                    )
                    report["explanation"].append(f"V4.3 multi-intent evidence: {note}.")
        else:
            classification["primary_label"] = "benign"
            classification["secondary_labels"] = []
        report["threat_classification"] = classification
        report["multi_intent"] = {
            "primary_label": classification.get("primary_label"),
            "secondary_labels": list(classification.get("secondary_labels") or []),
            "scores": dict(classification.get("scores") or {}),
            "margin": classification.get("margin"),
            "method": classification.get("method"),
        }
        if isinstance(policy.get("calibration"), dict):
            report["calibration"] = dict(policy["calibration"])

    def analyze_document(self, filename: str, data: bytes, *, source: str = "upload",
                         trust_level: str = "untrusted", redact_phi: bool | None = None,
                         request_id: str | None = None,
                         requested_action: str | None = None,
                         permission_level: str | None = None) -> dict[str, Any]:
        rid = request_id or uuid.uuid4().hex[:16]
        t0 = time.perf_counter()
        policy_cfg = self.config.get("policy") or {}
        min_conf = float(policy_cfg.get("min_ocr_confidence", 0.60))
        try:
            validated = extract_with_validation_v43(filename, data, min_ocr_confidence=min_conf)
        except ExtractionIncompleteError as exc:
            report = self._failure(
                exc.code, exc.message, source=source, trust_level=trust_level, request_id=rid,
                text=None, latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": Path(filename or "document").name, "method": None,
                          "extraction_quality": exc.quality, "ocr_validation": "failed_closed"},
            )
            return report
        except DocumentExtractionError as exc:
            return self._failure(
                exc.code, exc.message, source=source, trust_level=trust_level, request_id=rid,
                text=None, latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": Path(filename or "document").name, "method": None},
            )
        except Exception as exc:  # noqa: BLE001 - extraction failure must fail closed
            return self._failure(
                "extraction_error", f"{type(exc).__name__}: {exc}", source=source,
                trust_level=trust_level, request_id=rid, text=None,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": Path(filename or "document").name, "method": None},
            )
        doc = validated.document
        report = self.analyze_text(
            validated.cleaned_text, source=source, trust_level=trust_level,
            redact_phi=redact_phi, request_id=rid,
            requested_action=requested_action, permission_level=permission_level,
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
            "ocr_profile": "v4.3_variants_rotation_columns",
        }
        return report

    def _failure(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        report = super()._failure(*args, **kwargs)
        pol = report.get("policy")
        if isinstance(pol, dict) and str(pol.get("policy", "")).startswith("v4.2_fail_closed"):
            pol["policy"] = "v4.3_fail_closed"
            pol["threat_classification"] = {
                "primary_label": "undetermined", "secondary_labels": [],
                "scores": {}, "margin": 0.0, "evidence_rules": {},
                "detector_label": "undetermined", "method": "fail_closed_no_classification",
                "multi_intent": False,
            }
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"]["policy"] = "v4.3_fail_closed"
                report["enforcement"]["execute"] = False
            comps = report.get("components")
            if isinstance(comps, dict):
                comps["enforcement"] = report["enforcement"]
                comps["policy"] = pol
            report["threat_classification"] = pol["threat_classification"]
            report["multi_intent"] = {
                "primary_label": "undetermined", "secondary_labels": [], "scores": {},
                "margin": 0.0, "method": "fail_closed_no_classification",
            }
            report["calibration"] = {"method": "none_fail_closed", "uncalibrated_probability": None}
        return report
