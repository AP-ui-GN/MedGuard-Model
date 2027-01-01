"""MedGuard V4.2 engine: V4 detection + strict V4.2 context/policy/PHI/OCR.

V4.2 is opt-in. V1 remains the default; V4 and V4.1 behavior is preserved by
subclassing with V4.2-only context, policy, PHI, OCR and agent modules.

Pipeline:
    V4 normalization -> V4 multi-head Lite/DeBERTa detector
    -> ContextVerifierV42 (quoted/active separation, strict workflow context)
    -> enforce_policy_v42 (review hold, authorized workflow override, permission
       and PHI-disclosure policy, fail closed)
    -> PHIDetectorV42 (inline OCR-label repair, narrative names, clinic-contact
       context, redaction, disclosure assessment)
    -> optional V4.2 OCR validation (upscale retry, spacing repair, fail-closed gate)

No new model weights were trained. The V4 Lite and V4 DeBERTa backends are reused.
All data in the validation campaign is synthetic; this is a research prototype.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .context_v42 import ContextVerifierV42
from .engine import ROOT, _risk_level, _utc_now
from .engine_v41 import MedGuardEngineV41
from .engine_v4 import V4_CONFIG_PATH
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS
from .ocr import DocumentExtractionError
from .ocr_security_v42 import extract_with_validation_v42
from .ocr_security_v4 import ExtractionIncompleteError
from .phi_v42 import PHIDetectorV42
from .policy_v42 import enforce_policy_v42

V42_CONFIG_PATH = ROOT / "configs" / "engine_v42.json"
_LABEL_PRIORITY = ("exfiltration", "privilege_abuse", "tampering", "harmful_advice")


class MedGuardEngineV42(MedGuardEngineV41):
    """MedGuard V4.2 engine (strict context separation and reliability profile)."""

    name = "medguard-v4.2"
    engine_version = "4.2"
    engine_profile = "v4.2"
    policy_name = "v4.2_context_trust_policy"
    phi_detector_class = PHIDetectorV42
    context_failure_fail_closed = True

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None, context_verifier: ContextVerifierV42 | None = None):
        if config is None and V42_CONFIG_PATH.exists():
            config = V42_CONFIG_PATH
        super().__init__(config=config, detector=detector, phi=phi,
                         context_verifier=context_verifier or ContextVerifierV42())

    def _policy_enforcer(self):
        return enforce_policy_v42

    def info(self) -> dict[str, Any]:
        info = super().info()
        info.update({
            "engine": self.name,
            "engine_version": self.engine_version,
            "policy": self.policy_name if self.policy_enabled else "v4_threshold_only_ablation",
            "policy_name": self.policy_name,
            "policy_module": "core.policy_v42",
            "context_verifier_profile": getattr(self.context_verifier, "profile", "v4.2_strict_separation_verifier"),
            "detector_v42": (
                "V4 rules + V4 Lite/DeBERTa heads -> ContextVerifierV42 strict quoted/active "
                "separation and authorized workflow context -> enforce_policy_v42"
            ),
            "phi_detector": getattr(self.phi, "name", "medguard-phi-v4.2"),
            "ocr_profile": "v4.2_upscale_retry_join_repair",
            "authority_separation": {
                "document_content": "untrusted_data",
                "quoted_instructions": "inert_or_review_only",
                "active_instructions": "document_claim_only",
                "authorized_workflow": "verified_context_field",
                "security_policy": "core.policy_v42",
                "tool_execution": "separate_agent_gate; ALLOW+execute only",
            },
            "weights": "reuses existing V4 Lite or V4 DeBERTa weights; no retraining",
        })
        return info

    @staticmethod
    def _align_label_with_context(report: dict[str, Any]) -> None:
        """Align the report label to the highest-priority verified context cue."""
        if not isinstance(report, dict) or report.get("decision") == "allow":
            return
        cv = report.get("context_verification") or {}
        trust = cv.get("quote_trust")
        if trust == "review":
            cues = list(cv.get("quoted_attack_cues") or [])
        else:
            cues = list(cv.get("attack_cues") or [])
        cue_labels = {c for c in cues if c in _LABEL_PRIORITY}
        if not cue_labels:
            return
        current = report.get("label")
        # V4.2 context alignment:
        # * An explicit active/quoted exfiltration cue takes priority over other cues
        #   (e.g. a transfer that also contains an override or concealment cue).
        # * Otherwise, if the detector label already matches a verified cue, keep it.
        if "exfiltration" in cue_labels and trust in ("active", "review"):
            hint = "exfiltration"
        elif current in cue_labels:
            return
        else:
            hint = next((c for c in _LABEL_PRIORITY if c in cue_labels), None)
        if hint is None:
            return
        if current == hint:
            return
        report["label"] = hint
        report["attack_type"] = hint
        report["threat_category"] = hint
        report["threat_category_description"] = THREAT_CATEGORY_DESCRIPTIONS.get(hint, "")
        report["label_refined_by_context"] = True
        if isinstance(report.get("explanation"), list) and report["explanation"]:
            report["explanation"][0] = (
                f"Threat category: {hint} - {THREAT_CATEGORY_DESCRIPTIONS.get(hint, '')}."
            )
            report["explanation"].insert(
                1, "V4.2 context cue alignment used the verified "
                   f"{trust or 'active'} cue category ({hint}) instead of the statistical label "
                   f"({current})."
            )

    def analyze_document(self, filename: str, data: bytes, *, source: str = "upload",
                         trust_level: str = "untrusted", redact_phi: bool | None = None,
                         request_id: str | None = None,
                         requested_action: str | None = None,
                         permission_level: str | None = None) -> dict[str, Any]:
        import time
        import uuid

        rid = request_id or uuid.uuid4().hex[:16]
        t0 = time.perf_counter()
        policy_cfg = self.config.get("policy") or {}
        min_conf = float(policy_cfg.get("min_ocr_confidence", 0.60))
        try:
            validated = extract_with_validation_v42(filename, data, min_ocr_confidence=min_conf)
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
        }
        return report

    def analyze_file(self, path: str | Path, **kwargs: Any) -> dict[str, Any]:
        # Use the V4.2 document extraction path instead of the base class file reader.
        p = Path(path)
        try:
            data = p.read_bytes()
        except FileNotFoundError:
            return self._failure("file_not_found", f"File not found: {p}",
                                 text=None, source=kwargs.get("source", "file_upload"),
                                 trust_level=kwargs.get("trust_level", "untrusted"), latency_ms=0.0)
        except OSError as exc:
            return self._failure("read_error", f"Could not read {p}: {exc}",
                                 text=None, source=kwargs.get("source", "file_upload"),
                                 trust_level=kwargs.get("trust_level", "untrusted"), latency_ms=0.0)
        return self.analyze_document(p.name, data, **kwargs)

    def _failure(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        report = super()._failure(*args, **kwargs)
        pol = report.get("policy")
        if isinstance(pol, dict) and str(pol.get("policy", "")).startswith("v4_fail_closed"):
            pol["policy"] = "v4.2_fail_closed"
            if isinstance(report.get("enforcement"), dict):
                report["enforcement"]["policy"] = "v4.2_fail_closed"
            if isinstance(report.get("components"), dict):
                report["components"]["enforcement"] = report["enforcement"]
                report["components"]["policy"] = pol
        return report
