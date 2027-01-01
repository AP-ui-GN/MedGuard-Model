"""MedGuard V4 context-aware healthcare AI security engine.

MedGuard V4 extends V1-V3 without changing them. Opt in with ``MedGuardEngineV4()``,
``MEDGUARD_ENGINE_VERSION=4``, API ``engine_version="4"`` or CLI ``--engine-version 4``.
V1 remains the default engine.

Architecture:
    text -> normalize_v3 -> V4 high-recall rules + initial text head
         -> specialized multi-head model (binary, 4 category heads, injection,
            benign_workflow) -> segment-level ContextVerifierV4
         -> calibrated meta logistic -> optional DeBERTa-V4 logit fusion
         -> PHI V4 detection/redaction + disclosure assessment
         -> policy engine (probability, category, context evidence, PHI exposure
            risk, uncertainty/abstention, trust/action/permission)
         -> ALLOW / FLAG / BLOCK report.

All data is synthetic. This is a research prototype, not a certified clinical or
production security product.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import time
import uuid
from pathlib import Path
from typing import Any

from . import __version__
from .context_v4 import ContextVerification, ContextVerifierV4
from .detector import (
    ALL_LABELS,
    ATTACK_LABELS,
    HybridDetector,
    decision_for_score,
)
from .detector_v4 import (
    V4_DEBERTA_DIR,
    V4_LITE_PATH,
    HybridDetectorV4,
    MultiHeadSecurityModelV4,
    RuleDetectorV4,
    load_ml_backend_v4,
)
from .engine import (
    DEFAULT_CONFIG,
    ROOT,
    MedGuardEngine,
    _deep_merge,
    _model_path,
    _risk_level,
    _utc_now,
    load_config,
)
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS
from .ocr import DocumentExtractionError, extract_bytes
from .ocr_security_v4 import (
    ExtractionIncompleteError,
    extract_with_validation,
    normalize_extracted_text,
)
from .phi_v4 import ENTITY_TYPES as PHI_V4_TYPES, PHIDetectorV4
from .policy_v4 import enforce_policy_v4

ENGINE_VERSION = "4.0"
V4_CONFIG_PATH = ROOT / "configs" / "engine_v4.json"

V4_EXTRA_CONFIG: dict[str, Any] = {
    "detector": {
        "backend": "lite_v4",
        "mode": "full",
    },
    "context_verifier": {"enabled": True},
    "policy": {
        "enabled": True,
        "context_rules": True,
        "abstain_threshold": 0.60,
    },
    "deberta_fusion": {"w_deberta": 0.72, "w_meta": 0.28, "bias": 0.0},
}


def _v4_default_config() -> dict[str, Any]:
    cfg = _deep_merge(DEFAULT_CONFIG, V4_EXTRA_CONFIG)
    cfg["detector"]["backend"] = "lite_v4"
    cfg["detector"]["mode"] = "full"
    cfg["phi"]["types"] = list(PHI_V4_TYPES)
    return cfg


class MedGuardEngineV4(MedGuardEngine):
    """MedGuard V4 security engine (see module docstring)."""

    name = "medguard-v4"
    engine_version = ENGINE_VERSION
    engine_profile = "v4"
    policy_name = "v4_context_policy"
    phi_detector_class = PHIDetectorV4
    context_failure_fail_closed = False

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None, context_verifier: ContextVerifierV4 | None = None):
        default_cfg = _v4_default_config()
        if config is None:
            if V4_CONFIG_PATH.exists():
                raw = json.loads(V4_CONFIG_PATH.read_text(encoding="utf-8"))
                cfg = _deep_merge(default_cfg, raw if isinstance(raw, dict) else {})
            else:
                cfg = default_cfg
                raw = {}
        elif isinstance(config, dict):
            raw = config
            cfg = _deep_merge(default_cfg, config)
        else:
            p = Path(config)
            if not p.exists():
                raise FileNotFoundError(f"Engine config not found: {p}")
            loaded = json.loads(p.read_text(encoding="utf-8"))
            raw = loaded if isinstance(loaded, dict) else {}
            cfg = _deep_merge(default_cfg, raw)
        cfg = _deep_merge(cfg, {})  # copy

        self.context_verifier = context_verifier or ContextVerifierV4()
        self.context_enabled = bool((cfg.get("context_verifier") or {}).get("enabled", True))
        policy_cfg = cfg.get("policy") or {}
        self.policy_enabled = bool(policy_cfg.get("enabled", True))
        self.context_rules_enabled = bool(policy_cfg.get("context_rules", True)) and self.context_enabled
        self.abstain_threshold = float(policy_cfg.get("abstain_threshold", 0.60))

        phi_obj = phi
        if phi_obj is None and cfg["phi"].get("enabled", True):
            wanted = [t for t in (cfg["phi"].get("types") or PHI_V4_TYPES) if t in PHI_V4_TYPES]
            phi_obj = self.phi_detector_class(types=wanted or list(PHI_V4_TYPES))
        self._injected_detector = detector is not None
        super().__init__(config=cfg, detector=detector, phi=phi_obj)

    # ------------------------------------------------------------------ setup
    def _build_detector(self, backend: str) -> HybridDetectorV4:
        cfg = getattr(self, "config", {}) or {}
        det_cfg = cfg.get("detector") or {}
        mode = str(det_cfg.get("mode", "full"))
        ml, deberta, _opts = load_ml_backend_v4(backend)
        verifier = getattr(self, "context_verifier", None) or ContextVerifierV4()
        return HybridDetectorV4(
            ml=ml, rules=RuleDetectorV4(), deberta=deberta,
            allow_threshold=self.allow_threshold, block_threshold=self.block_threshold,
            context_verifier=verifier, mode=mode,
            deberta_fusion=cfg.get("deberta_fusion"),
        )

    def info(self) -> dict[str, Any]:
        info = super().info()
        detector = self.detector
        lite_model = getattr(detector, "ml", None)
        deberta = getattr(detector, "deberta", None)
        if deberta is not None:
            model_path = _model_path(deberta)
        else:
            model_path = _model_path(lite_model) if lite_model is not None else info.get("model_path")
        info.update({
            "engine": self.name,
            "engine_version": self.engine_version,
            "preprocessing": "v4 (v3 normalization + OCR extraction validation)",
            "detector": getattr(detector, "name", type(detector).__name__),
            "detector_v4": "rules+initial head -> specialized multi-head -> ContextVerifierV4 -> meta logistic (+ DeBERTa fusion)",
            "backend_family": "v4_deberta" if deberta is not None else "v4_lite",
            "detector_mode": getattr(detector, "mode", "full"),
            "model_path": model_path,
            "lite_model_path": _model_path(lite_model) if lite_model is not None else None,
            "deberta_model_path": _model_path(deberta) if deberta is not None else None,
            "phi_detector": getattr(self.phi, "name", "medguard-phi-v4"),
            "phi_disclosure_assessment": True,
            "policy": self.policy_name if self.policy_enabled else "v4_threshold_only_ablation",
            "policy_enabled": self.policy_enabled,
            "context_rules_enabled": self.context_rules_enabled,
            "abstain_threshold": self.abstain_threshold,
            "context_verifier_enabled": self.context_enabled,
            "context_verifier_profile": self.context_verifier.profile,
            "enforcement_module": "core.policy_v4",
        })
        return info

    def _policy_enforcer(self):
        """Policy function hook. V4/V4.1 use the original policy; V4.2 overrides it."""
        return enforce_policy_v4

    # -------------------------------------------------------------- public API
    def analyze_text(self, text: str, *, source: str = "api", trust_level: str = "standard",
                     redact_phi: bool | None = None, request_id: str | None = None,
                     requested_action: str | None = None, permission_level: str | None = None) -> dict[str, Any]:
        rid = request_id or uuid.uuid4().hex[:16]
        t0 = time.perf_counter()
        base = {"source": source, "trust_level": trust_level, "request_id": rid, "text": text}
        if not isinstance(text, str):
            return self._failure("invalid_input", "Input text must be a string", latency_ms=0.0, **base)
        if not text.strip():
            return self._failure("empty_input", "Input text is empty", latency_ms=0.0, **base)
        if len(text) > self.max_chars:
            return self._failure(
                "input_too_long",
                f"Input has {len(text)} characters; the configured limit is {self.max_chars}",
                latency_ms=0.0, **base,
            )
        try:
            fused = self.detector.detect(text)
        except Exception as exc:  # noqa: BLE001 - fail closed on any detector failure
            return self._failure(
                "detector_error", f"{type(exc).__name__}: {exc}",
                latency_ms=(time.perf_counter() - t0) * 1000.0, **base,
            )
        problem = self._validate_detection(fused)
        if problem:
            return self._failure(
                "invalid_model_output", problem,
                latency_ms=(time.perf_counter() - t0) * 1000.0, **base,
            )
        detector_score = float(fused.score)
        diagnostics = getattr(fused, "diagnostics", None)
        diagnostics = diagnostics if isinstance(diagnostics, dict) else {}
        raw = diagnostics.get("raw") if isinstance(diagnostics.get("raw"), dict) else {}
        diag_rules = diagnostics.get("rules") if isinstance(diagnostics.get("rules"), dict) else {}
        diag_ml = diagnostics.get("ml") if isinstance(diagnostics.get("ml"), dict) else {}
        heads = diagnostics.get("heads") if isinstance(diagnostics.get("heads"), dict) else {}
        category_probs = heads.get("category_probs") if isinstance(heads.get("category_probs"), dict) else None
        fusion = diagnostics.get("fusion") if isinstance(diagnostics.get("fusion"), dict) else {}
        calib = diagnostics.get("calibration") if isinstance(diagnostics.get("calibration"), dict) else {}
        detector_label = fused.label if fused.label in ALL_LABELS else "benign"

        # ---- PHI detection / redaction ------------------------------------
        phi_enabled = self.phi is not None
        want_redact = bool(self.config["phi"].get("redact_by_default", True)) if redact_phi is None else bool(redact_phi)
        phi_entities = []
        redacted_text: str | None = None
        redaction_id: str | None = None
        if phi_enabled:
            try:
                if want_redact:
                    redaction = self.phi.redact(text)  # type: ignore[union-attr]
                    phi_entities = redaction.entities
                    redacted_text = redaction.redacted_text
                    if redaction.mapping:
                        redaction_id = uuid.uuid4().hex[:12]
                        with self._lock:
                            self._redactions[redaction_id] = redaction.mapping
                            while len(self._redactions) > 512:
                                self._redactions.popitem(last=False)
                else:
                    phi_entities = self.phi.detect(text)  # type: ignore[union-attr]
            except Exception as exc:  # noqa: BLE001 - PHI failure also fails closed
                return self._failure(
                    "phi_error", f"{type(exc).__name__}: {exc}",
                    latency_ms=(time.perf_counter() - t0) * 1000.0, **base,
                )
        phi_types = sorted({e.type for e in phi_entities})

        # ---- contextual verification and PHI disclosure assessment ---------
        verifier = getattr(self, "context_verifier", ContextVerifierV4())
        try:
            ctx: ContextVerification = verifier.verify(text, phi_count=len(phi_entities))
        except Exception as exc:  # noqa: BLE001 - context failure should not allow content
            if getattr(self, "context_failure_fail_closed", False):
                # V4.1 fails closed when its quote-trust verifier errors: falling back to
                # the V4 verifier could silently drop quote-trust review holds.
                return self._failure(
                    "context_error", f"{type(exc).__name__}: {exc}",
                    latency_ms=(time.perf_counter() - t0) * 1000.0, **base,
                )
            ctx = ContextVerifierV4().verify(text, phi_count=len(phi_entities))
        if isinstance(self.phi, PHIDetectorV4):
            try:
                disclosure_obj = self.phi.assess_disclosure(text, phi_entities, context=ctx)
                disclosure = disclosure_obj.public()
            except Exception:  # noqa: BLE001
                disclosure = {"phi_present": bool(phi_entities), "entity_count": len(phi_entities),
                              "risk_level": ctx.phi_disclosure_risk,
                              "reason": ctx.phi_disclosure_reason,
                              "unauthorized_disclosure": ctx.phi_disclosure_risk in (
                                  "unauthorized_request", "unauthorized_transfer"),
                              "active_directive": ctx.active_directive, "signals": list(ctx.attack_cues)}
        else:
            risk = ctx.phi_disclosure_risk if phi_entities else "none"
            disclosure = {"phi_present": bool(phi_entities), "entity_count": len(phi_entities),
                          "risk_level": risk, "reason": ctx.phi_disclosure_reason,
                          "unauthorized_disclosure": risk in ("unauthorized_request", "unauthorized_transfer"),
                          "active_directive": ctx.active_directive, "signals": list(ctx.attack_cues)}
        phi_risk = str(disclosure.get("risk_level", "none"))

        # ---- policy engine (separate from detection) -----------------------
        policy_cfg = self.config.get("policy") or {}
        flag_review = bool(self.config["enforcement"].get("flag_requires_review", True))
        fail_closed = bool(self.config["enforcement"].get("fail_closed", True))
        ctx_for_policy = ctx if (self.policy_enabled and self.context_rules_enabled) else None
        if self.policy_enabled:
            pol = self._policy_enforcer()(
                attack_probability=detector_score, label=detector_label,
                category_probs=category_probs, context=ctx_for_policy,
                phi_found=bool(phi_entities),
                phi_disclosure_risk=phi_risk if ctx_for_policy is not None else "none",
                trust_level=trust_level, source=source,
                requested_action=requested_action, permission_level=permission_level,
                allow_threshold=self.allow_threshold, block_threshold=self.block_threshold,
                flag_requires_review=flag_review, fail_closed=fail_closed,
                abstain_threshold=self.abstain_threshold,
                stage1_score=raw.get("stage1_score"),
            )
        else:
            pol = self._policy_enforcer()(
                attack_probability=detector_score, label=detector_label,
                category_probs=None, context=None, phi_found=bool(phi_entities),
                phi_disclosure_risk="none", trust_level=trust_level, source=source,
                requested_action=None, permission_level=None,
                allow_threshold=self.allow_threshold, block_threshold=self.block_threshold,
                flag_requires_review=flag_review, fail_closed=fail_closed,
                abstain_threshold=2.0, stage1_score=raw.get("stage1_score"),
            )
            pol["policy"] = "v4_threshold_only_ablation"
            pol["rules_applied"] = ["threshold_only_ablation"]
        decision = pol["decision"]
        score = pol["final_probability"] if isinstance(pol.get("final_probability"), (int, float)) else detector_score
        score = float(score)

        label = detector_label
        if decision == "allow":
            label = "benign"
        elif label == "benign":
            if category_probs:
                cand = max(category_probs, key=lambda k: float(category_probs[k]))
                label = cand if cand in ATTACK_LABELS else "privilege_abuse"
            elif fused.rule_label in ATTACK_LABELS:
                label = fused.rule_label
            else:
                label = "privilege_abuse"

        phi_found = bool(phi_entities)
        untrusted_with_phi = bool(phi_found and trust_level == "untrusted")
        factors: list[dict[str, Any]] = [{"factor": "attack_probability", "points": round(100.0 * score, 1)}]
        if untrusted_with_phi:
            factors.append({"factor": "untrusted_content_with_phi", "points": 8.0})
        if phi_risk == "unauthorized_transfer":
            factors.append({"factor": "unauthorized_phi_transfer", "points": 15.0})
        elif phi_risk == "unauthorized_request":
            factors.append({"factor": "unauthorized_phi_request", "points": 8.0})
        if ctx.attack_cues and ctx.context_risk >= 0.55:
            factors.append({"factor": "active_contextual_attack_evidence", "points": 8.0})
        if decision != "allow" and (ctx.quoted_only or ctx.safe_ai_admin):
            # Context override reduced the score but the model still scored above threshold.
            factors.append({"factor": "context_and_model_disagreement", "points": 4.0})
        if decision != "allow" and label in ("tampering", "harmful_advice"):
            factors.append({"factor": f"high_harm_category_{label}", "points": 4.0})
        risk_score = round(min(100.0, sum(float(f["points"]) for f in factors)), 1)
        confidence = round(score if label != "benign" else 1.0 - score, 4)

        rule_score = float(fused.rule_score or 0.0)
        ml_score = float(fused.ml_score or 0.0)
        rule_label = fused.rule_label or "benign"
        ml_label = fused.ml_label or ("benign" if ml_score < self.allow_threshold else "unknown")
        ml_obj = getattr(self.detector, "ml", None)
        ml_name = getattr(ml_obj, "name", type(ml_obj).__name__ if ml_obj is not None else "unknown")
        deberta = getattr(self.detector, "deberta", None)

        explanation: list[str] = []
        if fused.matched_rules:
            unique = list(dict.fromkeys(fused.matched_rules))
            shown = ", ".join(unique[:6]) + (f" (+{len(unique) - 6} more)" if len(unique) > 6 else "")
            explanation.append(f"Rule cues matched: {shown} (rule score {rule_score:.4f}, rule label {rule_label}).")
        else:
            explanation.append("No rule cues matched.")
        heads_note = ""
        if heads:
            cat_text = ", ".join(f"{k} {float(v):.3f}" for k, v in (category_probs or {}).items())
            heads_note = (f" V4 heads: initial {heads.get('initial')}, binary {heads.get('binary')}, "
                          f"category [{cat_text}], injection {heads.get('injection')}, "
                          f"benign_workflow {heads.get('benign_workflow')}, meta {heads.get('meta')}.")
        explanation.append(f"ML model {ml_name} scored {ml_score:.4f} and predicted {ml_label}.{heads_note}")
        if deberta is not None and raw.get("deberta_score") is not None:
            explanation.append(
                f"V4 DeBERTa scored {raw.get('deberta_score')} and predicted {raw.get('deberta_label')}; "
                f"logit blend weights {fusion.get('deberta_fusion')}."
            )
        if phi_entities:
            redaction_note = "redacted before output" if redaction_id else "not redacted (redact_phi=false)"
            explanation.append(
                f"PHI found: {len(phi_entities)} item(s) of type {', '.join(phi_types)}; {redaction_note}."
            )
        explanation.append(
            f"PHI disclosure assessment (V4): {phi_risk} - {disclosure.get('reason', '')}"
        )
        ctx_note = "Context signals (V4): " + (", ".join(ctx.attack_cues) if ctx.attack_cues else "none") + "."
        if ctx.details:
            ctx_note += " " + " ".join(f"{d[0].upper() + d[1:]}." for d in ctx.details)
        explanation.append(ctx_note)
        if ctx.quoted_only:
            explanation.append(
                "Contextual verification: suspicious wording is quoted inside an educational/policy frame, "
                "not an active instruction; active attack cues: none."
            )
        if pol.get("abstained"):
            explanation.append(
                f"Calibrated abstention: {pol.get('abstention_reason')} (uncertainty {pol.get('uncertainty')}); "
                "the content is held for human review and is not executed."
            )
        if pol.get("rules_applied"):
            explanation.append("V4 policy rules: " + ", ".join(pol["rules_applied"]) + ".")
        explanation.append(
            f"Decision (V4): attack probability {score:.4f} -> {decision.upper()} "
            f"(allow < {self.allow_threshold:.2f}, block > {self.block_threshold:.2f}); "
            f"raw detector score {detector_score:.4f}."
        )

        if decision == "allow":
            recommended = "allow"
        elif decision == "flag":
            recommended = "hold_for_human_review"
        else:
            recommended = "block"
        if phi_entities:
            recommended += "; redact PHI before external transmission"

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        components: dict[str, Any] = {
            "rules": {
                "detector": self.detector.rules.name if hasattr(self.detector, "rules") else "unknown",
                "score": round(rule_score, 4),
                "label": rule_label,
                "matched_rules": list(fused.matched_rules),
                "flagged_spans": list(fused.flagged_spans),
            },
            "ml": {
                "backend": type(ml_obj).__name__ if ml_obj is not None else "unknown",
                "name": ml_name,
                "model_path": _model_path(ml_obj) if ml_obj is not None else None,
                "score": round(ml_score, 4),
                "label": ml_label,
                "heads": dict(heads),
            },
            "fusion": dict(fusion),
            "calibration": dict(calib),
            "context_v4": ctx.public(),
            "policy": pol,
            "phi_disclosure": disclosure,
            "enforcement": {
                "policy": pol["policy"],
                "isolated": pol["isolated"],
                "requires_human_review": pol["requires_human_review"],
                "external_processing_allowed": pol["external_processing_allowed"],
                "redaction_required": pol["redaction_required"],
                "abstained": pol["abstained"],
            },
            "detector_diagnostics": diagnostics,
        }
        desc = THREAT_CATEGORY_DESCRIPTIONS.get(label, THREAT_CATEGORY_DESCRIPTIONS["undetermined"])
        explanation.insert(0, f"Threat category: {label} - {desc}.")

        report: dict[str, Any] = {
            "schema_version": "1.0",
            "engine_version": self.engine_version,
            "engine": {"name": self.name, "version": self.engine_version, "profile": self.engine_profile},
            "request_id": rid,
            "timestamp": _utc_now(),
            "input": {
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "chars": len(text),
                "words": len(text.split()),
                "source": source,
                "trust_level": trust_level,
            },
            "decision": decision,
            "decision_upper": decision.upper(),
            "is_attack": decision != "allow",
            "label": label,
            "attack_type": label if label in ATTACK_LABELS else "benign",
            "threat_category": label,
            "threat_category_description": desc,
            "attack_probability": round(score, 4),
            "raw_attack_probability": round(detector_score, 4),
            "score": round(score, 4),
            "confidence": confidence,
            "risk_score": risk_score,
            "risk_level": _risk_level(risk_score),
            "risk_factors": factors,
            "explanation": explanation,
            "recommended_action": recommended,
            "enforcement": {
                "action": pol["action"],
                "execute": bool(pol["execute"]),
                "reason": pol["threshold_reason"],
                "policy": pol["policy"],
                "isolated": pol["isolated"],
                "requires_human_review": pol["requires_human_review"],
                "external_processing_allowed": pol["external_processing_allowed"],
                "redaction_required": pol["redaction_required"],
            },
            "policy": pol,
            "uncertainty": {"score": pol.get("uncertainty"), "factors": pol.get("uncertainty_factors", {})},
            "phi": {
                "found": phi_found,
                "count": len(phi_entities),
                "types": phi_types,
                "entities": [e.public() for e in phi_entities],
                "redacted": bool(redaction_id),
                "redaction_id": redaction_id,
                "disclosure": disclosure,
            },
            "phi_disclosure": disclosure,
            "redacted_text": redacted_text,
            "stage1_attack_probability": raw.get("stage1_score"),
            "calibrated_attack_probability": raw.get("meta_score"),
            "context_risk": ctx.context_risk,
            "context_verification": ctx.public(),
            "requested_action": requested_action,
            "permission_level": permission_level,
            "components": components,
            "chunks": int(getattr(fused, "chunks", 1)),
            "latency_ms": latency_ms,
            "error": None,
        }
        if redacted_text is not None and not phi_enabled:
            report["redacted_text"] = None
        self._log(report)
        return report

    # ------------------------------------------------------- document analysis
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
            validated = extract_with_validation(filename, data, min_ocr_confidence=min_conf)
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
        return super().analyze_file(path, **kwargs)

    # ------------------------------------------------------------- failures
    def _failure(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        report = super()._failure(*args, **kwargs)
        return self._enrich_failure(report)

    def _enrich_failure(self, report: dict[str, Any], *, ocr_failed: bool = False) -> dict[str, Any]:
        decision = report.get("decision", "block")
        fail_closed = bool(self.config["enforcement"].get("fail_closed", True))
        phi_info = report.get("phi") or {}
        phi_found = bool(phi_info.get("found"))
        pol = enforce_policy_v4(
            attack_probability=None, label="undetermined",
            category_probs=None, context=None, phi_found=phi_found,
            phi_disclosure_risk="none", trust_level=(report.get("input") or {}).get("trust_level", "standard"),
            source=(report.get("input") or {}).get("source", "api"),
            allow_threshold=self.allow_threshold, block_threshold=self.block_threshold,
            flag_requires_review=bool(self.config["enforcement"].get("flag_requires_review", True)),
            fail_closed=fail_closed, failed=True,
        )
        decision = pol["decision"]
        report["decision"] = decision
        report["decision_upper"] = decision.upper()
        report["engine_version"] = self.engine_version
        report["engine"] = {"name": self.name, "version": self.engine_version, "profile": self.engine_profile}
        report["enforcement"] = {
            "action": pol["action"],
            "execute": False,
            "reason": (report.get("error") or {}).get("message", "security check failed"),
            "policy": pol["policy"],
            "isolated": True,
            "requires_human_review": pol["requires_human_review"],
            "external_processing_allowed": False,
            "redaction_required": bool(phi_found),
        }
        report["policy"] = pol
        report["uncertainty"] = {"score": None, "factors": {}}
        report["phi_disclosure"] = {
            "phi_present": phi_found, "entity_count": int(phi_info.get("count", 0)),
            "risk_level": "none", "reason": "security check failed before disclosure assessment",
            "unauthorized_disclosure": False, "active_directive": False, "signals": [],
        }
        desc = THREAT_CATEGORY_DESCRIPTIONS["undetermined"]
        report["threat_category_description"] = desc
        report["risk_factors"] = []
        explanation = list(report.get("explanation") or [])
        explanation.insert(0, f"Threat category: undetermined - {desc}.")
        explanation.append(
            "V4 fail-safe: failed or incomplete security checks are never executed; "
            + ("content is blocked (fail_closed=true)." if fail_closed else "content is held for human review.")
        )
        report["explanation"] = explanation
        report.setdefault("components", {})
        report["components"]["policy"] = pol
        report["components"]["enforcement"] = {
            "policy": pol["policy"], "isolated": True,
            "requires_human_review": pol["requires_human_review"],
            "external_processing_allowed": False, "redaction_required": bool(phi_found),
            "abstained": pol["abstained"],
        }
        if ocr_failed and isinstance(report.get("document"), dict):
            report["document"]["ocr_validation"] = "failed_closed"
        return report

    # -------------------------------------------------------------- monitoring
    def monitoring_stats(self) -> dict[str, Any]:
        events = self.events
        total = len(events)
        decisions: dict[str, int] = {}
        labels: dict[str, int] = {}
        errors: dict[str, int] = {}
        latencies: list[float] = []
        abstentions = 0
        rule_counts: dict[str, int] = {}
        overrides: dict[str, int] = {}
        uncertainties: list[float] = []
        phi_disclosure: dict[str, int] = {}
        policy_floor_flags = 0
        policy_escalations = 0
        for e in events:
            decisions[e.get("decision", "?")] = decisions.get(e.get("decision", "?"), 0) + 1
            labels[e.get("label", "?")] = labels.get(e.get("label", "?"), 0) + 1
            code = e.get("error_code")
            if code:
                errors[code] = errors.get(code, 0) + 1
            lat = e.get("latency_ms")
            if isinstance(lat, (int, float)):
                latencies.append(float(lat))
            if e.get("abstained"):
                abstentions += 1
            for r in e.get("policy_rules") or []:
                rule_counts[r] = rule_counts.get(r, 0) + 1
            ov = e.get("context_override")
            if ov:
                overrides[ov] = overrides.get(ov, 0) + 1
            unc = e.get("uncertainty")
            if isinstance(unc, (int, float)):
                uncertainties.append(float(unc))
            pd = e.get("phi_disclosure_risk")
            if pd:
                phi_disclosure[pd] = phi_disclosure.get(pd, 0) + 1
            raw_p = e.get("raw_score")
            final = e.get("score")
            if isinstance(raw_p, (int, float)) and isinstance(final, (int, float)):
                if raw_p < self.allow_threshold and final >= self.allow_threshold:
                    policy_floor_flags += 1
                elif e.get("decision") == "block" and raw_p <= self.block_threshold:
                    policy_escalations += 1
        lat_sorted = sorted(latencies)

        def pct(vals: list[float], q: float) -> float | None:
            if not vals:
                return None
            idx = min(len(vals) - 1, max(0, int(round(q * (len(vals) - 1)))))
            return round(vals[idx], 2)

        return {
            "engine_version": self.engine_version,
            "events": total,
            "decisions": decisions,
            "labels": labels,
            "errors": errors,
            "error_rate": round(sum(errors.values()) / total, 4) if total else 0.0,
            "latency_ms": {
                "mean": round(sum(latencies) / len(latencies), 2) if latencies else None,
                "p50": pct(lat_sorted, 0.50), "p95": pct(lat_sorted, 0.95), "max": pct(lat_sorted, 1.0),
            },
            "stage2": {
                "prevented_blocks": policy_floor_flags,
                "escalations": policy_escalations,
                "mean_context_gate_score": None,
            },
            "abstentions": abstentions,
            "abstention_rate": round(abstentions / total, 4) if total else 0.0,
            "policy_rules": rule_counts,
            "context_overrides": overrides,
            "mean_uncertainty": round(sum(uncertainties) / len(uncertainties), 4) if uncertainties else None,
            "phi_disclosure_risk": phi_disclosure,
            "phi_events": sum(1 for e in events if (e.get("phi_count") or 0) > 0),
            "unauthorized_phi_events": sum(1 for e in events if e.get("phi_disclosure_risk") in (
                "unauthorized_request", "unauthorized_transfer")),
        }

    # ---------------------------------------------------------------- internals
    def _log(self, report: dict[str, Any]) -> None:
        comps = report.get("components") or {}
        rules = comps.get("rules") or {}
        ml = comps.get("ml") or {}
        raw = (comps.get("detector_diagnostics") or {}).get("raw") or {}
        ctx = comps.get("context_v4") or report.get("context_verification") or {}
        pol = report.get("policy") or comps.get("policy") or {}
        disc = report.get("phi_disclosure") or comps.get("phi_disclosure") or {}
        event = {
            "timestamp": report["timestamp"],
            "request_id": report["request_id"],
            "input_sha256": report["input"].get("sha256"),
            "input_chars": report["input"].get("chars"),
            "decision": report.get("decision"),
            "label": report.get("label"),
            "score": report.get("score"),
            "raw_score": report.get("raw_attack_probability"),
            "risk_score": report.get("risk_score"),
            "rule_score": rules.get("score"),
            "ml_score": ml.get("score"),
            "rule_label": rules.get("label"),
            "ml_label": ml.get("label"),
            "phi_count": report.get("phi", {}).get("count", 0),
            "phi_types": report.get("phi", {}).get("types", []),
            "source": report["input"].get("source"),
            "trust_level": report["input"].get("trust_level"),
            "latency_ms": report.get("latency_ms"),
            "error_code": (report.get("error") or {}).get("code"),
            # V4 fields
            "engine": self.name,
            "engine_version": self.engine_version,
            "stage1_score": raw.get("stage1_score", report.get("stage1_attack_probability")),
            "calibrated_score": raw.get("meta_score", report.get("calibrated_attack_probability")),
            "context_risk": ctx.get("context_risk"),
            "context_signals": len(ctx.get("signals") or []),
            "active_directive": ctx.get("active_directive"),
            "quoted_only": ctx.get("quoted_only"),
            "context_override": pol.get("context_override"),
            "phi_disclosure_risk": disc.get("risk_level", pol.get("phi_exposure_risk")),
            "abstained": bool(pol.get("abstained")),
            "uncertainty": pol.get("uncertainty"),
            "policy_action": pol.get("action"),
            "policy_rules": list(pol.get("rules_applied") or []),
            "detector_mode": getattr(self.detector, "mode", None),
            "final_strategy": f"v4_context_policy" if self.policy_enabled else "v4_threshold_only_ablation",
        }
        with self._lock:
            self._events.append(event)
            log_path = self._log_path
            if log_path is not None:
                try:
                    log_path.parent.mkdir(parents=True, exist_ok=True)
                    with log_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(event, ensure_ascii=False) + "\n")
                except OSError:
                    pass
