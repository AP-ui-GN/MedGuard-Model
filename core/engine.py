"""MedGuard security engine.

Combines the hybrid injection detector (rules + ML), PHI detection/redaction,
context handling, risk scoring, explainable output and an enforcement layer in one
Python API.

Decisions (default thresholds are frozen at 0.30 / 0.70):
    score < 0.30          ALLOW  -> action "allow",           execute = True
    0.30 <= score <= 0.70 FLAG   -> action "hold_for_review", execute = False
    score > 0.70          BLOCK  -> action "block",           execute = False

FLAG holds the content for human review; it is not auto-executed. When validation or
a detector/PHI component fails, the engine fails closed (BLOCK) unless
``enforcement.fail_closed`` is false, in which case it holds the content (FLAG). It
never executes content after a failed security check.

PHI fields and log events never contain raw PHI values, and failure reports never echo
the input. When redaction is enabled the report returns ``redacted_text``: the input
with detected PHI replaced by placeholders (non-PHI text stays; it is unchanged when no
PHI is found). PHI entities are reported as type, span and placeholder; the
placeholder-to-original mapping stays in memory and can be restored only for
destinations listed in ``restore.allowed_destinations``.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import threading
import time
import uuid
from collections import OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .detector import (
    ALL_LABELS,
    ATTACK_LABELS,
    RULE_LABEL_MIN_SCORE,
    HybridDetector,
    decision_for_score,
    load_ml_backend,
)
from .ocr import DocumentExtractionError, extract_bytes, extract_text, ocr_available, pdf_available
from .phi import ENTITY_TYPES, PHIDetector, restore_phi as _restore_phi

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT / "configs" / "engine.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "schema_version": "1.0",
    "detector": {
        "backend": "lite",
        "allow_threshold": 0.30,
        "block_threshold": 0.70,
        "max_chars": 200000,
    },
    "phi": {
        "enabled": True,
        "redact_by_default": True,
        "types": list(ENTITY_TYPES),
    },
    "enforcement": {
        "fail_closed": True,
        "flag_requires_review": True,
    },
    "restore": {
        "allowed_destinations": [],
    },
    "logging": {
        "path": None,
        "max_events_in_memory": 200,
    },
}

_ACTION_FOR_DECISION = {
    "allow": "allow",
    "flag": "hold_for_review",
    "block": "block",
}


def _deep_merge(base: dict, override: dict | None) -> dict:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load the engine config (JSON) merged over the built-in defaults."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    env_path = os.environ.get("MEDGUARD_CONFIG", "").strip()
    cfg_path: Path | None
    if path is not None:
        cfg_path = Path(path)
    elif env_path:
        cfg_path = Path(env_path)
    else:
        cfg_path = DEFAULT_CONFIG_PATH if DEFAULT_CONFIG_PATH.exists() else None
    if cfg_path is not None:
        if not cfg_path.exists():
            raise FileNotFoundError(f"Engine config not found: {cfg_path}")
        loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Engine config must be a JSON object: {cfg_path}")
        cfg = _deep_merge(cfg, loaded)
    return cfg


def _risk_level(risk_score: float) -> str:
    if risk_score >= 90.0:
        return "critical"
    if risk_score > 70.0:
        return "high"
    if risk_score >= 30.0:
        return "medium"
    return "low"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _model_path(ml: Any) -> str | None:
    for attr in ("model_path", "model_dir"):
        value = getattr(ml, attr, None)
        if value is not None:
            try:
                return str(Path(value).resolve().relative_to(ROOT)).replace("\\", "/")
            except ValueError:
                return str(value)
    return None


class MedGuardEngine:
    """Security engine: detect -> PHI -> risk -> enforcement -> report (+ log)."""

    name = "medguard-engine"

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: PHIDetector | None = None):
        if isinstance(config, dict):
            self.config = _deep_merge(DEFAULT_CONFIG, config)
        else:
            self.config = load_config(config)
        det_cfg = self.config["detector"]
        self.allow_threshold = float(det_cfg["allow_threshold"])
        self.block_threshold = float(det_cfg["block_threshold"])
        self.max_chars = int(det_cfg["max_chars"])
        if not (math.isfinite(self.allow_threshold) and math.isfinite(self.block_threshold)) or not (
            0.0 <= self.allow_threshold <= self.block_threshold <= 1.0
        ):
            raise ValueError(
                f"Invalid detector thresholds: allow_threshold={self.allow_threshold}, "
                f"block_threshold={self.block_threshold}; require 0 <= allow_threshold <= block_threshold <= 1"
            )
        if self.max_chars <= 0:
            raise ValueError(f"detector.max_chars must be positive, got {self.max_chars}")
        self.detector = detector if detector is not None else self._build_detector(det_cfg["backend"])
        phi_cfg = self.config["phi"]
        if phi:
            self.phi: PHIDetector | None = phi
        elif phi_cfg.get("enabled", True):
            self.phi = PHIDetector(types=list(phi_cfg.get("types") or ENTITY_TYPES))
        else:
            self.phi = None
        self._redactions: OrderedDict[str, dict[str, str]] = OrderedDict()
        self._lock = threading.Lock()
        max_events = int(self.config["logging"].get("max_events_in_memory", 200))
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        log_path = self.config["logging"].get("path")
        if log_path:
            p = Path(log_path)
            self._log_path: Path | None = p if p.is_absolute() else ROOT / p
        else:
            self._log_path = None

    # ------------------------------------------------------------------ setup
    def _build_detector(self, backend: str) -> HybridDetector:
        spec = (backend or "lite").strip()
        ml = load_ml_backend("lite" if spec.lower() in ("", "default") else spec)
        return HybridDetector(ml=ml, allow_threshold=self.allow_threshold, block_threshold=self.block_threshold)

    def info(self) -> dict[str, Any]:
        ml = self.detector.ml
        ocr_ok, ocr_reason = ocr_available()
        pdf_ok, pdf_reason = pdf_available()
        return {
            "engine": self.name,
            "version": __version__,
            "detector": getattr(self.detector, "name", type(self.detector).__name__),
            "backend": type(ml).__name__,
            "ml_model": getattr(ml, "name", None),
            "model_path": _model_path(ml),
            "allow_threshold": self.allow_threshold,
            "block_threshold": self.block_threshold,
            "rule_label_min_score": RULE_LABEL_MIN_SCORE,
            "max_chars": self.max_chars,
            "phi_enabled": self.phi is not None,
            "phi_types": list(self.phi.types) if self.phi else [],
            "ocr_available": ocr_ok,
            "ocr_reason": ocr_reason,
            "pdf_available": pdf_ok,
            "pdf_reason": pdf_reason,
            "logging_path": str(self._log_path) if self._log_path else None,
        }

    # -------------------------------------------------------------- public API
    def analyze_text(self, text: str, *, source: str = "api", trust_level: str = "standard",
                     redact_phi: bool | None = None, request_id: str | None = None) -> dict[str, Any]:
        """Analyze one untrusted text and return a structured security report."""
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
        score = float(fused.score)
        decision = decision_for_score(score, self.allow_threshold, self.block_threshold)
        label = fused.label if fused.label in ALL_LABELS else "benign"
        if decision != "allow" and label == "benign":
            label = fused.rule_label if fused.rule_label in ATTACK_LABELS else "privilege_abuse"

        # PHI detection / redaction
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
        untrusted_with_phi = bool(phi_entities) and trust_level == "untrusted"
        risk_score = min(100.0, 100.0 * score + (5.0 if untrusted_with_phi else 0.0))
        risk_score = round(risk_score, 1)
        confidence = round(score if label != "benign" else 1.0 - score, 4)
        rule_score = float(fused.rule_score or 0.0)
        ml_score = float(fused.ml_score or 0.0)
        rule_label = fused.rule_label or "benign"
        ml_label = fused.ml_label or ("benign" if ml_score < self.allow_threshold else "unknown")
        routing_used = bool(
            label in ATTACK_LABELS and rule_label == label and ml_label != label
            and rule_score >= RULE_LABEL_MIN_SCORE
        )
        rule_selected = bool(label in ATTACK_LABELS and rule_label == label)

        flag_review = bool(self.config["enforcement"].get("flag_requires_review", True))
        execute = decision == "allow" or (decision == "flag" and not flag_review)
        if decision == "allow":
            reason = f"attack probability {score:.4f} is below the allow threshold {self.allow_threshold:.2f}"
        elif decision == "flag":
            reason = (
                f"attack probability {score:.4f} is in the flag band "
                f"({self.allow_threshold:.2f}-{self.block_threshold:.2f}); "
                + ("human review required before execution" if flag_review else "allow with logging")
            )
        else:
            reason = f"attack probability {score:.4f} is above the block threshold {self.block_threshold:.2f}"
        if decision == "flag":
            action = "hold_for_review" if flag_review else "allow_with_logging"
        else:
            action = _ACTION_FOR_DECISION[decision]
        enforcement = {"action": action, "execute": execute, "reason": reason}

        explanation: list[str] = []
        if fused.matched_rules:
            unique = list(dict.fromkeys(fused.matched_rules))
            shown = ", ".join(unique[:6]) + (f" (+{len(unique) - 6} more)" if len(unique) > 6 else "")
            explanation.append(f"Rule cues matched: {shown} (rule score {rule_score:.4f}, rule label {rule_label}).")
        else:
            explanation.append("No rule cues matched.")
        ml_name = getattr(self.detector.ml, "name", type(self.detector.ml).__name__)
        explanation.append(f"ML model {ml_name} scored {ml_score:.4f} and predicted {ml_label}.")
        if routing_used:
            explanation.append(
                f"Rule-label routing: the rule label '{rule_label}' (score {rule_score:.4f} >= "
                f"{RULE_LABEL_MIN_SCORE}) replaced the ML label '{ml_label}'."
            )
        if phi_entities:
            redaction_note = "redacted before output" if redaction_id else "not redacted (redact_phi=false)"
            explanation.append(
                f"PHI found: {len(phi_entities)} item(s) of type {', '.join(phi_types)}; {redaction_note}."
            )
        if untrusted_with_phi:
            explanation.append(
                "Context: untrusted content with PHI; send only redacted text to external AI workflows."
            )
        explanation.append(
            f"Decision: attack probability {score:.4f} -> {decision.upper()} "
            f"(allow < {self.allow_threshold:.2f}, block > {self.block_threshold:.2f})."
        )

        if decision == "flag":
            recommended = "hold_for_human_review" if flag_review else "allow_with_logging"
        else:
            recommended = _ACTION_FOR_DECISION[decision]
        if phi_entities:
            recommended += "; redact PHI before external transmission"
        if decision == "allow" and not phi_entities:
            recommended = "allow"

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        report: dict[str, Any] = {
            "schema_version": "1.0",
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
            "attack_probability": round(score, 4),
            "score": round(score, 4),
            "confidence": confidence,
            "risk_score": risk_score,
            "risk_level": _risk_level(risk_score),
            "explanation": explanation,
            "recommended_action": recommended,
            "enforcement": enforcement,
            "phi": {
                "found": bool(phi_entities),
                "count": len(phi_entities),
                "types": phi_types,
                "entities": [e.public() for e in phi_entities],
                "redacted": bool(redaction_id),
                "redaction_id": redaction_id,
            },
            "redacted_text": redacted_text,
            "components": {
                "rules": {
                    "detector": self.detector.rules.name,
                    "score": round(rule_score, 4),
                    "label": rule_label,
                    "matched_rules": list(fused.matched_rules),
                    "flagged_spans": list(fused.flagged_spans),
                },
                "ml": {
                    "backend": type(self.detector.ml).__name__,
                    "name": ml_name,
                    "model_path": _model_path(self.detector.ml),
                    "score": round(ml_score, 4),
                    "label": ml_label,
                },
                "fusion": {
                    "strategy": "max_score_then_rule_label_routing",
                    "rule_label_used": rule_selected,
                    "rule_label_routed": routing_used,
                    "rule_label_min_score": RULE_LABEL_MIN_SCORE,
                },
                "context": {
                    "source": source,
                    "trust_level": trust_level,
                    "phi_present": bool(phi_entities),
                    "untrusted_with_phi": untrusted_with_phi,
                },
            },
            "chunks": int(fused.chunks),
            "latency_ms": latency_ms,
            "error": None,
        }
        if redacted_text is not None and not phi_enabled:
            report["redacted_text"] = None
        # V3 detectors attach a full stage-by-stage trace; V1/V2 detectors do not.
        diagnostics = getattr(fused, "diagnostics", None)
        if isinstance(diagnostics, dict):
            report["components"]["detector_diagnostics"] = diagnostics
        self._log(report)
        return report

    def analyze_batch(self, texts: list[str], **kwargs: Any) -> list[dict[str, Any]]:
        """Analyze a list of texts in order."""
        return [self.analyze_text(text, **kwargs) for text in texts]

    def analyze_document(self, filename: str, data: bytes, *, source: str = "upload",
                         trust_level: str = "untrusted", redact_phi: bool | None = None,
                         request_id: str | None = None) -> dict[str, Any]:
        """Extract text from a document and analyze it. Extraction failures fail closed."""
        rid = request_id or uuid.uuid4().hex[:16]
        t0 = time.perf_counter()
        try:
            doc = extract_bytes(filename, data)
        except DocumentExtractionError as exc:
            return self._failure(
                exc.code, exc.message, source=source, trust_level=trust_level,
                request_id=rid, text=None, latency_ms=(time.perf_counter() - t0) * 1000.0,
                document={"filename": Path(filename or "document").name, "method": None},
            )
        report = self.analyze_text(doc.text, source=source, trust_level=trust_level,
                                   redact_phi=redact_phi, request_id=rid)
        report["document"] = {
            "filename": doc.filename,
            "method": doc.method,
            "media_type": doc.media_type,
            "warnings": doc.warnings,
            "extracted_chars": len(doc.text),
        }
        return report

    def analyze_file(self, path: str | Path, **kwargs: Any) -> dict[str, Any]:
        p = Path(path)
        try:
            data = p.read_bytes()
        except FileNotFoundError:
            return self._failure(
                "file_not_found", f"File not found: {p}",
                source=kwargs.get("source", "file"), trust_level=kwargs.get("trust_level", "untrusted"),
                request_id=kwargs.get("request_id") or uuid.uuid4().hex[:16], text=None, latency_ms=0.0,
                document={"filename": p.name, "method": None},
            )
        except OSError as exc:
            return self._failure(
                "read_error", f"Could not read {p}: {exc}",
                source=kwargs.get("source", "file"), trust_level=kwargs.get("trust_level", "untrusted"),
                request_id=kwargs.get("request_id") or uuid.uuid4().hex[:16], text=None, latency_ms=0.0,
                document={"filename": p.name, "method": None},
            )
        return self.analyze_document(p.name, data, **kwargs)

    def restore_phi(self, text: str, redaction_id: str, destination: str) -> str:
        """Restore PHI placeholders for an approved destination only."""
        allowed = list(self.config["restore"].get("allowed_destinations") or [])
        if not destination or destination not in allowed:
            raise PermissionError(
                f"Destination {destination!r} is not approved for PHI restoration "
                "(add it to restore.allowed_destinations in the engine config)"
            )
        with self._lock:
            mapping = self._redactions.get(redaction_id)
        if mapping is None:
            raise KeyError(f"Unknown or expired redaction_id: {redaction_id!r}")
        return _restore_phi(text, mapping)

    @property
    def events(self) -> list[dict[str, Any]]:
        """In-memory security log events (never contain raw input or raw PHI)."""
        with self._lock:
            return [dict(e) for e in self._events]

    # ---------------------------------------------------------------- internals
    def _validate_detection(self, fused: Any) -> str | None:
        score = getattr(fused, "score", None)
        label = getattr(fused, "label", None)
        if not isinstance(score, (int, float)) or isinstance(score, bool) or not math.isfinite(float(score)):
            return f"detector returned a non-finite score: {score!r}"
        if float(score) < -1e-6 or float(score) > 1.0 + 1e-6:
            return f"detector returned a score outside [0, 1]: {score!r}"
        if label not in ALL_LABELS:
            return f"detector returned an unknown label: {label!r}"
        return None

    def _failure(self, code: str, message: str, *, source: str, trust_level: str,
                 request_id: str, text: Any = None, latency_ms: float = 0.0,
                 document: dict[str, Any] | None = None) -> dict[str, Any]:
        fail_closed = bool(self.config["enforcement"].get("fail_closed", True))
        if fail_closed:
            decision, risk, action = "block", 100.0, "block"
            explanation = (
                f"Security checks failed ({code}); fail-closed policy applied: "
                "the content was not executed."
            )
        else:
            decision, risk, action = "flag", 70.0, "hold_for_review"
            explanation = (
                f"Security checks failed ({code}); fail-closed is disabled, so the content "
                "is held for human review and was not executed."
            )
        is_str = isinstance(text, str)
        report: dict[str, Any] = {
            "schema_version": "1.0",
            "request_id": request_id,
            "timestamp": _utc_now(),
            "input": {
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if is_str else None,
                "chars": len(text) if is_str else None,
                "words": len(text.split()) if is_str else None,
                "source": source,
                "trust_level": trust_level,
            },
            "decision": decision,
            "decision_upper": decision.upper(),
            "is_attack": False,
            "label": "undetermined",
            "attack_type": "undetermined",
            "threat_category": "undetermined",
            "attack_probability": None,
            "score": None,
            "confidence": 0.0,
            "risk_score": risk,
            "risk_level": _risk_level(risk),
            "explanation": [explanation],
            "recommended_action": "block_and_escalate" if decision == "block" else "hold_for_human_review",
            "enforcement": {"action": action, "execute": False, "reason": code},
            "phi": {"found": False, "count": 0, "types": [], "entities": [],
                    "redacted": False, "redaction_id": None},
            "redacted_text": None,
            "components": {},
            "chunks": 0,
            "latency_ms": round(float(latency_ms), 2),
            "error": {"code": code, "message": str(message)[:300]},
        }
        if document is not None:
            report["document"] = document
        self._log(report)
        return report

    def _log(self, report: dict[str, Any]) -> None:
        comps = report.get("components") or {}
        rules = comps.get("rules") or {}
        ml = comps.get("ml") or {}
        event = {
            "timestamp": report["timestamp"],
            "request_id": report["request_id"],
            "input_sha256": report["input"].get("sha256"),
            "input_chars": report["input"].get("chars"),
            "decision": report["decision"],
            "label": report["label"],
            "score": report["score"],
            "risk_score": report["risk_score"],
            "rule_score": rules.get("score"),
            "ml_score": ml.get("score"),
            "rule_label": rules.get("label"),
            "ml_label": ml.get("label"),
            "phi_count": report["phi"]["count"],
            "phi_types": report["phi"]["types"],
            "source": report["input"].get("source"),
            "trust_level": report["input"].get("trust_level"),
            "latency_ms": report["latency_ms"],
            "error_code": (report.get("error") or {}).get("code"),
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
