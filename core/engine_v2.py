"""MedGuard V2 security engine.

Extends the V1 ``MedGuardEngine`` without changing V1 behaviour:

* detector: ``HybridDetectorV2`` (V2 normalisation + V2 rules + V2 ML model, default
  backend ``lite_v2``; ``deberta_v2`` for the V2 DeBERTa model);
* PHI: ``PHIDetectorV2`` (11 entity types, improved narrative names);
* enforcement: fields from ``core/enforcement.py`` added to every report
  (``policy``, ``isolated``, ``requires_human_review``, ``external_processing_allowed``,
  ``redaction_required``); action names and ``execute`` follow the same ALLOW / FLAG /
  BLOCK policy and fail-closed rule as V1;
* explanation: starts with an explicit threat-category line;
* ``safe_text_for_external``: gives callers the text that may leave the boundary
  (redacted copy when PHI is present, original text only for approved destinations).

Detection and enforcement stay separate: ``core.detector_v2`` / ``core.phi_v2`` decide
what the content is, ``core.enforcement.enforce_policy`` maps that to an action.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .detector import ATTACK_LABELS
from .detector_v2 import HybridDetectorV2, load_ml_backend_v2
from .engine import DEFAULT_CONFIG, ROOT, MedGuardEngine, _deep_merge, load_config
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS, enforce_policy
from .phi_v2 import ENTITY_TYPES as PHI_V2_TYPES, PHIDetectorV2
from .preprocess import normalize_v2

ENGINE_VERSION = "2.0"
V2_CONFIG_PATH = ROOT / "configs" / "engine_v2.json"


class MedGuardEngineV2(MedGuardEngine):
    """Security engine V2 (see module docstring)."""

    name = "medguard-v2"

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None):
        if config is None:
            cfg = load_config(V2_CONFIG_PATH) if V2_CONFIG_PATH.exists() else copy.deepcopy(DEFAULT_CONFIG)
            raw: dict[str, Any] = {}
        elif isinstance(config, dict):
            cfg = _deep_merge(DEFAULT_CONFIG, config)
            raw = config
        else:
            cfg = load_config(config)
            try:
                loaded = json.loads(Path(config).read_text(encoding="utf-8"))
                raw = loaded if isinstance(loaded, dict) else {}
            except (OSError, ValueError):
                raw = {}
        if "backend" not in (raw.get("detector") or {}):
            cfg["detector"]["backend"] = "lite_v2"
        if "types" not in (raw.get("phi") or {}):
            cfg["phi"]["types"] = list(PHI_V2_TYPES)

        phi_obj = phi
        if phi_obj is None and cfg["phi"].get("enabled", True):
            wanted = [t for t in (cfg["phi"].get("types") or PHI_V2_TYPES) if t in PHI_V2_TYPES]
            phi_obj = PHIDetectorV2(types=wanted or list(PHI_V2_TYPES))
        super().__init__(config=cfg, detector=detector, phi=phi_obj)

    # ------------------------------------------------------------------ setup
    def _build_detector(self, backend: str) -> HybridDetectorV2:
        spec = (backend or "lite_v2").strip()
        ml = load_ml_backend_v2(spec)
        return HybridDetectorV2(ml=ml, allow_threshold=self.allow_threshold,
                                block_threshold=self.block_threshold)

    def info(self) -> dict[str, Any]:
        info = super().info()
        info.update({
            "engine": self.name,
            "engine_version": ENGINE_VERSION,
            "preprocessing": "v2",
            "phi_detector": "medguard-phi-v2",
            "enforcement_module": "core.enforcement",
        })
        return info

    # ---------------------------------------------------------------- analysis
    def analyze_text(self, text: str, *, source: str = "api", trust_level: str = "standard",
                     redact_phi: bool | None = None, request_id: str | None = None) -> dict[str, Any]:
        report = super().analyze_text(text, source=source, trust_level=trust_level,
                                      redact_phi=redact_phi, request_id=request_id)
        return self._enrich_report(report, text)

    def _failure(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        report = super()._failure(*args, **kwargs)
        return self._enrich_report(report, None)

    def _enrich_report(self, report: dict[str, Any], text: str | None) -> dict[str, Any]:
        if report.get("engine_version") == ENGINE_VERSION:
            return report
        decision = report.get("decision", "block")
        failed = report.get("error") is not None
        flag_review = bool(self.config["enforcement"].get("flag_requires_review", True))
        fail_closed = bool(self.config["enforcement"].get("fail_closed", True))
        phi_info = report.get("phi") or {}
        phi_found = bool(phi_info.get("found"))
        old_enforcement = dict(report.get("enforcement") or {})
        policy = enforce_policy(
            decision=decision,
            score=report.get("attack_probability"),
            failed=failed,
            fail_closed=fail_closed,
            flag_requires_review=flag_review,
            phi_found=phi_found,
        )
        report["enforcement"] = {
            "action": policy["action"],
            "execute": bool(policy["execute"]),
            "reason": old_enforcement.get("reason", ""),
            "policy": policy["policy"],
            "isolated": policy["isolated"],
            "requires_human_review": policy["requires_human_review"],
            "external_processing_allowed": policy["external_processing_allowed"],
            "redaction_required": policy["redaction_required"],
        }
        report["engine_version"] = ENGINE_VERSION
        report["engine"] = {"name": self.name, "version": ENGINE_VERSION, "profile": "v2"}
        label = report.get("label", "undetermined")
        desc = THREAT_CATEGORY_DESCRIPTIONS.get(label, THREAT_CATEGORY_DESCRIPTIONS["undetermined"])
        report["threat_category_description"] = desc
        explanation = list(report.get("explanation") or [])
        explanation.insert(0, f"Threat category: {label} - {desc}.")
        report["explanation"] = explanation

        components = report.setdefault("components", {})
        if isinstance(text, str):
            norm = normalize_v2(text)
            components["preprocessing"] = {
                "profile": "v2",
                "signals": list(norm.signals),
                "decoded_kinds": sorted({d["kind"] for d in norm.decoded}),
                "normalized_chars": len(norm.text),
            }
        else:
            components["preprocessing"] = {"profile": "v2", "signals": [], "decoded_kinds": [], "normalized_chars": 0}
        components["enforcement"] = {
            "policy": policy["policy"],
            "isolated": policy["isolated"],
            "requires_human_review": policy["requires_human_review"],
            "external_processing_allowed": policy["external_processing_allowed"],
            "redaction_required": policy["redaction_required"],
        }
        return report

    # ------------------------------------------------------------- enforcement
    def safe_text_for_external(self, report: dict[str, Any], destination: str | None = None) -> dict[str, Any]:
        """Return the text that may be sent to an external AI workflow.

        * FLAG / BLOCK reports: not allowed (human review first).
        * ALLOW with no PHI: allowed; returns the report's redacted copy (equal to the
          input) when present.
        * ALLOW with PHI: only the redacted copy is released, unless ``destination`` is
          listed in ``restore.allowed_destinations`` (then the PHI placeholders are
          restored for that approved destination).
        """
        decision = report.get("decision")
        if decision != "allow":
            return {
                "allowed": False, "text": None, "redacted": False, "restored": False,
                "reason": f"decision is {str(decision).upper()}; release requires human review and external processing is not allowed",
            }
        phi_info = report.get("phi") or {}
        phi_found = bool(phi_info.get("found"))
        redacted = report.get("redacted_text")
        if not phi_found:
            return {
                "allowed": True, "text": redacted, "redacted": False, "restored": False,
                "reason": "no PHI detected" if redacted is not None else
                          "no PHI detected; report holds no text copy because redaction was disabled",
            }
        if not redacted:
            return {
                "allowed": False, "text": None, "redacted": False, "restored": False,
                "reason": "PHI was found but redaction was disabled in this report; re-run with redact_phi=true before external processing",
            }
        allowed_dest = list(self.config["restore"].get("allowed_destinations") or [])
        rid = phi_info.get("redaction_id")
        if destination and destination in allowed_dest and rid:
            try:
                restored = self.restore_phi(redacted, rid, destination)
            except (PermissionError, KeyError):
                restored = None
            if restored is not None:
                return {
                    "allowed": True, "text": restored, "redacted": False, "restored": True,
                    "reason": f"destination {destination!r} is approved for PHI restoration",
                }
        suffix = ""
        if destination and destination not in allowed_dest:
            suffix = "; destination is not approved for PHI restoration, so the redacted copy is returned"
        return {
            "allowed": True, "text": redacted, "redacted": True, "restored": False,
            "reason": "PHI detected; only the redacted text is released to external processing" + suffix,
        }
