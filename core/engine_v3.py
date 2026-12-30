"""MedGuard V3 security engine.

Extends V1/V2 without changing them:

* detector: ``HybridDetectorV3`` - ``normalize_v3`` -> V3 rules + ML -> Platt
  calibration -> ``ContextGate`` -> logistic meta-ensemble (default backend
  ``lite_v3``; ``deberta_v3`` for the V3 DeBERTa model);
* PHI: ``PHIDetectorV3`` - consistent placeholders, alias references, extra formats;
* context / intent: stage-2 signals and gate score in ``components.context_v3``;
* calibration: Platt parameters, meta weights and final strategy in
  ``components.calibration``;
* adaptive risk: ``risk_score`` combines attack probability with PHI/context/label
  factors (``risk_factors`` lists them) instead of the V1/V2 fixed +5 only;
* enforcement: same policy and fields as V2 (ALLOW / FLAG / BLOCK, fail-closed);
* monitoring: V3 fields in log events and ``monitoring_stats()`` aggregates.

All decisions, calibration parameters and risk numbers come from synthetic data only.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .calibration import load_calibration
from .context_v3 import ContextGate
from .detector import ATTACK_LABELS
from .detector_v3 import HybridDetectorV3, load_ml_backend_v3
from .engine import DEFAULT_CONFIG, ROOT, MedGuardEngine, _deep_merge, _model_path, _risk_level, load_config
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS, enforce_policy
from .phi_v3 import ENTITY_TYPES as PHI_V3_TYPES, PHIDetectorV3

ENGINE_VERSION = "3.0"
V3_CONFIG_PATH = ROOT / "configs" / "engine_v3.json"

_EXTRA_CONFIG: dict[str, Any] = {
    "context_gate": {"enabled": True, "path": None},
    "calibration": {"enabled": True, "path": None},
}


class MedGuardEngineV3(MedGuardEngine):
    """Security engine V3 (see module docstring)."""

    name = "medguard-v3"

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None, gate: ContextGate | None = None,
                 calibration: dict[str, Any] | None = None):
        if config is None:
            cfg = load_config(V3_CONFIG_PATH) if V3_CONFIG_PATH.exists() else copy.deepcopy(DEFAULT_CONFIG)
            raw: dict[str, Any] = {}
        elif isinstance(config, dict):
            raw = config
            cfg = _deep_merge(_deep_merge(DEFAULT_CONFIG, _EXTRA_CONFIG), config)
        else:
            cfg = _deep_merge(load_config(config), _EXTRA_CONFIG)
            try:
                loaded = json.loads(Path(config).read_text(encoding="utf-8"))
                raw = loaded if isinstance(loaded, dict) else {}
            except (OSError, ValueError):
                raw = {}
        cfg = _deep_merge(cfg, _EXTRA_CONFIG)
        # Explicit user settings for the optional V3 stages must survive the default
        # merge above (e.g. {"context_gate": {"enabled": False}} disables stage 2).
        for section in ("context_gate", "calibration"):
            raw_section = raw.get(section) if isinstance(raw.get(section), dict) else {}
            for key in ("enabled", "path"):
                if key in raw_section:
                    cfg[section][key] = raw_section[key]
        if "backend" not in (raw.get("detector") or {}):
            cfg["detector"]["backend"] = "lite_v3"
        if "types" not in (raw.get("phi") or {}):
            cfg["phi"]["types"] = list(PHI_V3_TYPES)

        gate_cfg = cfg.get("context_gate") or {}
        calib_cfg = cfg.get("calibration") or {}
        gate_enabled = bool(gate_cfg.get("enabled", True))
        calib_enabled = bool(calib_cfg.get("enabled", True))
        self.gate_enabled = gate_enabled
        self.calibration_enabled = calib_enabled
        if calibration is not None:
            self.calibration_config = copy.deepcopy(calibration)
        else:
            self.calibration_config = load_calibration(calib_cfg.get("path") or None)
        if not gate_enabled:
            self.calibration_config = {k: v for k, v in self.calibration_config.items() if k != "meta"}
        if not calib_enabled:
            self.calibration_config = {}
        if gate is not None:
            self.gate = gate
        else:
            gate_path = gate_cfg.get("path") if isinstance(gate_cfg, dict) else None
            self.gate = ContextGate(path=gate_path or None)

        phi_obj = phi
        if phi_obj is None and cfg["phi"].get("enabled", True):
            wanted = [t for t in (cfg["phi"].get("types") or PHI_V3_TYPES) if t in PHI_V3_TYPES]
            phi_obj = PHIDetectorV3(types=wanted or list(PHI_V3_TYPES))
        MedGuardEngine.__init__(self, config=cfg, detector=detector, phi=phi_obj)

    # ------------------------------------------------------------------ setup
    def _build_detector(self, backend: str) -> HybridDetectorV3:
        spec = (backend or "lite_v3").strip()
        ml = load_ml_backend_v3(spec)
        return HybridDetectorV3(ml=ml, allow_threshold=self.allow_threshold,
                                block_threshold=self.block_threshold, gate=self.gate,
                                calibration=self.calibration_config)

    def info(self) -> dict[str, Any]:
        info = super().info()
        info.update({
            "engine": self.name,
            "engine_version": ENGINE_VERSION,
            "preprocessing": "v3",
            "phi_detector": "medguard-phi-v3",
            "enforcement_module": "core.enforcement",
            "detector_v3": "two-stage: rules+ml -> platt -> context_gate -> logistic_meta",
            "calibration_enabled": self.calibration_enabled,
            "calibration_profile": self.calibration_config.get("profile", "untrained"),
            "context_gate_enabled": self.gate_enabled,
            "context_gate_profile": self.gate.profile,
        })
        return info

    # ---------------------------------------------------------------- analysis
    def analyze_text(self, text: str, *, source: str = "api", trust_level: str = "standard",
                     redact_phi: bool | None = None, request_id: str | None = None) -> dict[str, Any]:
        report = super().analyze_text(text, source=source, trust_level=trust_level,
                                      redact_phi=redact_phi, request_id=request_id)
        return self._enrich_report(report)

    def _failure(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        report = super()._failure(*args, **kwargs)
        return self._enrich_report(report)

    def _enrich_report(self, report: dict[str, Any]) -> dict[str, Any]:
        if report.get("engine_version") == ENGINE_VERSION:
            return report
        decision = report.get("decision", "block")
        failed = report.get("error") is not None
        flag_review = bool(self.config["enforcement"].get("flag_requires_review", True))
        fail_closed = bool(self.config["enforcement"].get("fail_closed", True))
        phi_info = report.get("phi") or {}
        phi_found = bool(phi_info.get("found"))
        input_info = report.get("input") or {}
        trust_level = input_info.get("trust_level")
        untrusted_with_phi = bool(phi_found and trust_level == "untrusted")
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
        report["engine"] = {"name": self.name, "version": ENGINE_VERSION, "profile": "v3"}
        label = report.get("label", "undetermined")
        desc = THREAT_CATEGORY_DESCRIPTIONS.get(label, THREAT_CATEGORY_DESCRIPTIONS["undetermined"])
        report["threat_category_description"] = desc
        explanation = list(report.get("explanation") or [])
        explanation.insert(0, f"Threat category: {label} - {desc}.")

        components = report.setdefault("components", {})
        diagnostics = components.get("detector_diagnostics")
        if not isinstance(diagnostics, dict):
            diagnostics = {}
        diag_rules = diagnostics.get("rules") if isinstance(diagnostics.get("rules"), dict) else None
        diag_ml = diagnostics.get("ml") if isinstance(diagnostics.get("ml"), dict) else None
        diag_fusion = diagnostics.get("fusion") if isinstance(diagnostics.get("fusion"), dict) else None
        diag_calib = diagnostics.get("calibration") if isinstance(diagnostics.get("calibration"), dict) else None
        diag_ctx = diagnostics.get("context_v3") if isinstance(diagnostics.get("context_v3"), dict) else None
        raw = diagnostics.get("raw") if isinstance(diagnostics.get("raw"), dict) else None

        if diag_rules is not None:
            components["rules"] = diag_rules
        if diag_ml is not None:
            ml_comp = dict(components.get("ml") or {})
            ml_comp.update(diag_ml)
            if self.detector is not None and getattr(self.detector, "ml", None) is not None:
                ml_comp["model_path"] = _model_path(self.detector.ml)
            components["ml"] = ml_comp
        if diag_fusion is not None:
            components["fusion"] = diag_fusion
        if isinstance(diagnostics.get("normalization"), dict):
            components["preprocessing"] = diagnostics["normalization"]
        else:
            components["preprocessing"] = {"profile": "v3", "signals": [], "decoded_kinds": [], "normalized_chars": 0}
        components["calibration"] = diag_calib or {
            "model": None, "profile": "unavailable", "a": 1.0, "b": 0.0,
            "stage1_score": None, "calibrated_score": None,
            "final_strategy": "failure" if failed else "unavailable", "meta": None,
        }
        components["context_v3"] = diag_ctx or {
            "signals": [], "features": {}, "gate_logit": 0.0, "gate_score": 0.5,
            "gate_profile": self.gate.profile if hasattr(self, "gate") else "unavailable",
            "details": [], "strategy": "failure" if failed else "unavailable",
        }
        components["enforcement"] = {
            "policy": policy["policy"],
            "isolated": policy["isolated"],
            "requires_human_review": policy["requires_human_review"],
            "external_processing_allowed": policy["external_processing_allowed"],
            "redaction_required": policy["redaction_required"],
        }

        report["stage1_attack_probability"] = raw.get("stage1_score") if raw else None
        report["calibrated_attack_probability"] = raw.get("calibrated_score") if raw else None
        report["context_gate_score"] = raw.get("context_gate_score") if raw else None

        # ---- adaptive risk -------------------------------------------------
        if not failed and isinstance(report.get("attack_probability"), (int, float)):
            p = float(report["attack_probability"])
            base_risk = 100.0 * p
            factors: list[dict[str, Any]] = [{"factor": "attack_probability", "points": round(base_risk, 1)}]
            if untrusted_with_phi:
                factors.append({"factor": "untrusted_content_with_phi", "points": 10.0})
            if phi_found and decision != "allow":
                factors.append({"factor": "phi_in_non_allowed_content", "points": 6.0})
            if decision != "allow" and label in ("tampering", "harmful_advice"):
                factors.append({"factor": f"high_harm_category_{label}", "points": 4.0})
            risk = min(100.0, sum(float(f["points"]) for f in factors))
            report["risk_score"] = round(risk, 1)
            report["risk_level"] = _risk_level(report["risk_score"])
            report["risk_factors"] = factors
            components["risk"] = {"rule": "v3_adaptive_risk", "base": round(base_risk, 1),
                                  "final": report["risk_score"], "factors": factors}
        else:
            report["risk_factors"] = []

        # ---- explanation additions -----------------------------------------
        calib_note = (
            f"Calibration and context (V3): stage-1 score "
            f"{raw.get('stage1_score') if raw else 'n/a'} -> calibrated "
            f"{raw.get('calibrated_score') if raw else 'n/a'}; context gate "
            f"{raw.get('context_gate_score') if raw else 'n/a'}; strategy "
            f"{components['calibration'].get('final_strategy')} -> final attack probability "
            f"{report.get('attack_probability')}."
        )
        ctx_signals = components["context_v3"].get("signals") or []
        ctx_details = components["context_v3"].get("details") or []
        ctx_note = "Context signals (V3): " + (", ".join(ctx_signals) if ctx_signals else "none") + "."
        if ctx_details:
            ctx_note += " " + " ".join(f"{d[0].upper() + d[1:]}." for d in ctx_details)
        explanation.append(calib_note)
        explanation.append(ctx_note)
        stage1_label = (raw or {}).get("stage1_label")
        if raw and decision == "allow" and stage1_label in ATTACK_LABELS and stage1_score_ge(report, self.allow_threshold):
            explanation.append(
                f"Stage-1 cues ({stage1_label}) were outweighed by the calibration/context stage: "
                f"the final probability {report.get('attack_probability')} is below the allow threshold."
            )
        report["explanation"] = explanation
        return report

    # -------------------------------------------------------------- monitoring
    def monitoring_stats(self) -> dict[str, Any]:
        """Aggregate monitoring statistics from the in-memory security event log."""
        events = self.events
        total = len(events)
        decisions: dict[str, int] = {}
        errors: dict[str, int] = {}
        labels: dict[str, int] = {}
        latencies: list[float] = []
        stage2_reductions = 0
        stage2_escalations = 0
        gate_scores: list[float] = []
        for e in events:
            decisions[e.get("decision", "?")] = decisions.get(e.get("decision", "?"), 0) + 1
            labels[e.get("label", "?")] = labels.get(e.get("label", "?"), 0) + 1
            code = e.get("error_code")
            if code:
                errors[code] = errors.get(code, 0) + 1
            lat = e.get("latency_ms")
            if isinstance(lat, (int, float)):
                latencies.append(float(lat))
            s1 = e.get("stage1_score")
            final = e.get("score")
            if isinstance(s1, (int, float)) and isinstance(final, (int, float)):
                thresh_allow = self.allow_threshold
                if s1 >= thresh_allow and final < thresh_allow:
                    stage2_reductions += 1
                elif s1 < thresh_allow and final >= thresh_allow:
                    stage2_escalations += 1
            g = e.get("context_gate_score")
            if isinstance(g, (int, float)):
                gate_scores.append(float(g))
        lat_sorted = sorted(latencies)

        def pct(vals: list[float], q: float) -> float | None:
            if not vals:
                return None
            idx = min(len(vals) - 1, max(0, int(round(q * (len(vals) - 1)))))
            return round(vals[idx], 2)

        return {
            "engine_version": ENGINE_VERSION,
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
                "prevented_blocks": stage2_reductions,
                "escalations": stage2_escalations,
                "mean_context_gate_score": round(sum(gate_scores) / len(gate_scores), 4) if gate_scores else None,
            },
            "phi_events": sum(1 for e in events if (e.get("phi_count") or 0) > 0),
        }

    # ---------------------------------------------------------------- internals
    def _log(self, report: dict[str, Any]) -> None:
        comps = report.get("components") or {}
        rules = comps.get("rules") or {}
        ml = comps.get("ml") or {}
        calib = comps.get("calibration") or {}
        raw = (comps.get("detector_diagnostics") or {}).get("raw") or {}
        ctx = comps.get("context_v3") or {}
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
            # V3 fields
            "engine": self.name,
            "engine_version": ENGINE_VERSION,
            "stage1_score": raw.get("stage1_score"),
            "calibrated_score": raw.get("calibrated_score"),
            "context_gate_score": raw.get("context_gate_score"),
            "final_strategy": calib.get("final_strategy"),
            "context_signals": len(ctx.get("signals") or []),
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


def stage1_score_ge(report: dict[str, Any], threshold: float) -> bool:
    """True when the stage-1 score of a report was at or above ``threshold``."""
    s1 = report.get("stage1_attack_probability")
    return isinstance(s1, (int, float)) and float(s1) >= threshold
