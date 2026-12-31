"""MedGuard V4.1 engine: V4 detection plus conservative quote-trust policy.

V4.1 is an opt-in validation profile. It reuses the V4 Lite/DeBERTa detectors and
subclasses the V4 PHI detector (adding inline labeled and narrative unlabeled names).
It adds:

* ``ContextVerifierV41``: every quoted attack instruction is held for human review
  (FLAG, never execute) instead of being allowed through a quoted-benign override.
  Documents that tell the reader/AI to follow a quotation are promoted to active
  evidence and can be blocked. An expanded V4.1 cue scanner covers privilege/tool
  abuse, paraphrased exfiltration, tampering, harmful advice, simple obfuscation and
  legitimate conditional clinical instructions.
* Quote-trust fields in the policy report (``quote_trust``, ``quote_trust_reasons``,
  ``quoted_review``) and strict requested-action permission enforcement.
* Optional label alignment: when the final decision is not ALLOW and the verified
  context cues name an attack category that contradicts the statistical detector
  label, the report label is aligned to the cue category (flagged with
  ``label_refined_by_context``).
* ``core.agent_security_v41`` for simulated AI-agent permission enforcement.

V1 remains the default engine. This is a research prototype tested on synthetic data.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .context_v41 import ContextVerifierV41
from .detector import ATTACK_LABELS
from .engine_v4 import MedGuardEngineV4
from .enforcement import THREAT_CATEGORY_DESCRIPTIONS
from .phi_v41 import PHIDetectorV41

_LABEL_PRIORITY = ("exfiltration", "privilege_abuse", "tampering", "harmful_advice")


class MedGuardEngineV41(MedGuardEngineV4):
    """MedGuard V4.1 engine (V4 detection + quote-trust review policy)."""

    name = "medguard-v4.1"
    engine_version = "4.1"
    engine_profile = "v4.1"
    policy_name = "v4.1_quote_trust_policy"
    phi_detector_class = PHIDetectorV41
    context_failure_fail_closed = True

    def __init__(self, config: dict | str | Path | None = None, detector: Any = None,
                 phi: Any = None, context_verifier: ContextVerifierV41 | None = None):
        super().__init__(config=config, detector=detector, phi=phi,
                         context_verifier=context_verifier or ContextVerifierV41())

    def info(self) -> dict[str, Any]:
        info = super().info()
        info["detector_v4"] = (
            "rules+initial head -> specialized multi-head -> ContextVerifierV41 "
            "-> meta logistic (+ DeBERTa fusion)"
        )
        return info

    def analyze_text(self, text: str, **kwargs: Any) -> dict[str, Any]:
        report = super().analyze_text(text, **kwargs)
        try:
            self._align_label_with_context(report)
        except Exception:  # noqa: BLE001 - label alignment must never change a decision
            pass
        return report

    @staticmethod
    def _align_label_with_context(report: dict[str, Any]) -> None:
        if not isinstance(report, dict) or report.get("decision") == "allow":
            return
        cv = report.get("context_verification") or {}
        trust = cv.get("quote_trust")
        if trust == "active":
            cues = list(cv.get("attack_cues") or [])
        elif trust == "review":
            cues = list(cv.get("quoted_attack_cues") or [])
        else:
            cues = list(cv.get("attack_cues") or [])
        cue_labels = {c for c in cues if c in ATTACK_LABELS}
        if not cue_labels:
            return
        current = report.get("label")
        if current in cue_labels:
            return
        hint = next((c for c in _LABEL_PRIORITY if c in cue_labels), None)
        if hint is None:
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
                1, "V4.1 context cue alignment replaced the statistical detector label "
                   f"({current}) with the verified {trust or 'active'} attack cue category ({hint})."
            )
