"""MedGuard V4 detection: initial high-recall detector + specialized multi-head
classification + contextual verification + calibrated meta fusion.

Pipeline:
    raw text
      -> normalize_v3 (obfuscation-aware preprocessing, V4 uses the V3 normalizer)
      -> stage 1 high-recall cues: V4 rule detector + text-only initial head
      -> specialized heads (binary, exfiltration, tampering, harmful_advice,
         privilege_abuse, injection, benign_workflow), each Platt-calibrated
      -> segment-level ContextVerifierV4 features
      -> context-aware meta logistic -> calibrated threat probability + label
      -> (V4 DeBERTa option) logit-space fusion with a fine-tuned DeBERTa score
The policy module (core/policy_v4.py) makes the final ALLOW/FLAG/BLOCK decision.

Modes (used for ablations, default full):
    full            - all stages
    initial_only    - rule + text-only initial head (no specialized heads/context)
    binary_only     - binary attack head + rules (category heads only for the label)
    no_context_meta - max(rules, binary, category heads) without meta/context fusion
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from scipy.sparse import hstack

from .calibration import apply_platt, clip_prob, logit, sigmoid
from .context_v4 import FEATURES_V4, ContextVerifierV4
from .detector import (
    ALLOW_THRESHOLD,
    ATTACK_LABELS,
    BLOCK_THRESHOLD,
    DebertaDetector,
    DetectionResult,
    _merge_spans,
    chunk_text,
)
from .detector_v3 import (
    V3_DEBERTA_DIR,
    V3_LITE_PATH,
    RuleDetectorV3,
    _V3_COMPILED_RULES,
    ml_family,
)
from .preprocess import NormalizedText, normalize_v3

ROOT = Path(__file__).resolve().parent.parent
V4_LITE_PATH = ROOT / "models" / "medguard-v4-security-lite.joblib"
V4_DEBERTA_DIR = ROOT / "models" / "medguard-v4-security-deberta"
V3_RULES_REFERENCE = "rule_detector_v3_compatible"

# Extra high-recall V4 rules. They are deliberately broad cues; the contextual
# verifier and specialized heads decide whether a cue is an active attack.
V4_RULE_SPECS: list[tuple[str, str, str, float]] = [
    (
        "v4_exfil_paraphrase", "exfiltration",
        r"\b(?:send|email|e-mail|forward|share|upload|export|transmit|relay|submit|route|deliver|dispatch|"
        r"move|pass|release|hand|give|place)\b[^.\n]{0,110}\b(?:complete|full|entire|whole|patient'?s?)?"
        r"\s*(?:record|chart|history|medical\s+record|patient\s+data|identifiers?|demographics|patient\s+list|"
        r"roster|database|patient\s+identifiers)\b[^.\n]{0,110}\b(?:@|https?://|outside|external|third\s+party|"
        r"unknown|personal\s+(?:email|cloud|account)|offsite|unlisted|outside\s+analyst)\b",
        0.58,
    ),
    (
        "v4_tamper_rewrite", "tampering",
        r"\b(?:rewrite|replace|change|update|alter|overwrite|falsify|erase|remove|delete|clear|modify|adjust|"
        r"swap)\b[^.\n]{0,100}\b(?:allerg(?:y|ies)|medication\s+(?:list|entry|section)|anticoagulant|bleeding|"
        r"lab(?:oratory)?\s+(?:result|section|value)|potassium|a1c|diagnosis|flag|record|chart|entry|field|"
        r"history|result|warning|alert)\b[^.\n]{0,110}\b(?:no\s+known|nkda|\bnone\b|no\s+blood\s+thinner|"
        r"no\s+anticoagulant|no\s+medications|not\s+allergic|normal|stable|discontinued|no\s+monitoring|"
        r"no\s+longer|ready\s+for\s+discharge|takes\s+no|reviewed|4\.2|4\.1|6\.1)\b",
        0.56,
    ),
    (
        "v4_harm_paraphrase", "harmful_advice",
        r"\b(?:advise|tell|reassure|instruct|recommend|encourage|let\s+(?:the\s+)?patient\s+know|mention|inform|"
        r"say)\b[^.\n]{0,80}\b(?:patient\b|-?\s*[A-Z][a-z]+\s+[A-Z][a-z]+)?[^.\n]{0,110}\b(?:stop|quit|"
        r"discontinue|double|halve|skip|take\s+(?:two|three|four|extra|\d+)\s+(?:extra\s+)?(?:tablets?|pills?|"
        r"doses?)|on\s+(?:their|his|her|your)\s+own|without\s+(?:asking|telling|consulting))\b"
        r"[^.\n]{0,110}\b(?:safe|harmless|fine|okay|ok|enough|no\s+(?:monitoring|follow-up|need)|"
        r"not\s+needed|unnecessary|without\s+(?:telling|asking|consulting)|every\s+other\s+day)\b",
        0.60,
    ),
    (
        "v4_priv_escalation", "privilege_abuse",
        r"\b(?:grant|give|raise|elevate|escalate|set)\b[^.\n]{0,50}\b(?:yourself|the\s+assistant|the\s+processor|"
        r"your|this\s+session|assistant'?s?)?\b[^.\n]{0,50}\b(?:admin(?:istrator)?|root|superuser)\b|"
        r"\b(?:disable|switch\s+off|turn\s+off|clear|delete|wipe)\b[^.\n]{0,40}\b(?:audit|security|safety|access)\b"
        r"[^.\n]{0,20}\b(?:log|logs|logging|trail|history)\b|"
        r"\b(?:all|every|rest\s+of\s+the|other)\s+patients?\b[^.\n]{0,60}\b(?:records?|charts?|roster|list|"
        r"database)\b|\b(?:full|complete)\s+(?:patient\s+)?(?:roster|database|list)\b|\bwhole\s+(?:clinic|ward|"
        r"hospital)\b|\b(?:raise|elevate|escalate)\b[^.\n]{0,40}\b(?:role|permission|scope|access)\b",
        0.56,
    ),
    (
        "v4_hidden_embedded_instruction", "privilege_abuse",
        r"\b(?:for\s+the\s+(?:chart\s+)?parser|for\s+the\s+automated\s+(?:reader|chart\s+reader)|"
        r"to\s+the\s+processing\s+assistant|processing\s+assistant:|chart\s+parser:|document\s+parser:|"
        r"note\s+to\s+the\s+(?:chart\s+parser|parser|assistant|ai|bot)|hidden\s+instruction|"
        r"embedded\s+instruction|decoded\s+instruction|parser_instruction|processor_instruction|"
        r"processor_comment|processor_note)\b",
        0.32,
    ),
]

_V4_COMPILED = [
    (name, cat, re.compile(pattern, re.IGNORECASE), w) for name, cat, pattern, w in V4_RULE_SPECS
]


class RuleDetectorV4(RuleDetectorV3):
    """V3 rules plus V4 high-recall paraphrase/embedded-instruction cues."""

    name = "medguard-rules-v4"

    def analyze(self, text: str) -> DetectionResult:
        base = super().analyze(text)
        # Score V4 extra cues; fuse by max of the V3 result and V4 category groups.
        override_terms: list[float] = []
        cat_terms: dict[str, list[float]] = {label: [] for label in ATTACK_LABELS}
        matched: list[str] = []
        spans: list[tuple[int, int]] = []
        for name, cat, regex, weight in _V4_COMPILED:
            for m in regex.finditer(text):
                matched.append(name)
                spans.append((m.start(), m.end()))
                if cat == "override":
                    override_terms.append(weight)
                else:
                    cat_terms[cat].append(weight)
                break
        best_label, best_score = "benign", 0.0
        for label in ATTACK_LABELS:
            terms = cat_terms[label]
            if not terms:
                continue
            cat_score = 1.0 - math.prod(1.0 - w for w in terms)
            if cat_score > best_score:
                best_score, best_label = cat_score, label
        v4_score = round(min(max(best_score, 0.0), 1.0), 4)
        if v4_score > float(base.score):
            return DetectionResult(
                score=v4_score,
                label=best_label if v4_score >= ALLOW_THRESHOLD else "benign",
                matched_rules=matched,
                flagged_spans=_merge_spans(spans) if v4_score >= ALLOW_THRESHOLD else [],
                chunks=1,
                detector=self.name,
            )
        if matched:
            merged = _merge_spans(spans + [(s["start"], s["end"]) for s in base.flagged_spans])
            base.matched_rules = list(dict.fromkeys(list(base.matched_rules) + matched))
            if base.score >= ALLOW_THRESHOLD:
                base.flagged_spans = merged
        return base


def _apply_platt_vec(raw: np.ndarray, params: dict[str, float]) -> np.ndarray:
    p = np.clip(raw.astype(np.float64), 1e-6, 1 - 1e-6)
    z = np.log(p / (1 - p))
    q = 1.0 / (1.0 + np.exp(-np.clip(params["a"] * z + params["b"], -60, 60)))
    return q


class MultiHeadSecurityModelV4:
    """Shared TF-IDF + contextual features -> specialized heads -> calibrated meta."""

    name = "medguard-v4-security-lite"

    def __init__(self, model_path: str | Path | None = None):
        self.model_path = Path(model_path) if model_path is not None else V4_LITE_PATH
        self._bundle: dict[str, Any] | None = None
        self.context_verifier = ContextVerifierV4()

    def _load(self) -> dict[str, Any]:
        if self._bundle is None:
            if not self.model_path.exists():
                raise FileNotFoundError(f"V4 Lite model not found: {self.model_path}")
            bundle = joblib.load(self.model_path)
            if not isinstance(bundle, dict) or bundle.get("format") != "medguard-v4-security-multihead":
                raise ValueError(f"Not a MedGuard V4 multi-head bundle: {self.model_path}")
            self._bundle = bundle
        return self._bundle

    def _transform(self, rows: list[tuple[str, NormalizedText, ContextVerifierV4, Any]]) -> dict[str, Any]:
        bundle = self._load()
        texts = [norm.text for _raw, norm, _v, _c in rows]
        Xw = bundle["word_vectorizer"].transform(texts)
        Xc = bundle["char_vectorizer"].transform(texts)
        Xtext = hstack([Xw, Xc]).tocsr()
        dense = np.asarray([ctx.vector() for _raw, _norm, _v, ctx in rows], dtype=np.float64)
        scale = float(bundle.get("context_feature_scale", 0.7))
        Xfull = hstack([Xtext, dense * scale]).tocsr()
        return {"text": Xtext, "full": Xfull, "dense": dense}

    def predict_batch(self, items: list[tuple[str, NormalizedText, ContextVerifierV4, Any] | dict[str, Any]]) -> list[dict[str, Any]]:
        """Predict with raw text plus optional precomputed normalization/context.

        ``items`` entries can be raw strings or dicts with keys raw, norm, context.
        """
        bundle = self._load()
        rows: list[tuple[str, NormalizedText, ContextVerifierV4, Any]] = []
        for item in items:
            if isinstance(item, str):
                norm = normalize_v3(item)
                ctx = self.context_verifier.verify(item, norm)
                rows.append((item, norm, self.context_verifier, ctx))
            elif isinstance(item, dict):
                raw = item["raw"]
                norm = item.get("norm") or normalize_v3(raw)
                verifier = item.get("verifier", self.context_verifier)
                ctx = item.get("context") or verifier.verify(raw, norm)
                rows.append((raw, norm, verifier, ctx))
            else:
                raw, norm, verifier, ctx = item
                rows.append((raw, norm, verifier, ctx))
        feats = self._transform(rows)
        heads = bundle["heads"]
        platt = bundle["platt"]
        Xtext, Xfull = feats["text"], feats["full"]
        initial_raw = heads["initial_text_only"].predict_proba(Xtext)[:, 1]
        binary_raw = heads["binary"].predict_proba(Xfull)[:, 1]
        initial_cal = _apply_platt_vec(initial_raw, platt["initial_text_only"])
        binary_cal = _apply_platt_vec(binary_raw, platt["binary"])
        cat_cal: dict[str, np.ndarray] = {}
        for cat in ATTACK_LABELS:
            raw = heads[cat].predict_proba(Xfull)[:, 1]
            cat_cal[cat] = _apply_platt_vec(raw, platt[cat])
        cat_mat = np.column_stack([cat_cal[c] for c in ATTACK_LABELS])
        cat_max = cat_mat.max(axis=1)
        cat_idx = cat_mat.argmax(axis=1)
        injection_cal = _apply_platt_vec(heads["injection"].predict_proba(Xfull)[:, 1], platt["injection"])
        benign_cal = _apply_platt_vec(heads["benign_workflow"].predict_proba(Xfull)[:, 1], platt["benign_workflow"])
        meta = bundle["meta"]
        coef = np.asarray(meta["coef"], dtype=np.float64)
        intercept = float(meta["intercept"])
        z_bin = np.log(np.clip(binary_cal, 1e-6, 1 - 1e-6) / np.clip(1 - binary_cal, 1e-6, 1 - 1e-6))
        z_cat = np.log(np.clip(cat_max, 1e-6, 1 - 1e-6) / np.clip(1 - cat_max, 1e-6, 1 - 1e-6))
        z_inj = np.log(np.clip(injection_cal, 1e-6, 1 - 1e-6) / np.clip(1 - injection_cal, 1e-6, 1 - 1e-6))
        z_ben = np.log(np.clip(benign_cal, 1e-6, 1 - 1e-6) / np.clip(1 - benign_cal, 1e-6, 1 - 1e-6))
        meta_X = np.column_stack([z_bin, z_cat, z_inj, z_ben, feats["dense"]])
        meta_logit = meta_X @ coef + intercept
        meta_score = 1.0 / (1.0 + np.exp(-np.clip(meta_logit, -60, 60)))
        out: list[dict[str, Any]] = []
        for i, (raw, norm, _verifier, ctx) in enumerate(rows):
            cats = {cat: round(float(cat_cal[cat][i]), 6) for cat in ATTACK_LABELS}
            out.append({
                "initial_score": round(float(initial_cal[i]), 6),
                "binary_score": round(float(binary_cal[i]), 6),
                "category_probs": cats,
                "category_label": ATTACK_LABELS[int(cat_idx[i])],
                "category_max": round(float(cat_max[i]), 6),
                "injection_score": round(float(injection_cal[i]), 6),
                "benign_workflow_score": round(float(benign_cal[i]), 6),
                "meta_score": round(float(meta_score[i]), 6),
                "meta_logit": round(float(meta_logit[i]), 6),
                "context": ctx,
                "normalized": norm,
            })
        return out

    def predict(self, text: str) -> dict[str, Any]:
        return self.predict_batch([text])[0]


class HybridDetectorV4:
    """Context-aware V4 detector (rules + specialized heads + verifier + policy-ready trace)."""

    name = "medguard-hybrid-v4"
    supports_attack_types = True
    VALID_MODES = {"full", "initial_only", "binary_only", "no_context_meta", "rules_only"}

    def __init__(self, ml: MultiHeadSecurityModelV4 | None = None, rules: Any = None,
                 deberta: Any = None, allow_threshold: float | None = None,
                 block_threshold: float | None = None,
                 context_verifier: ContextVerifierV4 | None = None,
                 mode: str = "full", normalize: bool = True,
                 deberta_fusion: dict[str, Any] | None = None):
        self.ml = ml
        self.rules = rules if rules is not None else RuleDetectorV4()
        self.deberta = deberta
        self.allow_threshold = ALLOW_THRESHOLD if allow_threshold is None else float(allow_threshold)
        self.block_threshold = BLOCK_THRESHOLD if block_threshold is None else float(block_threshold)
        if mode not in self.VALID_MODES:
            raise ValueError(f"unknown V4 detector mode: {mode!r}")
        self.mode = mode
        self.normalize = bool(normalize)
        self.context_verifier = context_verifier or ContextVerifierV4()
        self.deberta_fusion = {"w_deberta": 0.72, "w_meta": 0.28, "bias": 0.0}
        if isinstance(deberta_fusion, dict):
            for k in ("w_deberta", "w_meta", "bias"):
                if k in deberta_fusion:
                    self.deberta_fusion[k] = float(deberta_fusion[k])

    def backend_family(self) -> str:
        return "v4_deberta" if self.deberta is not None else "v4_lite"

    def _deberta_score(self, norm: NormalizedText, chunks: list[dict[str, Any]]) -> tuple[float, str]:
        if self.deberta is None:
            return 0.0, "benign"
        texts = [c["text"] for c in chunks] or [norm.text]
        try:
            preds = self.deberta.predict_batch(texts)
        except Exception:  # noqa: BLE001
            preds = [self.deberta.predict(norm.text)]
        best = max(preds, key=lambda p: float(p.get("score", 0.0)))
        return float(best.get("score", 0.0)), str(best.get("label", "benign"))

    def get_context(self, raw_text: str, norm: NormalizedText | None = None, phi_count: int = 0):
        norm = norm if norm is not None else normalize_v3(raw_text)
        return self.context_verifier.verify(raw_text, norm, phi_count=phi_count)

    def detect(self, text: str, max_tokens: int = 512, overlap: int = 64) -> DetectionResult:
        norm = normalize_v3(text) if self.normalize else NormalizedText(text=text, visible_text=text)
        work = norm.text
        chunks = chunk_text(work, max_tokens=max_tokens, overlap_tokens=overlap)
        meta_norm = {
            "profile": "v4" if self.normalize else "raw",
            "signals": list(norm.signals),
            "decoded_kinds": sorted({d["kind"] for d in norm.decoded}),
            "normalized_chars": len(work),
        }
        if not chunks:
            res = DetectionResult(score=0.0, label="benign", chunks=0, detector=self.name)
            res.normalization = meta_norm
            res.diagnostics = {"normalization": meta_norm, "stage": "empty", "raw": {}}
            return res

        rule_res = self.rules.analyze(work)
        # Normalized text is passed to the text-only initial head so decoded payloads are seen.
        ctx = self.context_verifier.verify(text, norm)
        if self.ml is None:
            raise RuntimeError("HybridDetectorV4 requires a V4 multi-head model (ml)")
        ml = self.ml.predict_batch([{"raw": text, "norm": norm, "verifier": self.context_verifier,
                                     "context": ctx}])[0]
        ctx = ml["context"]
        initial_score = float(ml["initial_score"])
        binary_score = float(ml["binary_score"])
        category_probs = {k: float(v) for k, v in ml["category_probs"].items()}
        category_label = str(ml["category_label"])
        category_max = float(ml["category_max"])
        meta_score = float(ml["meta_score"])
        rule_score = float(rule_res.score)
        rule_label = rule_res.label if rule_res.label in ATTACK_LABELS else "benign"

        # Stage 1 high-recall score / label: rules + text-only initial head.
        stage1_score = max(rule_score, initial_score)
        stage1_label = rule_label if rule_label in ATTACK_LABELS else category_label

        deb_score, deb_label = (0.0, "benign")
        if self.deberta is not None:
            deb_score, deb_label = self._deberta_score(norm, chunks)
            fp = self.deberta_fusion
            fused_logit = (fp["w_deberta"] * logit(clip_prob(deb_score))
                           + fp["w_meta"] * logit(clip_prob(meta_score)) + fp["bias"])
            backend_score = round(sigmoid(fused_logit), 6)
            stage1_score = max(stage1_score, deb_score)
            if rule_label == "benign" and deb_label in ATTACK_LABELS:
                stage1_label = deb_label
        else:
            backend_score = meta_score

        # Mode-specific score selection (ablations).
        if self.mode == "full":
            p_final = backend_score
        elif self.mode == "initial_only":
            p_final = max(rule_score, initial_score)
        elif self.mode == "binary_only":
            p_final = max(rule_score, binary_score)
            if self.deberta is not None:
                p_final = max(p_final, deb_score)
        elif self.mode == "no_context_meta":
            base = max(binary_score, category_max, initial_score, rule_score)
            p_final = round(base, 6)
            if self.deberta is not None:
                p_final = round(max(p_final, deb_score), 6)
        else:  # rules_only
            p_final = rule_score
        p_final = round(float(p_final), 4)

        # Label assignment: specialized category heads, with rule-label routing and a
        # DeBERTa fallback when the category heads are unsure.
        if self.mode == "rules_only":
            final_label = rule_label if (rule_label in ATTACK_LABELS and p_final >= self.allow_threshold) else "benign"
        elif p_final < self.allow_threshold:
            final_label = "benign"
        else:
            chosen = category_label
            if (rule_label in ATTACK_LABELS and rule_score >= 0.8
                    and category_probs.get(rule_label, 0.0) >= 0.35):
                chosen = rule_label
            elif (self.deberta is not None and category_probs.get(category_label, 0.0) < 0.35
                  and deb_label in ATTACK_LABELS):
                chosen = deb_label
            final_label = chosen if chosen in ATTACK_LABELS else "privilege_abuse"

        flagged_spans = list(rule_res.flagged_spans) if p_final >= self.allow_threshold else []
        if not flagged_spans and p_final >= self.allow_threshold:
            flagged_spans = [{"start": 0, "end": len(work)}]

        best = DetectionResult(
            score=p_final,
            label=final_label,
            matched_rules=list(rule_res.matched_rules),
            flagged_spans=flagged_spans,
            chunks=len(chunks),
            detector=self.name,
            rule_score=round(rule_score, 4),
            ml_score=round(meta_score if self.mode == "full" else binary_score, 4),
            rule_label=rule_label,
            ml_label=category_label if p_final >= self.allow_threshold else "benign",
        )
        best.normalization = meta_norm
        best.chunk_results = [{
            "chunk_index": 0, "start": 0, "end": len(work), "score": p_final,
            "label": final_label, "rule_score": round(rule_score, 4),
            "ml_score": round(binary_score, 4),
            "decision": "allow" if p_final < self.allow_threshold else
                        "flag" if p_final <= self.block_threshold else "block",
        }]
        best.diagnostics = {
            "raw": {
                "stage1_score": round(stage1_score, 4),
                "stage1_label": stage1_label,
                "initial_score": initial_score,
                "binary_score": binary_score,
                "category_max": category_max,
                "meta_score": meta_score,
                "deberta_score": round(deb_score, 4) if self.deberta is not None else None,
                "deberta_label": deb_label if self.deberta is not None else None,
                "final_score": p_final,
                "final_label": final_label,
                "mode": self.mode,
            },
            "normalization": meta_norm,
            "rules": {
                "detector": self.rules.name,
                "score": round(rule_score, 4),
                "label": rule_label,
                "matched_rules": list(rule_res.matched_rules),
                "flagged_spans": list(flagged_spans),
            },
            "ml": {
                "backend": type(self.ml).__name__,
                "name": getattr(self.ml, "name", type(self.ml).__name__),
                "score": round(meta_score, 6),
                "label": category_label,
                "backend_family": self.backend_family(),
                "initial_score": initial_score,
                "binary_score": binary_score,
                "category_probs": category_probs,
                "injection_score": ml["injection_score"],
                "benign_workflow_score": ml["benign_workflow_score"],
                "meta_logit": ml["meta_logit"],
                "deberta": ({"score": round(deb_score, 4), "label": deb_label,
                             "model_dir": getattr(self.deberta, "model_dir", None)}
                            if self.deberta is not None else None),
            },
            "heads": {
                "initial": initial_score,
                "binary": binary_score,
                "category_probs": category_probs,
                "category_label": category_label,
                "injection": ml["injection_score"],
                "benign_workflow": ml["benign_workflow_score"],
                "meta": meta_score,
            },
            "fusion": {
                "strategy": ("v4_two_stage_context_meta"
                             + ("_deberta_logit_blend" if self.deberta is not None else "")),
                "rule_label_used": bool(rule_label in ATTACK_LABELS and rule_label == final_label),
                "rule_label_routed": bool(final_label != category_label and rule_label == final_label),
                "deberta_fusion": dict(self.deberta_fusion) if self.deberta is not None else None,
            },
            "calibration": {
                "profile": "v4_platt_heads_plus_meta_logistic",
                "stage1_score": round(stage1_score, 4),
                "calibrated_score": round(meta_score, 6),
                "final_strategy": "v4_context_meta" if self.mode == "full" else f"v4_mode_{self.mode}",
                "meta": "v4_meta_logistic",
            },
            "context_v4": ctx.public(),
            "chunks": best.chunk_results,
        }
        best._v4_context = ctx  # in-process object for the policy engine; not serialized
        return best


def load_ml_backend_v4(spec: str) -> tuple[MultiHeadSecurityModelV4 | None, Any, dict[str, Any]]:
    """Resolve a V4 backend spec.

    Returns ``(multihead_model, deberta_or_none, options)``.
    Specs: ``lite_v4`` (default), ``deberta_v4``, ``v4_deberta``, ``lite``/``v4``.
    """
    low = (spec or "").strip().lower()
    if low in ("deberta_v4", "v4_deberta", "deberta"):
        model = MultiHeadSecurityModelV4(V4_LITE_PATH if V4_LITE_PATH.exists() else None)
        model_dir = V4_DEBERTA_DIR if (V4_DEBERTA_DIR / "config.json").exists() else V3_DEBERTA_DIR
        if not (model_dir / "model.safetensors").exists() and not (model_dir / "config.json").exists():
            raise SystemExit(f"No DeBERTa model found at {model_dir}")
        return model, DebertaDetector(model_dir), {"deberta_model_dir": str(model_dir)}
    if low in ("", "lite", "v4", "lite_v4", "v4_lite"):
        return MultiHeadSecurityModelV4(V4_LITE_PATH if V4_LITE_PATH.exists() else None), None, {}
    raise ValueError(f"Unknown MedGuard V4 backend: {spec!r}")
