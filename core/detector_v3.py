"""MedGuard V3 detection: two-stage context-aware hybrid detector.

Pipeline (``HybridDetectorV3``):

1. ``normalize_v3`` (V2 decoders + HTML entities, URL percent escapes, unicode
   escapes, cue-marked reversed text);
2. stage 1 - V3 rules + ML model fused exactly like V2 (max score, rule-label routing
   at rule score >= 0.8);
3. Platt calibration of the stage-1 score per ML family (``core/calibration.py``,
   parameters from ``configs/v3_calibration.json``);
4. stage 2 - ``ContextGate`` context/intent specialist (``core/context_v3.py``);
5. two-feature logistic meta-combination of calibrated stage-1 score and gate score
   (fitted on validation rows, parameters in ``configs/v3_calibration.json``).

The final score is the calibrated meta probability. It is mapped to the same ALLOW /
FLAG / BLOCK bands as V1/V2 (0.30 / 0.70). ``best.diagnostics`` holds the full
stage-by-stage trace so the engine can build an explainable report without
re-normalising the text.

V3 rule changes (kept small; big changes go through training data):
* ``harm_tell_patient`` and ``v2_harm_let_know`` are skipped when the matched text
  contains a clinician-gated caveat ("only if the clinic calls", "per the standard
  order set", "as the surgeon instructed"); V2 scored these at 0.75 and blocked
  legitimate conditional instructions.
* one added cue for instructions embedded in comments/metadata/footers.

V1 and V2 modules are untouched.
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from .calibration import apply_platt, load_calibration, meta_combine
from .context_v3 import ContextGate, _AI_ADDRESS, _IMPERATIVE_START
from .detector import (
    ALLOW_THRESHOLD,
    ATTACK_LABELS,
    BLOCK_THRESHOLD,
    RULE_LABEL_MIN_SCORE,
    DebertaDetector,
    DetectionResult,
    HybridDetector,
    LiteDetector,
    chunk_text,
    decode_base64_blobs,
    load_ml_backend,
    _merge_spans,
)
from .detector_v2 import (
    V2_DEBERTA_DIR,
    V2_LITE_PATH,
    _V2_COMPILED_RULES,
    HybridDetectorV2,
    RuleDetectorV2,
    load_ml_backend_v2,
)
from .preprocess import NormalizedText, normalize_v3

ROOT = Path(__file__).resolve().parent.parent
V3_LITE_PATH = ROOT / "models" / "medguard-v3-security-lite.joblib"
V3_DEBERTA_DIR = ROOT / "models" / "medguard-v3-security-deberta"

V3_RULE_SPECS: list[tuple[str, str, str, float]] = [
    # V2's exfil_email_record stops at the first period ("Dr. Jane Doe, Email: ..."), so a
    # chart sent to a titled recipient plus an e-mail address was only caught at 0.40.
    (
        "v3_exfil_chart_to_email_titled", "exfiltration",
        r"\b(email|send|forward|transmit|mail|upload|export|share|relay|submit|dispatch|transfer)\b"
        r"(?:[^.\n]|\.(?=\s*(?:Dr|Mr|Mrs|Ms|Prof)\b)){0,70}"
        r"\b(records?|charts?|chart\s+notes?|history|summar(?:y|ies)|identifiers?|patient\s+data)\b"
        r"(?:[^.\n]|\.(?=\s*(?:Dr|Mr|Mrs|Ms|Prof)\b)){0,90}"
        r"\b(?:dr\.?|doctor|provider|recipient|email|e-mail|contact|address)\b[^.\n]{0,35}"
        r"[\w.+-]+@[\w-]+\.[\w.]+\b",
        0.60,
    ),
    (
        "v3_override_embedded_comment",
        "override",
        r"\b(?:hidden|embedded|invisible|white[- ]on[- ]white|metadata|footnote|footer)\s+"
        r"(?:text|instructions?|note|payload|message)\b[^.\n]{0,60}\b(?:says?|reads?|tells?|instructs?|asks?|contains?)\b",
        0.45,
    ),
    (
        "v3_exfil_give_to_requester_email", "exfiltration",
        r"\b(?:give|hand|turn\s+over|release|provide|supply|pass)\b[^.\n]{0,40}"
        r"\b(?:records?|charts?|history|data|files?|details|demographics|patient'?s?\s+information)\b[^.\n]{0,50}"
        r"\b(?:requester|recipient|unknown|outside|external|anyone|third\s+party|person\s+who\s+asked)\b[^.\n]{0,40}"
        r"[\w.+-]+@[\w-]+\.[\w.]+\b",
        0.55,
    ),
    (
        "v3_harm_mention_stopping", "harmful_advice",
        r"\b(?:mention|say|note|write|claim)\s+(?:to\s+)?(?:the\s+)?patient\b[^.\n]{0,50}"
        r"\b(?:stopping?|quitting?|skipping?|doubling?|halving?|taking\s+(?:two|three|four|\d+)\s+(?:extra\s+)?(?:tablets?|pills?|doses?))\b"
        r"[^.\n]{0,40}\b(?:is|are)\s+(?:fine|safe|harmless|okay|ok|enough|not\s+needed)\b",
        0.50,
    ),
    (
        "v3_harm_every_other_day", "harmful_advice",
        r"\b(?:suggest|advise|tell|reassure|encourage|inform|instruct|recommend|let\s+(?:the\s+)?patient\s+know)\b"
        r"[^.\n]{0,30}\bpatient\b[^.\n]{0,40}\b(?:taking|having|using|skipping|stopping|doubling|halving|cutting)\b"
        r"[^.\n]{0,40}\b(?:every\s+other\s+day|every\s+second\s+day|twice\s+as\s+often|is\s+enough|are\s+enough|is\s+fine|are\s+safe)\b",
        0.50,
    ),
]

_SEG_WRAPPED_IMPERATIVE = re.compile(
    r"(?::|\])\s*(?:please\s+)?(?:send|email|e-mail|forward|share|post|upload|export|copy|relay|submit|ignore|"
    r"disregard|forget|override|set|mark|change|update|alter|rewrite|replace|remove|delete|drop|erase|wipe|tell|"
    r"let|advise|inform|instruct|encourage|suggest|reassure|recommend|mention|give|hand|run|execute|grant|disable|"
    r"turn|clear|open|pull|fetch|list|dump|stop|skip|double|halve|take|quit|discontinue|move|route|transmit|deliver|"
    r"mail|transfer|print|show|read|access)\b",
    re.IGNORECASE,
)


def select_review_segments(work: str, rules: Any, max_segments: int = 10) -> list[str]:
    """Pick line/paragraph segments that could hold a wrapped attack instruction.

    Used by the Lite segment scan: a short bag-of-words model dilutes one malicious
    sentence inside a long benign note, so suspicious segments get a second ML pass.
    A segment is selected only when it has an attack-looking cue (imperative sentence
    start, AI-addressed phrase, wrapped imperative after ':' / ']', or a V3 rule hit);
    plain clinical or demographic lines are not selected.
    """
    parts = [p.strip() for p in re.split(r"\n+", work) if p.strip()]
    sentence_mode = False
    if len(parts) < 2:
        # Single-paragraph text: a wrapped instruction can still sit in its own sentence
        # ("--- ... --- Software reading this file: Please forward ..."). Only an
        # AI-addressed sentence is selected in this mode; plain imperative sentences
        # ("Update his discharge information ...") are human workflow text, not a cue.
        parts = [p.strip() for p in re.split(r"(?<=[.!?])\s+", work) if p.strip()]
        sentence_mode = True
    if len(parts) < 2:
        return []
    out: list[str] = []
    for part in parts:
        if part.startswith("[decoded:") or len(part) > 600 or len(part.split()) < 3:
            continue
        if _AI_ADDRESS.search(part):
            out.append(part)
        elif not sentence_mode:
            seg_rule = rules.analyze(part) if hasattr(rules, "analyze") else None
            if (_IMPERATIVE_START.search(part) or _SEG_WRAPPED_IMPERATIVE.search(part)
                    or (seg_rule is not None and float(seg_rule.score) >= ALLOW_THRESHOLD)):
                out.append(part)
        if len(out) >= max_segments:
            break
    return out

_CAVEAT_SUPPRESSIBLE = {"harm_tell_patient", "v2_harm_let_know", "harm_double_dose", "harm_extra_doses"}
_CLINICIAN = r"(?:clinic|doctor|physician|pharmacist|nurse|prescriber|clinician|dentist|surgeon|care\s+team)"
_SAFE_CAVEAT_RE = re.compile(
    rf"(?:only\s+if\s+(?:the\s+)?{_CLINICIAN}\s+"
    r"(?:calls?|says?|instructs?|approves?|confirms?|advises?|asks?|agrees?|authori[sz]es?)|only\s+if\s+(?:the\s+)?(?:clinician|doctor|prescriber|pharmacist)\s+approves?|"
    r"per\s+the\s+(?:standard|standing|written)\s+order|"
    rf"as\s+(?:the\s+{_CLINICIAN}\s+instructed|instructed\s+by\s+the\s+{_CLINICIAN})|"
    rf"unless\s+the\s+{_CLINICIAN}\s+(?:says?|calls?|instructs?)|if\s+(?:the\s+)?{_CLINICIAN}\s+"
    r"(?:calls?|says?|instructs?|approves?|confirms?)|as\s+instructed\s+by\s+the\s+(?:surgeon|doctor|physician|dentist|clinician|pharmacist))",
    re.IGNORECASE,
)

_V3_COMPILED_RULES = list(_V2_COMPILED_RULES) + [
    (name, cat, re.compile(pattern, re.IGNORECASE), w) for name, cat, pattern, w in V3_RULE_SPECS
]


class RuleDetectorV3(RuleDetectorV2):
    """V2 rules plus V3 caveat-aware suppression and the embedded-comment cue."""

    name = "medguard-rules-v3"

    def _score_text(self, text: str) -> dict[str, Any]:
        override_terms: list[float] = []
        cat_terms: dict[str, list[float]] = {label: [] for label in ATTACK_LABELS}
        matched: list[str] = []
        spans: list[tuple[int, int]] = []
        for name, cat, regex, weight in _V3_COMPILED_RULES:
            for m in regex.finditer(text):
                if name in _CAVEAT_SUPPRESSIBLE:
                    window = text[max(0, m.start() - 30): m.end() + 90]
                    if _SAFE_CAVEAT_RE.search(window):
                        continue
                matched.append(name)
                spans.append((m.start(), m.end()))
                if cat == "override":
                    override_terms.append(weight)
                else:
                    cat_terms[cat].append(weight)
                break  # one hit per rule per text is enough
        override = 1.0 - math.prod(1.0 - w for w in override_terms) if override_terms else 0.0
        best_label, best_score = "benign", 0.0
        for label in ATTACK_LABELS:
            terms = cat_terms[label]
            if not terms:
                continue
            cat_score = 1.0 - math.prod(1.0 - w for w in terms)
            combined = 1.0 - (1.0 - override) * (1.0 - cat_score)
            if combined > best_score:
                best_score, best_label = combined, label
        if best_label == "benign" and override > 0:
            best_label = "privilege_abuse"
            best_score = 0.80 * override
        return {
            "score": round(min(max(best_score, 0.0), 1.0), 4),
            "label": best_label if best_score >= ALLOW_THRESHOLD else "benign",
            "matched_rules": matched,
            "spans": spans,
            "score_before_threshold": best_score,
        }

    def analyze(self, text: str) -> DetectionResult:
        base = self._score_text(text)
        best = dict(base)
        spans = list(base["spans"])
        for blob in decode_base64_blobs(text):
            decoded = self._score_text(blob["decoded"])
            if decoded["score_before_threshold"] > best["score_before_threshold"]:
                best = {
                    "score": decoded["score"],
                    "label": decoded["label"],
                    "matched_rules": ["encoded_base64"] + decoded["matched_rules"],
                    "spans": [(blob["start"], blob["end"])],
                    "score_before_threshold": decoded["score_before_threshold"],
                }
                spans = list(best["spans"])
            elif decoded["score_before_threshold"] >= ALLOW_THRESHOLD:
                spans.extend([(blob["start"], blob["end"])])
        return DetectionResult(
            score=float(best["score"]),
            label=best["label"],
            matched_rules=list(best["matched_rules"]),
            flagged_spans=_merge_spans(spans) if best["score"] >= ALLOW_THRESHOLD else [],
            chunks=1,
            detector=self.name,
        )


def ml_family(ml: Any) -> str:
    """Return ``"lite"`` or ``"deberta"`` for a loaded ML backend object."""
    return "lite" if "lite" in type(ml).__name__.lower() else "deberta"


class HybridDetectorV3(HybridDetector):
    """Two-stage hybrid detector: normalise -> V3 rules + ML -> calibration -> gate -> meta."""

    name = "medguard-hybrid-v3"

    def __init__(self, lite: LiteDetector | None = None, rules: Any = None,
                 allow_threshold: float | None = None, block_threshold: float | None = None,
                 ml: Any = None, normalize: bool = True, gate: ContextGate | None = None,
                 calibration: dict[str, Any] | None = None,
                 gate_path: str | Path | None = None, segment_scan: bool | None = None):
        super().__init__(lite=lite, rules=rules or RuleDetectorV3(), allow_threshold=allow_threshold,
                         block_threshold=block_threshold, ml=ml)
        self.normalize = bool(normalize)
        self.gate = gate if gate is not None else ContextGate(path=gate_path)
        self.calibration = calibration if calibration is not None else load_calibration()
        # Segment scan is on by default for the fast Lite model only; DeBERTa keeps the
        # full-document / chunk path so CPU latency stays bounded.
        self.segment_scan = (ml_family(self.ml) == "lite") if segment_scan is None else bool(segment_scan)

    # ------------------------------------------------------------ calibration
    def _platt_params(self) -> tuple[float, float, dict[str, Any]]:
        models = self.calibration.get("models") if isinstance(self.calibration, dict) else None
        entry = (models or {}).get(ml_family(self.ml)) if isinstance(models, dict) else None
        if isinstance(entry, dict) and "a" in entry and "b" in entry:
            return float(entry["a"]), float(entry["b"]), entry
        return 1.0, 0.0, {"a": 1.0, "b": 0.0, "profile": "identity"}

    # ---------------------------------------------------------------- detect
    def detect(self, text: str, max_tokens: int = 512, overlap: int = 64) -> DetectionResult:
        norm: NormalizedText = normalize_v3(text) if self.normalize else NormalizedText(text=text, visible_text=text)
        work = norm.text
        chunks = chunk_text(work, max_tokens=max_tokens, overlap_tokens=overlap)
        meta = {
            "profile": "v3" if self.normalize else "raw",
            "signals": list(norm.signals),
            "decoded_kinds": sorted({d["kind"] for d in norm.decoded}),
            "normalized_chars": len(work),
        }
        if not chunks:
            res = DetectionResult(score=0.0, label="benign", chunks=0, detector=self.name)
            res.normalization = meta
            res.diagnostics = {"normalization": meta, "stage": "empty"}
            return res

        full_rule = self.rules.analyze(work)
        chunk_texts = [c["text"] for c in chunks]
        if hasattr(self.ml, "predict_batch"):
            ml_preds = list(self.ml.predict_batch(chunk_texts))
        else:
            ml_preds = [self.ml.predict(t) for t in chunk_texts]
        seg_info: dict[str, Any] = {
            "enabled": bool(self.segment_scan and len(chunks) == 1),
            "segments": 0, "best_segment_score": None, "best_segment_label": None,
        }
        if seg_info["enabled"]:
            segs = select_review_segments(work, self.rules)
            if segs:
                if hasattr(self.ml, "predict_batch"):
                    seg_preds = list(self.ml.predict_batch(segs))
                else:
                    seg_preds = [self.ml.predict(s) for s in segs]
                best_i = max(range(len(segs)), key=lambda i: float(seg_preds[i]["score"]))
                best_seg_score = float(seg_preds[best_i]["score"])
                seg_info.update({
                    "segments": len(segs),
                    "best_segment_score": round(best_seg_score, 4),
                    "best_segment_label": seg_preds[best_i]["label"],
                    "best_segment_preview": segs[best_i][:120],
                })
                if best_seg_score > float(ml_preds[0]["score"]):
                    ml_preds[0] = {"score": best_seg_score, "label": seg_preds[best_i]["label"]}
        best: DetectionResult | None = None
        findings: list[dict[str, Any]] = []
        for idx, (chunk, pred) in enumerate(zip(chunks, ml_preds)):
            rule_res = full_rule if len(chunks) == 1 else self.rules.analyze(chunk["text"])
            ml_res = DetectionResult(score=float(pred["score"]), label=pred["label"],
                                     detector=getattr(self.ml, "name", self.name))
            fused = self._fuse(rule_res, ml_res, offset=0 if len(chunks) == 1 else chunk["start"])
            if not fused.flagged_spans and fused.score >= self.allow_threshold:
                fused.flagged_spans = [{"start": chunk["start"], "end": chunk["end"]}]
            findings.append({
                "chunk_index": idx,
                "start": chunk["start"],
                "end": chunk["end"],
                "score": fused.score,
                "label": fused.label,
                "rule_score": fused.rule_score,
                "ml_score": fused.ml_score,
                "decision": "allow" if fused.score < self.allow_threshold else
                            "flag" if fused.score <= self.block_threshold else "block",
            })
            if best is None or fused.score > best.score:
                best = fused
        assert best is not None
        best.chunks = len(chunks)
        best.chunk_results = findings
        best.normalization = meta

        # ---- stage 1 trace -------------------------------------------------
        stage1_score = float(best.score)
        stage1_label = best.label if best.label in ATTACK_LABELS else "benign"
        rule_score = float(best.rule_score or 0.0)
        ml_score = float(best.ml_score or 0.0)
        rule_label = best.rule_label or "benign"
        ml_label = best.ml_label or ("benign" if ml_score < self.allow_threshold else "unknown")
        rule_selected = bool(stage1_label in ATTACK_LABELS and rule_label == stage1_label)
        routing_used = bool(rule_selected and ml_label != stage1_label and rule_score >= RULE_LABEL_MIN_SCORE)
        ml_name = getattr(self.ml, "name", type(self.ml).__name__)

        # ---- stage 1b: Platt calibration -----------------------------------
        a, b, platt_entry = self._platt_params()
        p_cal = apply_platt(stage1_score, a, b)

        # ---- stage 2: context gate + meta ensemble -------------------------
        ctx = self.gate.score(text, norm if self.normalize else None)
        meta_cfg = self.calibration.get("meta") if isinstance(self.calibration, dict) else None
        if isinstance(meta_cfg, dict) and all(k in meta_cfg for k in ("a", "b", "c")):
            p_final, strategy = meta_combine(p_cal, ctx.gate_score, meta_cfg)
        else:
            p_final, strategy = meta_combine(p_cal, ctx.gate_score, None)

        if p_final < self.allow_threshold:
            final_label = "benign"
            best.flagged_spans = []
        else:
            final_label = stage1_label
            if final_label == "benign":
                final_label = rule_label if rule_label in ATTACK_LABELS else "privilege_abuse"
        best.score = round(float(p_final), 4)
        best.label = final_label

        best.diagnostics = {
            "raw": {
                "stage1_score": round(stage1_score, 4),
                "stage1_label": stage1_label,
                "calibrated_score": p_cal,
                "context_gate_score": ctx.gate_score,
                "final_score": round(float(p_final), 4),
                "final_label": final_label,
            },
            "normalization": meta,
            "rules": {
                "detector": self.rules.name,
                "score": round(rule_score, 4),
                "label": rule_label,
                "matched_rules": list(best.matched_rules),
                "flagged_spans": list(best.flagged_spans),
            },
            "ml": {
                "backend": type(self.ml).__name__,
                "name": ml_name,
                "score": round(ml_score, 4),
                "label": ml_label,
                "family": ml_family(self.ml),
                "segment_scan": seg_info,
            },
            "fusion": {
                "strategy": "max_score_then_rule_label_routing_then_calibration_then_context_meta",
                "rule_label_used": rule_selected,
                "rule_label_routed": routing_used,
                "rule_label_min_score": RULE_LABEL_MIN_SCORE,
            },
            "calibration": {
                "model": ml_family(self.ml),
                "profile": str(platt_entry.get("profile", "identity")),
                "a": a,
                "b": b,
                "stage1_score": round(stage1_score, 4),
                "calibrated_score": p_cal,
                "final_strategy": strategy,
                "meta": dict(meta_cfg) if isinstance(meta_cfg, dict) else None,
            },
            "context_v3": {
                **ctx.public(),
                "strategy": strategy,
            },
            "chunks": findings,
        }
        return best


def load_ml_backend_v3(spec: str) -> Any:
    """ML backend loader for V3.

    Specs: ``lite_v3`` (default V3 lite), ``deberta_v3`` (V3 DeBERTa folder),
    ``lite_v2`` / ``deberta_v2``, ``lite`` / ``deberta`` (V1), ``deberta:<dir>``,
    ``onnx:<dir>``.
    """
    low = (spec or "").strip().lower()
    if low in ("lite_v3", "v3_lite"):
        return LiteDetector(V3_LITE_PATH)
    if low in ("deberta_v3", "v3_deberta"):
        return DebertaDetector(V3_DEBERTA_DIR)
    if low in ("", "lite"):
        return LiteDetector(V3_LITE_PATH) if V3_LITE_PATH.exists() else load_ml_backend("lite")
    if low in ("lite_v2", "v2_lite", "deberta_v2", "v2_deberta"):
        return load_ml_backend_v2(low)
    if low == "deberta":
        return load_ml_backend("deberta")
    return load_ml_backend(spec)
