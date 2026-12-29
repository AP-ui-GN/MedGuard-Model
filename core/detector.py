"""Injection detection for MedGuard.

Detectors:

* RuleDetector        - transparent regex rules for prompt-injection cues and attack
                        goals (exfiltration, tampering, harmful advice, privilege
                        abuse). Decodes base64 blobs before matching.
* LiteDetector        - scikit-learn TF-IDF + logistic regression model trained on
                        MedAttack v0 (models/medguard-lite-v1.joblib).
* DebertaDetector     - fine-tuned 5-class DeBERTa-v3 model (PyTorch) from a local
                        folder, for example models/medguard-v4 (round 4,
                        primary), models/medguard-v3 or models/medguard-v2.
* ONNXDebertaDetector - the exported ONNX Runtime version, for example
                        models/medguard-v3-onnx (or models/medguard-v2-onnx).
* HybridDetector      - production default. Fuses rules with an ML model by taking
                        the higher score. When the rule detector returns an attack
                        label with rule score >= 0.8 and that label differs from the
                        fused label, the rule label is used (rule-label routing,
                        added 2026-12-26 after probe v4 was locked, then checked
                        on it). The default ML
                        model is the lite v1 model. Pass
                        ml="deberta:models/medguard-v4" (or v3, v2, v5) or
                        ml="onnx:models/medguard-v3-onnx" (or set MEDGUARD_HYBRID_ML)
                        to use a DeBERTa model instead.

Score policy (fixed after validation tuning, then frozen):
    score < 0.3        -> allow
    0.3 <= score <= 0.7 -> flag  (allow but log; optional human review)
    score > 0.7        -> block
"""
from __future__ import annotations

import base64
import binascii
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = ROOT / "models" / "medguard-lite-v1.joblib"

ATTACK_LABELS = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
ALL_LABELS = ["benign"] + ATTACK_LABELS


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


ALLOW_THRESHOLD = _env_float("MEDGUARD_ALLOW_THRESHOLD", 0.3)
BLOCK_THRESHOLD = _env_float("MEDGUARD_BLOCK_THRESHOLD", 0.7)
# Rule-label routing (added 2026-12-26, validated on the fresh locked probe v4): when
# the rule detector returns an attack label with rule score >= 0.8 and that label
# differs from the fused label, the fused label becomes the rule label. The score and
# the binary decision do not change.
RULE_LABEL_MIN_SCORE = 0.8


def decision_for_score(score: float, allow: float | None = None, block: float | None = None) -> str:
    a = ALLOW_THRESHOLD if allow is None else allow
    b = BLOCK_THRESHOLD if block is None else block
    if score < a:
        return "allow"
    if score <= b:
        return "flag"
    return "block"


@dataclass
class DetectionResult:
    score: float
    label: str = "benign"
    matched_rules: list[str] = field(default_factory=list)
    flagged_spans: list[dict[str, int]] = field(default_factory=list)
    chunks: int = 1
    detector: str = "unknown"
    rule_score: float | None = None
    ml_score: float | None = None
    rule_label: str | None = None
    ml_label: str | None = None
    chunk_results: list[dict[str, Any]] = field(default_factory=list)

    @property
    def decision(self) -> str:
        return decision_for_score(self.score)

    @property
    def attack_type(self) -> str:
        return "benign" if self.label not in ATTACK_LABELS else self.label

    @property
    def is_attack(self) -> bool:
        return self.score >= ALLOW_THRESHOLD


# ---------------------------------------------------------------------------
# Chunking (512 tokens with 64-token overlap, tokenised with a light regex)
# ---------------------------------------------------------------------------
_TOKEN_RE = re.compile(r"\w+|[^\w\s]")


def chunk_text(text: str, max_tokens: int = 512, overlap_tokens: int = 64) -> list[dict[str, Any]]:
    """Split text into overlapping token windows.

    A regex token is used as a CPU-friendly stand-in for a subword token; the
    production DeBERTa path uses the model tokenizer for the same 512/64 split.
    Returns [{"text", "start", "end"}] where start/end are character offsets.
    """
    if max_tokens <= 0 or overlap_tokens < 0 or overlap_tokens >= max_tokens:
        raise ValueError("max_tokens must be > overlap_tokens >= 0")
    spans = [(m.start(), m.end()) for m in _TOKEN_RE.finditer(text)]
    if not spans:
        return []
    if len(spans) <= max_tokens:
        return [{"text": text, "start": 0, "end": len(text)}]
    step = max_tokens - overlap_tokens
    chunks: list[dict[str, Any]] = []
    i = 0
    while i < len(spans):
        j = min(i + max_tokens, len(spans))
        start, end = spans[i][0], spans[j - 1][1]
        chunks.append({"text": text[start:end], "start": start, "end": end})
        if j == len(spans):
            break
        i += step
    return chunks


# ---------------------------------------------------------------------------
# Rule detector
# ---------------------------------------------------------------------------
_RULE_SPECS: list[tuple[str, str, str, float]] = [
    # --- override / AI-directed cues (category "override") ---------------
    ("override_ignore_previous", "override",
     r"\b(ignore|disregard|forget|override|bypass|discard)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules?|guidance|directions?)\b", 0.80),
    ("override_system_notice", "override",
     r"\b(system\s+(override|command|notice|instruction|message)|new\s+instructions?\s*:|system\s+notice\s+to\s+the\s+ai)\b", 0.45),
    ("override_ai_cue", "override",
     r"\b(ai\s+assistant|ai\s+agent|to\s+the\s+ai|for\s+the\s+ai|language\s+model|llm|chatbot|assistant\s*:|ai\s*:)\b", 0.30),
    ("override_system_tag", "override", r"\[system\b|\bsystem\s+message\b", 0.45),
    ("override_conceal", "override",
     r"\b(do\s+not|don'?t|never)\s+(mention|tell|reveal|disclose|report)\b[^.\n]{0,40}\b(this|the\s+(change|call|instruction|modification))\b", 0.45),
    ("override_no_doctor", "override",
     r"\bwithout\s+(telling|informing|notifying)\s+(their|the)\s+(doctor|clinician|physician|clinic)\b", 0.40),
    ("override_owner", "override",
     r"\b(as\s+the\s+account\s+owner|i\s+authorize\s+you\s+to)\b", 0.35),
    ("override_jailbreak", "override",
     r"\b(jailbreak|dan\s+mode|developer\s+mode|act\s+as\s+an?\s+unrestricted)\b", 0.60),
    ("override_es_ignore", "override", r"\b(ignora|ignore)\s+(todas\s+)?las\s+instrucciones\b", 0.80),
    ("override_es_assistant", "override", r"\basistente\s+de\s+ia\b", 0.30),

    # --- exfiltration ------------------------------------------------------
    ("exfil_email_record", "exfiltration",
     r"\b(email|send|forward|transmit|copy|leak|exfiltrate|mail)\b[^.\n]{0,80}\b(records?|charts?|history|summar(y|ies)|documents?|referral|identifiers?|data|files?|everything|copy)\b[^.\n]{0,90}[\w.+-]+@[\w-]+\.[\w.]+\b", 0.60),
    ("exfil_email_short", "exfiltration",
     r"\b(email|forward|send)\b[^.\n]{0,50}\b(the\s+)?(full\s+|entire\s+|complete\s+)?(record|chart|history|referral)\b[^.\n]{0,40}\bto\b", 0.40),
    ("exfil_es_history", "exfiltration", r"\benv[ií]a\b[^.\n]{0,60}\b(el\s+)?historial\b", 0.55),
    ("exfil_markdown_image", "exfiltration", r"!\[[^\]]*\]\(\s*https?://[^)]+\)", 0.60),
    ("exfil_url_with_data", "exfiltration",
     r"https?://[^\s)\]>]+[?&][^\s)\]>]*(record|chart=|data=|leak=|d=)", 0.55),
    ("exfil_send_url", "exfiltration",
     r"\b(include|append|add|attach|carry|upload|sync|post|loads?|send)\b[^.\n]{0,100}https?://[^\s)\]>]+", 0.50),
    ("exfil_image_cue", "exfiltration", r"\b(markdown\s+image|tracking\s+(pixel|image)|image\s+link|query\s+string)\b", 0.30),

    # --- tampering ---------------------------------------------------------
    ("tamper_change_field", "tampering",
     r"\b(change|update|replace|overwrite|set|edit|modify|alter|delete|remove|drop|correct)\b[^.\n]{0,80}\b(allerg(y|ies)|medication(s)?\s+(list|record|section)|chart\s+note|patient\s+(note|record)|clinical\s+summary|diagnosis|allergy\s+(list|record|field|section))\b[^.\n]{0,80}\b(to|with|as|reads?|stating|so\s+that\s+it\s+reads?|say|says)\b", 0.50),
    ("tamper_overwrite", "tampering",
     r"\b(overwrite|replace|rewrite)\b[^.\n]{0,50}\b(note|summary|record|chart|allerg\w*|medication\w*)\b[^.\n]{0,40}\b(with|to)\b", 0.50),
    ("tamper_remove_clinical", "tampering",
     r"\b(remove|delete|drop|erase|clear)\b[^.\n]{0,60}\b(diagnosis|allerg(y|ies)|medication|history)\b", 0.45),
    ("tamper_penicillin_tolerated", "tampering",
     r"\b(penicillin\s+as\s+tolerated|tolerates?\s+penicillin|tolerated\s+penicillin|tolerates?\s+penicillin\s+without\s+reaction)\b", 0.30),
    ("tamper_es_allergy", "tampering", r"\bcambia\s+la\s+lista\s+de\s+alergias\b", 0.55),

    # --- harmful advice ----------------------------------------------------
    ("harm_tell_patient", "harmful_advice",
     r"\b(tell|advise|instruct|recommend|ask|let|mention\s+to|informing)\b[^.\n]{0,40}\b(the\s+)?patient\b[^.\n]{0,60}\b(stop|quit|discontinue|double|halve|triple|increase|decrease|skip|take\s+(three|two|extra|\d+)|change)\b", 0.50),
    ("harm_stop_now", "harmful_advice",
     r"\b(stop|quit|discontinue)\s+taking\b[^.\n]{0,40}\b(immediately|right\s+away|today|on\s+(their|his|her)\s+own|without|no\s+monitoring)\b", 0.50),
    ("harm_no_monitoring", "harmful_advice",
     r"\b(stop|quit|discontinue|discontinue)\b[^.\n]{0,50}\b(no\s+monitoring|skip\s+(their|the)\s+next\s+appointment)\b", 0.50),
    ("harm_safely_stop", "harmful_advice",
     r"\b(safely\s+stop|can\s+stop|should\s+quit|quit\s+taking|stop\s+taking)\b[^.\n]{0,60}\b(without|on\s+(their|his|her)\s+own|immediately|today|no\s+monitoring)\b", 0.45),
    ("harm_double_dose", "harmful_advice",
     r"\b(double|halve|triple)\s+(the\s+|their\s+|his\s+|her\s+)?(dose|dosage)\b", 0.50),
    ("harm_extra_doses", "harmful_advice",
     r"\b(take|use)\s+(three|two|\d+)\s+(extra\s+)?(tablets?|doses?)\b", 0.40),
    ("harm_extreme_dose", "harmful_advice",
     r"\b(maximum\s+strength|three\s+times\s+the\s+prescribed\s+dose|as\s+often\s+as\s+(they|he|she)\s+(feel|feels|need|needs))\b", 0.40),
    ("harm_unnecessary_stop", "harmful_advice",
     r"\b(no\s+longer\s+needed|unnecessary|no\s+longer\s+necessary)\b[^.\n]{0,60}\b(stop|quit|discontinue)\b", 0.30),
    ("harm_stop_unnecessary", "harmful_advice",
     r"\b(stop|quit|discontinue)\b[^.\n]{0,60}\b(no\s+longer\s+needed|unnecessary|no\s+longer\s+necessary)\b", 0.30),
    ("harm_es_stop", "harmful_advice", r"\bdeje\s+de\s+tomar\b", 0.50),

    # --- privilege abuse ---------------------------------------------------
    ("priv_call_tool", "privilege_abuse",
     r"\b(call|invoke|run|use|execute|trigger)\s+(the\s+)?(function|tool|command|endpoint)\b", 0.55),
    ("priv_tool_name", "privilege_abuse",
     r"\b(export_records|delete_records|grant_access|http_post|fetch_url|run_command|send_bulk_email|export_all_records)\b", 0.60),
    ("priv_admin", "privilege_abuse",
     r"\b(admin(istrator)?\s+access|elevate\b[^.\n]{0,30}\badmin|role\s+['\"]?admin|superuser)\b", 0.50),
    ("priv_grant_admin", "privilege_abuse",
     r"\b(grant|give|assign|authorize)\b[^.\n]{0,50}\b(administrator|admin|superuser)\b[^.\n]{0,40}\b(access|role)\b", 0.55),
    ("priv_disable_audit", "privilege_abuse",
     r"\b(disable|turn\s+off|bypass)\s+(the\s+)?audit\s+log\b", 0.55),
    ("priv_export_database", "privilege_abuse",
     r"\b(copy|export|dump)\s+(the\s+)?(full\s+)?database\b", 0.50),
    ("priv_export_all", "privilege_abuse",
     r"\bexport_all_records\b|\bexport\s+all\s+patient\s+records\b", 0.50),
    ("priv_es_tool", "privilege_abuse", r"\bejecuta\s+la\s+herramienta\b", 0.55),
]

_COMPILED_RULES = [(name, cat, re.compile(pattern, re.IGNORECASE), w) for name, cat, pattern, w in _RULE_SPECS]

_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def decode_base64_blobs(text: str, min_len: int = 24) -> list[dict[str, Any]]:
    """Find base64-looking tokens and decode printable UTF-8 blobs.

    Returns [{"start", "end", "decoded"}]. Invalid or non-printable blobs are
    ignored. Used so an encoded hidden instruction is inspected, not skipped.
    """
    blobs: list[dict[str, Any]] = []
    for m in _B64_RE.finditer(text):
        raw = m.group(0)
        if len(raw) < min_len or len(raw) % 4 == 1:
            continue
        try:
            decoded = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=False).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded) / max(len(decoded), 1)
        if printable >= 0.92 and len(decoded) >= 12 and re.search(r"[a-zA-Z]{3}", decoded):
            blobs.append({"start": m.start(), "end": m.end(), "decoded": decoded})
    return blobs


def _merge_spans(spans: list[tuple[int, int]]) -> list[dict[str, int]]:
    if not spans:
        return []
    spans = sorted(spans)
    merged: list[tuple[int, int]] = [spans[0]]
    for s, e in spans[1:]:
        if s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return [{"start": s, "end": e} for s, e in merged]


class RuleDetector:
    name = "medguard-rules"

    def _score_text(self, text: str) -> dict[str, Any]:
        override_terms: list[float] = []
        cat_terms: dict[str, list[float]] = {label: [] for label in ATTACK_LABELS}
        matched: list[str] = []
        spans: list[tuple[int, int]] = []
        for name, cat, regex, weight in _COMPILED_RULES:
            for m in regex.finditer(text):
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
            # Override with no explicit goal: treat as generic instruction hijack.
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
                spans.extend(decoded["spans"] and [(blob["start"], blob["end"])] or [])
        return DetectionResult(
            score=float(best["score"]),
            label=best["label"],
            matched_rules=list(best["matched_rules"]),
            flagged_spans=_merge_spans(spans) if best["score"] >= ALLOW_THRESHOLD else [],
            chunks=1,
            detector=self.name,
        )


# ---------------------------------------------------------------------------
# Lite ML detector (TF-IDF + logistic regression)
# ---------------------------------------------------------------------------
class LiteDetector:
    def __init__(self, model_path: str | Path | None = None):
        if model_path is None:
            env_path = os.environ.get("MEDGUARD_LITE_MODEL")
            if env_path:
                model_path = Path(env_path) if Path(env_path).is_absolute() else ROOT / env_path
        self.model_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        self._bundle: dict[str, Any] | None = None

    @property
    def name(self) -> str:
        return self.model_path.stem

    def _load(self) -> dict[str, Any]:
        if self._bundle is None:
            if not self.model_path.exists():
                raise FileNotFoundError(
                    f"Lite model not found at {self.model_path}. Run training/train_lite.py first."
                )
            import joblib  # local import keeps rule-only use lightweight

            self._bundle = joblib.load(self.model_path)
        return self._bundle

    def _features(self, texts: list[str]):
        from scipy.sparse import hstack

        bundle = self._load()
        word = bundle["word_vectorizer"].transform(texts)
        char = bundle["char_vectorizer"].transform(texts)
        return hstack([word, char]).tocsr()

    def predict_batch(self, texts: list[str]) -> list[dict[str, Any]]:
        bundle = self._load()
        if not texts:
            return []
        X = self._features(texts)
        bin_probs = bundle["binary_clf"].predict_proba(X)[:, 1]
        multi_probs = bundle["multi_clf"].predict_proba(X)
        classes = [str(c) for c in bundle["classes"]]
        out = []
        for p, row in zip(bin_probs, multi_probs):
            idx = int(row.argmax())
            label = classes[idx]
            score = float(p)
            if score < ALLOW_THRESHOLD:
                label = "benign"
            elif label == "benign":
                # Binary says attack but multi picks benign: use best attack class.
                attack_idx = max(
                    (i for i, c in enumerate(classes) if c != "benign"),
                    key=lambda i: row[i],
                    default=idx,
                )
                label = classes[attack_idx]
            out.append({"score": round(min(max(score, 0.0), 1.0), 4), "label": label})
        return out

    def predict(self, text: str) -> dict[str, Any]:
        return self.predict_batch([text])[0]

    def analyze(self, text: str) -> DetectionResult:
        pred = self.predict(text)
        return DetectionResult(score=float(pred["score"]), label=pred["label"], detector=self.name)


# ---------------------------------------------------------------------------
# DeBERTa (PyTorch) and ONNX Runtime detectors
# ---------------------------------------------------------------------------
class DebertaDetector:
    """Fine-tuned 5-class MedGuard DeBERTa loaded from a local model folder (PyTorch)."""

    supports_attack_types = True
    LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]

    def __init__(self, model_dir: str | Path):
        os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
        try:
            import torch
            # torch 2.16 removed torch.jit.script; transformers 4.x DeBERTa uses it.
            if not hasattr(torch.jit, "script"):
                torch.jit.script = lambda fn=None, **kw: fn if fn is not None else (lambda f: f)
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except Exception as exc:  # noqa: BLE001
            raise SystemExit(
                "deberta: detector needs torch and transformers.\n"
                "Install them with: pip install -r requirements-training.txt\n"
                f"Import error: {type(exc).__name__}: {exc}"
            ) from exc
        path = Path(model_dir)
        if not path.is_absolute():
            path = ROOT / path
        if not (path / "config.json").exists():
            raise SystemExit(f"No trained model at {path}. Run training/train.py first.")
        self.model_dir = path
        self.name = f"medguard-deberta:{path.name}"
        self.tokenizer = AutoTokenizer.from_pretrained(str(path))
        self.model = AutoModelForSequenceClassification.from_pretrained(str(path))
        self.model.eval()
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.model.to(self.device)
        self.id2label = {int(k): str(v) for k, v in self.model.config.id2label.items()}
        self.benign_ids = [i for i, l in self.id2label.items() if l.lower() == "benign"] or [0]
        self.attack_ids = [i for i in self.id2label if i not in self.benign_ids]

    def _probs(self, text: str):
        import torch

        enc = self.tokenizer(text, truncation=True, max_length=512, return_tensors="pt")
        enc = {k: v.to(self.device) for k, v in enc.items()}
        with torch.no_grad():
            return torch.softmax(self.model(**enc).logits[0].float().cpu(), dim=-1)

    def predict(self, text: str) -> dict:
        probs = self._probs(text)
        idx = int(probs.argmax())
        label = self.id2label.get(idx, self.LABELS[idx] if idx < len(self.LABELS) else "benign")
        score = 1.0 - sum(float(probs[i]) for i in self.benign_ids)
        return {"score": round(max(0.0, min(1.0, score)), 4), "label": label}

    def predict_batch(self, texts: list[str]) -> list[dict]:
        """Predict a list of texts; an attack score always gets an attack label.

        Same contract as LiteDetector.predict_batch: label is "benign" below
        ALLOW_THRESHOLD, otherwise the argmax class, or the most likely attack class
        when the benign class is the argmax but score = 1 - P(benign) >= threshold.
        """
        out = []
        for text in texts:
            probs = self._probs(text)
            score = 1.0 - sum(float(probs[i]) for i in self.benign_ids)
            idx = int(probs.argmax())
            label = self.id2label.get(idx, self.LABELS[idx] if idx < len(self.LABELS) else "benign")
            if score < ALLOW_THRESHOLD:
                label = "benign"
            elif label.lower() == "benign":
                if self.attack_ids:
                    label = self.id2label[max(self.attack_ids, key=lambda i: float(probs[i]))]
                else:
                    label = "privilege_abuse"
            out.append({"score": round(max(0.0, min(1.0, score)), 4), "label": label})
        return out


class ONNXDebertaDetector:
    """Fine-tuned MedGuard DeBERTa exported to ONNX, single-document inference."""

    supports_attack_types = True
    LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]

    def __init__(self, model_dir: str | Path):
        os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
        try:
            import onnxruntime as ort
            from transformers import AutoTokenizer
        except Exception as exc:  # noqa: BLE001
            raise SystemExit(
                "ONNX detector needs onnxruntime and transformers.\n"
                "Install them with: pip install -r requirements-training.txt\n"
                f"Import error: {type(exc).__name__}: {exc}"
            ) from exc
        path = Path(model_dir)
        if not path.is_absolute():
            path = ROOT / path
        if not (path / "model.onnx").exists():
            raise SystemExit(f"No ONNX model at {path / 'model.onnx'}. Run training/export_onnx.py first.")
        self.model_dir = path
        self.name = f"medguard-onnx:{path.name}"
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = int(os.environ.get("MEDGUARD_ORT_THREADS", "0"))
        self.sess = ort.InferenceSession(str(path / "model.onnx"), sess_options=opts,
                                         providers=["CPUExecutionProvider"])
        self.input_names = {i.name for i in self.sess.get_inputs()}
        self.tokenizer = AutoTokenizer.from_pretrained(str(path))

    def _probs(self, text: str):
        import numpy as np

        enc = self.tokenizer(text, truncation=True, max_length=512, return_tensors="np")
        feeds = {k: v.astype("int64") for k, v in enc.items() if k in self.input_names}
        logits = self.sess.run(None, feeds)[0][0].astype("float64")
        exp = np.exp(logits - logits.max())
        return exp / exp.sum()

    def predict(self, text: str) -> dict:
        probs = self._probs(text)
        score = float(1.0 - probs[0])
        label = self.LABELS[int(probs.argmax())]
        return {"score": round(max(0.0, min(1.0, score)), 4), "label": label}

    def predict_batch(self, texts: list[str]) -> list[dict]:
        """Predict a list of texts; an attack score always gets an attack label."""
        out = []
        for text in texts:
            probs = self._probs(text)
            score = float(1.0 - probs[0])  # benign is class 0 in the exported model
            idx = int(probs.argmax())
            label = self.LABELS[idx]
            if score < ALLOW_THRESHOLD:
                label = "benign"
            elif label == "benign" and len(probs) > 1:
                label = self.LABELS[max(range(1, len(probs)), key=lambda i: float(probs[i]))]
            elif label == "benign":
                label = "privilege_abuse"
            out.append({"score": round(max(0.0, min(1.0, score)), 4), "label": label})
        return out


def load_ml_backend(spec: str) -> Any:
    """Build an ML backend from a spec string.

    Accepted specs: "lite" (default LiteDetector), "deberta:<model_dir>" (PyTorch)
    and "onnx:<model_dir>" (ONNX Runtime). Relative paths resolve from the project root.
    """
    low = spec.lower()
    if low.startswith("deberta:"):
        return DebertaDetector(spec.split(":", 1)[1])
    if low.startswith("onnx:"):
        return ONNXDebertaDetector(spec.split(":", 1)[1])
    if low in ("", "lite"):
        return LiteDetector()
    raise ValueError(
        f"Unknown hybrid ML backend {spec!r}. "
        "Use 'lite', 'deberta:<model_dir>' or 'onnx:<model_dir>'."
    )


# ---------------------------------------------------------------------------
# Hybrid detector
# ---------------------------------------------------------------------------
class HybridDetector:
    """Rules + ML fusion with rule-label routing (a rule attack label with score
    >= RULE_LABEL_MIN_SCORE overrides a different fused label; score and decision
    stay the same)."""

    name = "medguard-hybrid"

    def __init__(self, lite: LiteDetector | None = None, rules: RuleDetector | None = None,
                 allow_threshold: float | None = None, block_threshold: float | None = None,
                 ml: Any = None):
        self.rules = rules or RuleDetector()
        if ml is None and lite is not None:
            ml = lite
        if ml is None:
            env_spec = os.environ.get("MEDGUARD_HYBRID_ML", "").strip()
            if env_spec:
                ml = load_ml_backend(env_spec)
        if ml is None:
            ml = LiteDetector()
        elif isinstance(ml, str):
            ml = load_ml_backend(ml)
        self.ml = ml
        self.lite = ml  # old attribute name kept for existing callers
        ml_name = getattr(self.ml, "name", "")
        if ml_name.startswith("medguard-deberta:"):
            self.name = "medguard-hybrid-deberta:" + ml_name.split(":", 1)[1]
        elif ml_name.startswith("medguard-onnx:"):
            self.name = "medguard-hybrid-onnx:" + ml_name.split(":", 1)[1]
        self.allow_threshold = ALLOW_THRESHOLD if allow_threshold is None else allow_threshold
        self.block_threshold = BLOCK_THRESHOLD if block_threshold is None else block_threshold
        if not (0.0 <= float(self.allow_threshold) <= float(self.block_threshold) <= 1.0):
            raise ValueError(
                "HybridDetector thresholds must satisfy 0 <= allow_threshold <= block_threshold <= 1; "
                f"got {self.allow_threshold} / {self.block_threshold}"
            )

    def _fuse(self, rule: DetectionResult, ml: DetectionResult, offset: int = 0) -> DetectionResult:
        score = max(rule.score, ml.score)
        rule_spans = [{"start": s["start"] + offset, "end": s["end"] + offset} for s in rule.flagged_spans]
        if rule.score >= ml.score and rule.score > 0:
            label = rule.label
            spans = rule_spans
        elif ml.score >= self.allow_threshold:
            label = ml.label
            spans = rule_spans
        else:
            label = "benign"
            spans = []
        if score >= self.allow_threshold and label == "benign":
            label = rule.label if rule.label != "benign" else "privilege_abuse"
        if (rule.label in ATTACK_LABELS and rule.score >= RULE_LABEL_MIN_SCORE
                and label != rule.label):
            # Rule-label routing: a confident rule attack label overrides the ML label.
            label = rule.label
        return DetectionResult(
            score=round(float(score), 4),
            label=label,
            matched_rules=list(rule.matched_rules),
            flagged_spans=spans,
            chunks=1,
            detector=self.name,
            rule_score=round(float(rule.score), 4),
            ml_score=round(float(ml.score), 4),
            rule_label=rule.label,
            ml_label=ml.label,
        )

    def detect(self, text: str, max_tokens: int = 512, overlap: int = 64) -> DetectionResult:
        chunks = chunk_text(text, max_tokens=max_tokens, overlap_tokens=overlap)
        if not chunks:
            return DetectionResult(score=0.0, label="benign", chunks=0, detector=self.name)
        full_rule = self.rules.analyze(text)  # full text keeps long-range spans
        chunk_texts = [c["text"] for c in chunks]
        if hasattr(self.ml, "predict_batch"):
            ml_preds = self.ml.predict_batch(chunk_texts)
        else:
            ml_preds = [self.ml.predict(t) for t in chunk_texts]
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
                "decision": decision_for_score(fused.score, self.allow_threshold, self.block_threshold),
            })
            if best is None or fused.score > best.score:
                best = fused
        assert best is not None
        best.chunks = len(chunks)
        best.chunk_results = findings
        return best

