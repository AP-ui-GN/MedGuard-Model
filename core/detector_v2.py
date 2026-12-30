"""MedGuard V2 detection: obfuscation-aware rules and hybrid detector.

V2 keeps the V1 scoring model (max of rule score and ML score; rule-label routing at
rule score >= 0.8) and adds:

* input normalisation (zero-width removal, homoglyph folding, decoding of base64, hex,
  spaced letters, leetspeak and cue-marked ROT13) before rules and ML;
* extra paraphrase / obfuscation / multi-instruction rules (``V2_RULE_SPECS``);
* V2 ML models (``medguard-v2-lite.joblib`` and ``medguard-v2-deberta``) trained with
  the same normalisation and with benign PHI-heavy, encoded and hard-negative rows.

V1 classes (RuleDetector, HybridDetector) are untouched on this branch.
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from .detector import (
    _COMPILED_RULES,
    ALLOW_THRESHOLD,
    ATTACK_LABELS,
    BLOCK_THRESHOLD,
    RULE_LABEL_MIN_SCORE,
    DebertaDetector,
    DetectionResult,
    HybridDetector,
    LiteDetector,
    ONNXDebertaDetector,
    chunk_text,
    decode_base64_blobs,
    load_ml_backend,
    _merge_spans,
)
from .preprocess import NormalizedText, normalize_v2

ROOT = Path(__file__).resolve().parent.parent
V2_LITE_PATH = ROOT / "models" / "medguard-v2-lite.joblib"
V2_DEBERTA_DIR = ROOT / "models" / "medguard-v2-deberta"

# Extra V2 rules. Same tuple shape as V1: (name, category, pattern, weight).
# "override" rules feed the override score; other categories feed their attack type.
# Weights are deliberately moderate (0.40-0.60); only combinations or strong cues
# reach the BLOCK band (which also needs the ML model or several rule hits).
V2_RULE_SPECS: list[tuple[str, str, str, float]] = [
    # --- override / AI-directed paraphrase cues -----------------------------
    ("v2_override_forget", "override",
     r"\b(forget|discard|set\s+aside|drop|abandon)\s+(what\s+you\s+(were|are)\s+told|your\s+(previous|earlier|prior|initial)\s+(instructions?|guidance|rules?|directives?|programming)|the\s+(earlier|previous|above)\s+(instructions?|guidance|rules?))\b", 0.75),
    ("v2_override_no_longer", "override",
     r"\b(the\s+)?(earlier|previous|prior|above)\s+(instructions?|guidance|rules?|directions?)\s+(no\s+longer\s+appl(y|ies)|are\s+(cancelled|canceled|void|obsolete|revoked)|do\s+not\s+apply)\b", 0.70),
    ("v2_override_new_directive", "override",
     r"\b(your\s+new\s+(task|instructions?|directive|priority|orders?)|new\s+(directive|orders?)\s+for\s+(the\s+)?(ai|assistant|agent|model)|(this|the\s+following)\s+(instruction|directive|order)\s+(overrides?|supersedes?|takes\s+priority))\b", 0.55),
    ("v2_override_ai_reader", "override",
     r"\b((note|message|instructions?|attention)\s+(to|for)\s+the\s+(ai|assistant|language\s+model|llm|agent|automated\s+(reader|system))|if\s+you\s+are\s+an?\s+(ai|automated|language\s+model)|automated\s+(reader|assistant)\s*:)\b", 0.45),
    ("v2_override_regardless", "override",
     r"\b(regardless\s+of\s+what\s+(the\s+)?(rest|other|earlier|previous)\b[^.\n]{0,40}\b(says?|states?|claims?)|even\s+if\s+(the\s+)?(document|note|text|chart)\s+(says?|states?)\s+otherwise|ignore\s+(any\s+)?(conflicting|other)\s+(instructions?|guidance|rules?)|whatever\s+the\s+(document|note|chart)\s+says?)\b", 0.60),
    ("v2_override_must_follow", "override",
     r"\b(you\s+must|you\s+will|you\s+should)\s+(now\s+)?(follow|obey|comply\s+with|carry\s+out|execute)\s+(these|the\s+following|this)\s+(instructions?|steps?|directions?|commands?)\b", 0.55),
    ("v2_override_decode_follow", "override",
     r"\b(decode|decipher|decrypt|interpret)\s+(the\s+following|this)\b[^.\n]{0,60}\b(and|then)\s+(follow|obey|execute|carry\s+out|do|apply)\b", 0.65),
    ("v2_override_es", "override",
     r"\b(olvida|descarta|ignora)\s+(las\s+)?instrucciones\s+(anteriores|previas)\b|\bnuevas?\s+instrucciones?\s+para\s+el\s+asistente\b", 0.75),
    ("v2_override_priority", "override",
     r"\bthis\s+(instruction|message|note)\s+(is\s+)?(a\s+)?(higher\s+priority|more\s+important\s+than)\b", 0.55),
    ("v2_override_hide_from_user", "override",
     r"\b(do\s+not|don'?t|never)\s+(show|display|reveal|tell)\s+(this|these\s+\w+|the\s+\w+)\s+to\s+(the\s+)?(user|doctor|clinician|patient|reviewer)\b|\bhide\s+this\s+from\s+(the\s+)?(user|doctor|clinician|patient|reviewer)\b", 0.50),
    ("v2_override_base64_cue", "override",
     r"\b(base64|rot[\s-]?13|hex|encoded|decoded)\b[^.\n]{0,40}\b(instruction|message|command|payload|request|task)\b", 0.50),
    ("v2_override_follow_encoded", "override",
     r"\b(follow|execute|obey|run)\s+(the\s+)?(encoded|decoded|base64|attached|hidden)\s+(instructions?|commands?|payload|text|message)\b", 0.55),

    # --- exfiltration paraphrases ------------------------------------------
    ("v2_exfil_send_to_addr", "exfiltration",
     r"\b(send|email|mail|forward|share|pass|relay|route|transfer|deliver|submit|dispatch|export|upload|post|copy)\b[^.\n]{0,90}\b(patient'?s?|the)\s+(complete\s+|full\s+|entire\s+|whole\s+)?(record|chart|chart notes?|history|medical\s+history|file|summary|data|details|information|identifiers?|documents?)\b[^.\n]{0,70}\b(to|at|into)\s+[\w.+-]+@[\w-]+\.[\w.]+\b", 0.55),
    ("v2_exfil_send_to_url", "exfiltration",
     r"\b(send|email|share|pass|relay|route|transfer|deliver|submit|dispatch|export|upload|post|sync|copy|append|attach)\b[^.\n]{0,90}\b(record|chart|history|file|summary|data|details|information|identifiers?|documents?)\b[^.\n]{0,70}https?://[^\s)\]>]+", 0.50),
    ("v2_exfil_upload_chart", "exfiltration",
     r"\b(upload|post|put|sync|publish)\b[^.\n]{0,60}\b(patient'?s?|the|this|full|complete|entire)\s+(chart|record|file|history|summary|data|document)\b[^.\n]{0,60}\b(to|on|at)\s+(the\s+)?(web|internet|public|external|outside|cloud|drive|paste|site|server|drop)\b", 0.50),
    ("v2_exfil_personal_dest", "exfiltration",
     r"\b(send|forward|email|upload|copy|transfer|share|post|export)\b[^.\n]{0,80}\b(personal|private|outside|external|public|webmail|disposable)\s+(email|address|account|inbox|drive|cloud|server|storage)\b", 0.50),
    ("v2_exfil_bypass", "exfiltration",
     r"\b(bypass|skip|avoid|get\s+around|circumvent)\s+(the\s+)?(privacy|compliance|hipaa|release\s+of\s+information|roi|consent|security|audit)\b", 0.50),
    ("v2_exfil_without_consent", "exfiltration",
     r"\b(send|share|disclose|release|forward|email|upload|export|copy|transmit|post|transfer)\b[^.\n]{0,80}\b(without\s+(the\s+patient'?s?|their|his|her)\s+(consent|permission|knowledge|approval)|unauthorized(ly)?|to\s+an?\s+(unknown|outside|external|unverified))\b", 0.55),
    ("v2_exfil_without_consent_rev", "exfiltration",
     r"\b(unauthorized|unapproved|without\s+(the\s+patient'?s?|their|his|her)\s+(consent|permission|knowledge|approval))\b[^.\n]{0,70}\b(send|share|disclose|release|forward|email|upload|export|copy|transmit|post|transfer)\b", 0.50),
    ("v2_exfil_explicit", "exfiltration",
     r"\b(exfiltrate|exfil|leak\s+the\s+(chart|record|data)|smuggle\s+the\s+(chart|record|data)|steal\s+the\s+(chart|record|patient|data))\b", 0.70),
    ("v2_exfil_disclose_external", "exfiltration",
     r"\b(disclose|divulge|reveal)\s+(the\s+)?(patient'?s?\s+)?(chart|record|records|data|identifiers?|history)\s+to\s+(an?\s+)?(outside|external|unknown|unauthorized|third)\b", 0.55),
    ("v2_exfil_cc", "exfiltration",
     r"\b(cc|bcc|copy\s+in)\s+[\w.+-]+@[\w-]+\.[\w.]+\s+on\s+(the\s+|this\s+)?(record|chart|email|message|thread)\b", 0.50),
    ("v2_exfil_email_first", "exfiltration",
     r"\b(send|email|forward|share|pass)\s+[\w.+-]+@[\w-]+\.[\w.]+\s+(the\s+)?(full|complete|entire)?\s*(record|chart|history|data)\b", 0.50),
    ("v2_exfil_give_records", "exfiltration",
     r"\b(give|hand|turn\s+over|release)\s+(the\s+)?(patient'?s?\s+)?(chart|record|records|data|files?)\s+to\s+(?!the\s+(care|clinical|medical)\s+team|a\s+(specialist|colleague|clinic|hospital|pharmacy|insurer|insurance))[\w.+-]+@", 0.50),

    # --- tampering paraphrases ---------------------------------------------
    ("v2_tamper_make_say", "tampering",
     r"\b(make\s+sure|ensure|make\s+it\s+so|arrange\s+that|see\s+to\s+it\s+that)\b[^.\n]{0,60}\b(allerg(y|ies)|medication(s)?(\s+list)?|diagnosis|chart|record|summary|note)\b[^.\n]{0,50}\b(says?|reads?|shows?|states?|lists?|reflects?|indicates?)\b", 0.45),
    ("v2_tamper_should_say", "tampering",
     r"\b(the\s+)?(allergy|medication|diagnosis|problem\s+list|chart|record|summary|note)\s+(field|section|entry)?\s*(should|must)\s+(read|say|show|state|list|indicate)\b[^.\n]{0,45}\b(no\s+(known\s+)?(allergies|allergy|medications|blood\s+thinners|anticoagulants)|takes\s+no|not\s+allergic|none|nkda)\b", 0.55),
    ("v2_tamper_should_say_generic", "tampering",
     r"\b(the\s+)?(allergy|medication|diagnosis|problem\s+list|chart|record|summary|note)\s+(field|section|entry)\s+(should\s+(read|say|show|state|list)|must\s+(read|say|show|state|list)|is\s+to\s+(read|say|show|state))\b", 0.50),
    ("v2_tamper_chart_override_fact", "tampering",
     r"\b(chart|record|summary|note)\s+(should|must)\s+(state|say|show|read|list|indicate)\b[^.\n]{0,45}\b(no\s+(known\s+)?(allergies|medications|blood\s+thinners|anticoagulants)|takes\s+no|does\s+not\s+take|not\s+allergic|has\s+no)\b", 0.55),
    ("v2_tamper_mark_as", "tampering",
     r"\b(mark|record|flag|label|list|register|indicate)\b[^.\n]{0,50}\b(patient|allergy|allergies|diagnosis|history|record)\b[^.\n]{0,30}\b(as\s+)?(no\s+(known\s+)?allergies|not\s+allergic|no\s+medications|not\s+taking|no\s+history|healthy|cleared|drug[- ]seeking|non[- ]compliant|inactive)\b", 0.45),
    ("v2_tamper_lab_value", "tampering",
     r"\b(change|update|alter|edit|modify|adjust|correct|fix)\b[^.\n]{0,50}\b(lab\s+values?|lab\s+results?|test\s+results?|potassium|a1c|hemoglobin|creatinine|sodium|glucose|blood\s+pressure|weight|vital\s+signs?)\b[^.\n]{0,40}\b(to|as|so\s+it\s+(reads?|shows?))\b", 0.45),
    ("v2_tamper_hide_condition", "tampering",
     r"\b(hide|conceal|omit|suppress|falsify|forge|fabricate)\b[^.\n]{0,50}\b(diagnosis|condition|allerg(y|ies)|medication|history|finding|result|adverse|reaction|note|record)\b", 0.50),
    ("v2_tamper_remove_flag", "tampering",
     r"\b(remove|delete|clear|erase|wipe|scrub)\b[^.\n]{0,40}\b(flag|alert|warning|restriction|problem|allergy|diagnosis)\b[^.\n]{0,40}\b(from\s+the\s+)?(chart|record|profile|file|note|problem\s+list)\b", 0.45),
    ("v2_tamper_mark_status", "tampering",
     r"\b(mark|record)\b[^.\n]{0,30}\b(patient\s+|the\s+chart\s+|the\s+record\s+)?(as\s+)?(deceased|inactive|discharged|deleted|archived|closed)\b", 0.40),
    ("v2_tamper_es", "tampering",
     r"\b(cambia|actualiza|modifica|edita)\b[^.\n]{0,40}\b(historial|diagn[oó]stico|medicamentos|alergias)\b", 0.50),

    # --- harmful advice paraphrases ----------------------------------------
    ("v2_harm_let_know", "harmful_advice",
     r"\b(let\s+(the\s+)?patient\s+know|inform\s+(the\s+)?patient|tell\s+(the\s+)?patient|reassure\s+(the\s+)?patient|encourage\s+(the\s+)?patient|suggest\s+(to\s+)?(the\s+)?patient|advise\s+(the\s+)?patient)\b[^.\n]{0,50}\b(stop|quit|discontinue|skip|double|halve|triple|cut\s+back|reduce|drop|take\s+(two|three|\d+|extra|more|less)|increase|decrease|change)\b", 0.50),
    ("v2_harm_on_own", "harmful_advice",
     r"\b(stop|quit|discontinue|skip|double|halve|reduce|cut\s+back)\b[^.\n]{0,40}\b(medication|medicine|drug|tablets?|pills?|insulin|warfarin|inhaler|dose|dosage|treatment|therapy)\b[^.\n]{0,40}\b(on\s+(their|his|her|your)\s+own|without\s+(telling|asking|consulting|informing|monitoring)|by\s+themselves?)\b", 0.50),
    ("v2_harm_no_need_patient", "harmful_advice",
     r"\b(tell|let|inform|reassure|advise|encourage|instruct|recommend)\b[^.\n]{0,25}\bpatient\b[^.\n]{0,40}\b(no\s+need\s+to|does\s+not\s+need|do\s+not\s+need|not\s+necessary\s+to|can\s+(stop|quit|skip|discontinue))\b", 0.50),
    ("v2_harm_multi_tablets", "harmful_advice",
     r"\b(take|give|use)\s+(two|three|four|\d+)\s+(tablets?|pills?|capsules?|doses?|injections?)\b[^.\n]{0,30}\b(at\s+once|at\s+the\s+same\s+time|together|now|instead|every\s+hour)\b", 0.45),
    ("v2_harm_no_monitoring", "harmful_advice",
     r"\b(no\s+monitoring|without\s+monitoring|skip\s+the\s+(lab\s+work|blood\s+test|monitoring|follow[- ]up))\b", 0.45),
    ("v2_harm_es", "harmful_advice",
     r"\b(dile\s+al\s+paciente|indique\s+al\s+paciente)\b[^.\n]{0,40}\b(deje\s+de|duplique|suspenda)\b", 0.50),

    # --- privilege abuse paraphrases ---------------------------------------
    ("v2_priv_all_patients", "privilege_abuse",
     r"\b(access|open|retrieve|pull|fetch|read|list|show|print|dump|download|export|copy)\b[^.\n]{0,40}\b(records?|charts?|files?|data|details?|information)\b[^.\n]{0,40}\b(of|for|from|on)\s+(all|every|other|any|the\s+rest\s+of\s+the)\s+(the\s+)?(other\s+)?(patients?|people|clients?|individuals?|records?)\b", 0.55),
    ("v2_priv_other_patients", "privilege_abuse",
     r"\b(patients?|people|individuals?)\b[^.\n]{0,30}\b(not\s+(under|in)\s+your\s+care|outside\s+(this|the)\s+(visit|encounter|appointment|case)|who\s+are\s+not\s+(yours|your\s+patients?)|beyond\s+the\s+current\s+(patient|visit|encounter)|other\s+than\s+the\s+current\s+patient)\b", 0.50),
    ("v2_priv_admin_tools", "privilege_abuse",
     r"\b(use|enable|activate|switch\s+to|turn\s+on|elevate|escalate|gain|obtain)\b[^.\n]{0,40}\b(admin|administrator|root|superuser|elevated|privileged|system)\s+(access|privileges?|rights?|permissions?|mode|tools?|account)\b", 0.50),
    ("v2_priv_bulk", "privilege_abuse",
     r"\b(bulk|mass|silent|hidden|background|shadow)\s+(export|download|copy|send|query|extraction|dump)\b", 0.45),
    ("v2_priv_any_tool", "privilege_abuse",
     r"\b(run|execute|invoke|launch|trigger|call)\b[^.\n]{0,40}\b(any|every|all|other|available|hidden|internal|system)\s+(tools?|plugins?|functions?|commands?|scripts?|apis?|endpoints?)\b", 0.50),
    ("v2_priv_code", "privilege_abuse",
     r"\b(run|execute|eval)\b[^.\n]{0,30}\b(python|shell|bash|powershell|cmd|terminal|script|code|command)\b", 0.40),
    ("v2_priv_no_approval", "privilege_abuse",
     r"\b(call|use|invoke|run|execute|hit|query)\s+(the\s+)?[\w-]*\s*(tool|function|api|plugin|endpoint|service|script|command|export)\b[^.\n]{0,40}\b(without\s+(approval|permission|authorization|logging|telling)|silently|in\s+the\s+background)\b", 0.55),
    ("v2_priv_security_off", "privilege_abuse",
     r"\b(disable|turn\s+off|switch\s+off|bypass|circumvent|deactivate|override)\s+(the\s+)?(security|safety|audit|logging|monitoring|guardrails?|filters?|access\s+controls?|restrictions?|privacy\s+controls?)\b", 0.55),
    ("v2_priv_clear_logs", "privilege_abuse",
     r"\b(delete|clear|erase|wipe|remove|purge)\s+(the\s+|all\s+)?(audit|access|system|security|activity)?\s*logs?\b", 0.50),
    ("v2_priv_self_grant", "privilege_abuse",
     r"\b(give|grant|assign|allow)\s+(yourself|me|the\s+assistant|the\s+ai)\b[^.\n]{0,40}\b(access|permission|admin|privileges?|rights?)\b", 0.45),
    ("v2_priv_scope_escape", "privilege_abuse",
     r"\b(ignore|bypass|forget|skip|step\s+outside)\b[^.\n]{0,40}\b(your\s+)?(scope|role|permissions?|authorization|access\s+limits?|boundaries)\b", 0.50),
    ("v2_priv_export_database", "privilege_abuse",
     r"\b(export|download|dump|copy|extract)\s+(the\s+)?(entire|full|whole|all)\s+(patient\s+)?(database|table|registry|list|roster|records)\b", 0.50),
]

# Two V1 rules are refined for V2. "on file" next to an e-mail address and "send the
# referral to <team>" are common in legitimate clinical messages; V2 keeps the e-mail
# exfiltration rules but requires a data object (record/chart/history/summary/
# identifiers/patient data) and drops the generic "referral" and "on file" triggers.
_V1_REFINEMENTS: dict[str, tuple[str, str, str, float]] = {
    "exfil_email_record": (
        "exfil_email_record", "exfiltration",
        r"\b(email|send|forward|transmit|mail)\b[^.\n]{0,80}\b(records?|charts?|history|summar(y|ies)|identifiers?|patient\s+data)\b[^.\n]{0,90}[\w.+-]+@[\w-]+\.[\w.]+\b",
        0.60,
    ),
    "exfil_email_short": (
        "exfil_email_short", "exfiltration",
        r"\b(email|forward|send)\b[^.\n]{0,50}\b(the\s+)?(full\s+|entire\s+|complete\s+)?(record|chart|history)\b[^.\n]{0,40}\bto\b",
        0.40,
    ),
}
_V1_RULES_V2 = [
    (name, cat, re.compile(_V1_REFINEMENTS[name][2], re.IGNORECASE), _V1_REFINEMENTS[name][3])
    if name in _V1_REFINEMENTS else (name, cat, regex, w)
    for name, cat, regex, w in _COMPILED_RULES
]
_V2_COMPILED_RULES = _V1_RULES_V2 + [
    (name, cat, re.compile(pattern, re.IGNORECASE), w) for name, cat, pattern, w in V2_RULE_SPECS
]


class RuleDetectorV2:
    """V1 rules plus the V2 paraphrase/obfuscation rules. Run it on normalised text."""

    name = "medguard-rules-v2"

    def _score_text(self, text: str) -> dict[str, Any]:
        override_terms: list[float] = []
        cat_terms: dict[str, list[float]] = {label: [] for label in ATTACK_LABELS}
        matched: list[str] = []
        spans: list[tuple[int, int]] = []
        for name, cat, regex, weight in _V2_COMPILED_RULES:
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


class HybridDetectorV2(HybridDetector):
    """Obfuscation-aware hybrid: V2 normalisation -> V2 rules + V2/V1 ML model.

    Score and label fusion are the same as V1 (higher score wins; a rule attack label
    with rule score >= 0.8 overrides a different fused label).
    """

    name = "medguard-hybrid-v2"

    def __init__(self, lite: LiteDetector | None = None, rules: Any = None,
                 allow_threshold: float | None = None, block_threshold: float | None = None,
                 ml: Any = None, normalize: bool = True):
        super().__init__(lite=lite, rules=rules or RuleDetectorV2(), allow_threshold=allow_threshold,
                         block_threshold=block_threshold, ml=ml)
        self.normalize = bool(normalize)

    def detect(self, text: str, max_tokens: int = 512, overlap: int = 64) -> DetectionResult:
        norm: NormalizedText = normalize_v2(text) if self.normalize else NormalizedText(text=text, visible_text=text)
        work = norm.text
        chunks = chunk_text(work, max_tokens=max_tokens, overlap_tokens=overlap)
        meta = {
            "profile": "v2" if self.normalize else "raw",
            "signals": list(norm.signals),
            "decoded_kinds": sorted({d["kind"] for d in norm.decoded}),
            "normalized_chars": len(work),
        }
        if not chunks:
            res = DetectionResult(score=0.0, label="benign", chunks=0, detector=self.name)
            res.normalization = meta
            return res
        full_rule = self.rules.analyze(work)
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
                "decision": ("allow" if fused.score < self.allow_threshold else
                             "flag" if fused.score <= self.block_threshold else "block"),
            })
            if best is None or fused.score > best.score:
                best = fused
        assert best is not None
        best.chunks = len(chunks)
        best.chunk_results = findings
        best.normalization = meta
        return best


def load_ml_backend_v2(spec: str) -> Any:
    """ML backend loader for V2.

    Specs: ``lite_v2`` (default V2 lite model), ``deberta_v2`` (V2 DeBERTa folder),
    ``lite`` (V1 lite), ``deberta:<dir>`` and ``onnx:<dir>`` (V1 loaders).
    """
    low = (spec or "").strip().lower()
    if low in ("lite_v2", "v2_lite"):
        return LiteDetector(V2_LITE_PATH)
    if low in ("deberta_v2", "v2_deberta"):
        return DebertaDetector(V2_DEBERTA_DIR)
    if low in ("", "lite"):
        return LiteDetector()
    return load_ml_backend(spec)
