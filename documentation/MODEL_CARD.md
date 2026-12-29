# MedGuard model card

## Models

| Model | Type | File / location | Role |
|---|---|---|---|
| MedGuard Lite v1 | TF-IDF (word + char) + calibrated logistic regression, 5 classes | `models/medguard-lite-v1.joblib` (3.34 MB, in git) | default fast classifier in the security engine |
| MedGuard DeBERTa v4 | microsoft/deberta-v3-base fine-tuned, 5 classes, max 512 tokens | `models/medguard-v4/` (748.9 MB; config in `configs/medguard-v4/`, weights not in git) | primary transformer classifier (hybrid rules + DeBERTa v4) |
| Earlier rounds (v1–v3, v5, seed-43 copies) | DeBERTa-v3-base fine-tunes / ONNX exports | `models/` (not in git except config/meta) | experiment history, reproducibility |

Rules (`core/detector.py: RuleDetector`) and PHI detection (`core/phi.py`) are
deterministic components, not trained models.

## Intended use

- Prototype security gate in front of a healthcare AI workflow: classify untrusted text
  or documents as benign or as one of four attack types (`exfiltration`, `tampering`,
  `harmful_advice`, `privilege_abuse`), find and redact synthetic PHI, and return an
  ALLOW / FLAG / BLOCK decision with an explanation and a risk score.
- Research on prompt-injection detection in clinical-document-style text, on synthetic
  data only.

## Out-of-scope use

- Real patient care, clinical decision making, or any hospital deployment without
  independent validation, clinical review, legal review and monitoring.
- Compliance claims: this prototype is not HIPAA-certified, not a medical device, not
  "fully secure" and not production-ready.
- Image or PDF scanning: OCR and PDF extraction are unavailable here and fail closed.
- Detection of attacks outside the five classes (e.g. malware, phishing links that do not
  match the exfiltration rules, model-weight attacks).
- Languages other than English and simple Spanish rule patterns.

## Training data

All synthetic (see [DATASET.md](DATASET.md)): deterministic templates (MedAttack v0,
2,000 rows; 7 seen families + 2 held-out families), rows from local Ollama models
(qwen2.5:1.5b, llama3.2:3b, gemma2:27b), and deterministic synthetic rows for type
boundaries, hard negatives and round-5 targets. No real patient data, no Synthea data.
Training scripts: `training/train_lite.py`, `training/train.py`.

## Evaluation (measured 2026-12-29, CPU-only laptop, synthetic data)

Primary: hybrid rules + DeBERTa v4, after rule-label routing:

- locked_core (773 rows: test + held-out + probe v1 + probe v2): binary accuracy 0.9987,
  type accuracy 0.9935, type macro F1 0.9918, 0 FN / 1 FP.
- locked_all (1,093 rows, adds probe v3 + probe v4): binary accuracy 0.9872, type
  accuracy 0.9716, type macro F1 0.9631, 2 FN / 12 FP.
- Fresh locked probe v4 (160 rows): binary accuracy 0.9313, type accuracy 0.8688, type
  macro F1 0.8330, 1 FN / 10 FP.
- Engine benchmark (`data/test.jsonl`, 263 rows): mean 170.0 ms, median 166.0 ms, p95
  235.4 ms per document; 5.88 documents/s; RSS 812 -> 873 MB; load 5.49 s.

Default engine backend: hybrid rules + lite v1:

- locked_core: binary accuracy 0.9767, type accuracy 0.9664, type macro F1 0.9574,
  10 FN / 8 FP. locked_all: 0.9515 / 0.9286 / 0.9138, 25 FN / 28 FP.
- Engine benchmark: mean 6.8 ms, median 6.7 ms, p95 7.9 ms; 147.5 documents/s; RSS 141 MB.

PHI component: 96 synthetic docs, 312 gold entities: precision 1.0000, recall 0.9487,
F1 0.9737; 16 unlabeled narrative names leaked.

Simulation (148 scenarios, 106 attacks / 42 benign): lite engine prevents 98.1% of
attacks, allows 81.0% of benign; DeBERTa v4 engine prevents 100% of attacks, allows
50.0% of benign (all 16 benign PHI-exposure documents blocked as exfiltration).
Full tables: [TECHNICAL_REPORT.md](TECHNICAL_REPORT.md), `results/metrics/`.

## Limitations and risks

- Synthetic-only evaluation with template overlap; scores are optimistic.
- Paraphrase bypasses exist (2 of 22 adversarial benign/attack rows in simulation for
  lite). Base64 encoded attacks cause wrong types; benign base64 attachments are false
  alarms.
- DeBERTa v4 over-flags benign PHI-dense documents (50% benign false-alarm rate in the
  simulation), so it is not the default engine backend.
- PHI names in unlabeled narrative text are missed (recall 0.75).
- OCR/PDF unavailable; English/Spanish rules only; 8 PHI types only.
- No GPU measurements; no clinical validation; no production or HIPAA claim.
- Model weights of DeBERTa are not in git; see [REPRODUCIBILITY.md](REPRODUCIBILITY.md)
  for how to retrain or obtain them.
