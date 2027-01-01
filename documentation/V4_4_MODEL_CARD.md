# MedGuard V4.4 Model Card

## Model overview

- **System:** MedGuard V4.4 healthcare-document security layer (opt-in; wraps V4 Lite/DeBERTa detector weights; no retraining).
- **Version:** engine_version `4.4`; selectable via `4.4`, `v4.4`, `v44`, `4.4-lite`, `4.4-deberta` or `MEDGUARD_V44_BACKEND`. V1 remains the default.
- **Components:** V4 multi-head detector (Lite/DeBERTa), V4.4 context verifier, V4.4 policy/uncertainty/independent authorization, PHI detector V4.4, OCR validation v4.4, agent executor v4.4, optional secure API layer.
- **Intended use:** research and engineering evaluation of detecting prompt injection, instruction manipulation, PHI disclosure risk and unauthorized agent/tool actions in untrusted healthcare-like documents, in isolated/mock environments.
- **Out-of-scope use:** clinical decision-making, diagnosis, treatment, HIPAA compliance determination, production deployment without further validation, processing real patient data without lawful basis and safeguards, autonomous execution against real healthcare systems.

## Training data and evaluation data

- No V4.4 retraining was performed; detector weights are existing V4 Lite or DeBERTa assets.
- V4.4 evaluation corpus: 880 independently authored realistic-format synthetic rows (dev/val/locked/external_challenge). It is not externally sourced and contains no real PHI.
- PHI benchmark: 124 synthetic documents (566 gold entities). OCR benchmark: 49 synthetic fixtures. Agent: mock/isolated scenarios.

## Metrics summary (locked split, n=240)

| Engine | Precision | Recall | F1 | Macro F1 | FPR | FN | Type acc | Benign allow |
|---|---|---|---|---|---|---|---|---|
| V4.3 Lite | 0.5891 | 0.9917 | 0.7391 | 0.5637 | 0.6917 | 1 | 0.7798 | 0.3083 |
| V4.3 DeBERTa | 0.7453 | 1.0000 | 0.8541 | 0.6611 | 0.3417 | 0 | 0.7727 | 0.6583 |
| V4.4 Lite | 0.8955 | 1.0000 | 0.9449 | 0.9433 | 0.1167 | 0 | 1.0000 | 0.8833 |
| V4.4 DeBERTa | 0.8955 | 1.0000 | 0.9449 | 0.9433 | 0.1167 | 0 | 1.0000 | 0.8833 |

External challenge (n=160): V4.4 Lite F1 0.9480, FPR 0.1154,
false negatives 0, type accuracy 1.0000.

## Ethical considerations

- Fictional identifiers only; no real patient information accessed, downloaded or processed.
- Synthetic and independently authored evaluation cannot establish real hospital generalization.
- False negatives and fail-open risks in real deployment would be high-impact; V1 default remains.
- Framed quoted operational content is conservatively flagged for human review rather than auto-allowed.
- No clinical validation and no HIPAA compliance claim.

## Limitations

See `V4_4_LIMITATIONS.md` and `V4_4_SECURITY_ANALYSIS.md`. Key limits: synthetic-only evidence, no external corpus, faint OCR attack missed, OCR token recall unchanged, regex/context PHI not complete, API/agent local/mock only, performance single-machine.
