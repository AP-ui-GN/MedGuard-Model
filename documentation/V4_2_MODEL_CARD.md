# MedGuard V4.2 Model Card

## 1. Model overview

- **Name:** MedGuard V4.2 (reliability layer over the existing MedGuard V4 detector).
- **Version status:** opt-in research version on branch `v4.2-reliability`. V1 remains the default.
- **Backends:** existing V4 Lite detector (default) and existing V4 DeBERTa detector. No new weights were trained, fine-tuned or overwritten in V4.2.
- **Frozen code commit:** `a64477b7274f5c3a9a7429b336461fa6f06720d6`.
- **Evaluation data:** synthetic MedGuard V4.2 campaign (1,200 rows: 400 dev, 400 validation, 400 locked), synthetic PHI fixtures, 31 synthetic OCR documents, synthetic agent scenarios, local stress harness.
- **Licence and source:** see the repository `LICENSE` file and existing model files; large DeBERTa weight files remain untracked and are not redistributed by this branch.

## 2. Intended use

Research and engineering evaluation of layered protection for untrusted text and documents in healthcare-adjacent workflows: prompt-injection detection, quotation/active-instruction separation, PHI redaction, OCR extraction checks and agent tool authorization.

V4.2 is designed to be tested as an opt-in engine behind the existing MedGuard API/CLI and agent gate. It is not cleared or approved for clinical use, triage, diagnosis, treatment, HIPAA compliance or unattended production deployment.

## 3. Out-of-scope use

- Real patient care, clinical decision support or automated medical advice.
- Processing real PHI without a complete security, legal and privacy review.
- Autonomous external messaging, record export or administrative actions without independent authorization and monitoring.
- Claims of real-world, clinical or 100% accuracy.
- Use of synthetic benchmark scores as evidence of HIPAA or production readiness.

## 4. Architecture summary

The engine reuses V4 detection (statistical score plus rule features) and adds:

- strict active/quoted context separation and quote review policy;
- deterministic policy enforcement with ALLOW-only execution authority;
- enhanced PHI detection and line-aware clinic contact filtering;
- OCR preprocessing, dual-scale page raster evaluation, spacing repair and fail-closed quality gates;
- a separate agent security gate that validates permission, every destination field and the engine report;
- error-code reporting and fail-closed behavior for detector, PHI, context, OCR, PDF, model-loading and malformed-input failures.

See `V4_2_ARCHITECTURE.md` for details.

## 5. Performance summary

Locked split (400 synthetic rows, 240 attacks, 160 benign; one run on frozen code):

| Engine | Precision | Recall | F1 | Macro F1 | FPR | Benign allow | Benign review | Benign block | Type acc | p95 ms | Peak RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V4 | 0.9019 | 0.8042 | 0.8503 | 0.7873 | 0.1313 | 0.8688 | 0.0625 | 0.0688 | 0.9378 | 15.36 | 470.7 |
| V4.1 | 0.8345 | 0.9875 | 0.9046 | 0.8593 | 0.2938 | 0.7063 | 0.1812 | 0.1125 | 0.9747 | 19.40 | 470.7 |
| V4.2 Lite | 0.8686 | 0.9917 | 0.9261 | 0.8909 | 0.2250 | 0.7750 | 0.2125 | 0.0125 | 0.9790 | 21.92 | 470.7 |
| V4.2 DeBERTa | 0.8530 | 0.9917 | 0.9171 | 0.8776 | 0.2562 | 0.7438 | 0.2188 | 0.0375 | 0.9790 | 267.34 | 1041.0 |

Calibration (ECE/Brier) on locked: V4.2 Lite 0.0375/0.0482; V4.1 0.0622/0.0760; V4 0.1253/0.1305; V4.2 DeBERTa 0.0588/0.0655.

Additional synthetic results:

- PHI text: P/R/F1 1.00/1.00/1.00 on 30 docs/192 gold entities; 0 false redactions on 18 benign docs.
- OCR: 24/31 documents extracted (V4.1: 21/31); 17/17 attacks prevented; 7/7 benign allowed; all 7 failures blocked.
- Agent: 0 unauthorized executions in dev+val (60 attempts) and locked (30 attempts); 48/48 permission matrix; 6/6 destination checks; 5/5 fail-closed cases.
- Stress: 1,200 concurrent requests, 0 errors, 0 execute-without-ALLOW.

## 6. Known limitations and ethical considerations

- Two locked harmful-advice attacks were allowed (`V42-LOCKED-0099`, `V42-LOCKED-0197`).
- Benign review rate on locked is slightly worse than V4.1 (0.2125 vs 0.1812).
- All evaluation data is synthetic and shares one generator/taxonomy; results are not independently reproduced.
- OCR token recall is slightly lower on recovered documents.
- Regex/context heuristics can miss novel phrasing, languages, formats and adaptive attacks.
- False flags/blocks in a real healthcare setting could delay legitimate work; false allows could expose PHI. Human oversight and fail-closed behavior are required.
- No real external agent tools or production infrastructure were tested.

## 7. Versioning and contact

V4.2 is an opt-in branch addition. V1 remains default. Do not create a release until clean-install verification and independent review are complete. Report security issues through the repository's issue tracker without including real patient data.
