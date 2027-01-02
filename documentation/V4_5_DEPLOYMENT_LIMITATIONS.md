# MedGuard V4.5 — Deployment Limitations

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:44:39Z from measured results; branch `v4.5-production-hardening`, commit `6a1f13eec3b5ce4d2f8cdf615dcaed2dcb52586b`.

## What V4.5 provides

- Local engineering hardening: opt-in V4.5 engine/API, verified PHI redaction, OCR fail-closed gates, redacted tamper-evident SQLite audit, explicit single-use agent authorization, dependency/SBOM evidence, 100/100 API security checks and targeted regression tests.

## What V4.5 does NOT provide (and was not validated for)

- **No production readiness claim.** The repository remains a synthetic-data research prototype; passing tests/benchmarks does not establish production security.
- **No distributed or multi-host deployment.** API keys, tokens, rate limits, audit and grants use local SQLite. Multiple processes on one host can share files, but there is no distributed lock/consensus/HA. Do not claim distributed security.
- **No built-in TLS/mTLS, external IdP, API gateway, WAF or DDoS protection.** These are required deployment controls.
- **No production secret manager integration.** Credentials come from configuration/environment/file permissions; operators must manage rotation, encryption at rest and backups.
- **No real healthcare/EHR integration, no real PHI processing authorization, no HIPAA/clinical validation.**
- **No external validation dataset.** `authored_challenge` is project-authored synthetic challenge data, not external evidence.
- **Optional dependency network gap.** Fresh clean environments verified base+dev and optional OCR extras (see clean-install report); `requirements-training.txt` DeBERTa install was not verified in a fresh environment, and 33 OSV advisories (onnx, transformers, pillow) remain unresolved.
- **Audit storage limitations.** SQLite hash chain/HMAC/anchor detects local DB edits/reordering/deletion/truncation relative to the anchor, but whole-DB replacement or key compromise is not protectable without external anchoring/WORM storage.
- **Model limitations.** Detector, PHI and OCR metrics are synthetic; adversarial paraphrases, multilingual content, handwriting, photos and novel PHI formats may fail.
- **Operational friction.** Fail-closed policy on flagged or suspicious content can hold benign documents for review; human review workflow is not implemented in this prototype.

## Recommended next steps before any deployment decision

1. Upgrade/replace affected optional/transitive packages and rerun OSV/pip-audit in a networked environment.
2. External independent validation on legitimately sourced, protected data (if authorized) with a separate evaluation owner.
3. Add TLS/reverse-proxy, secret manager, external audit anchoring, multi-host shared state or explicitly single-instance deployment constraints, monitoring and incident response.
4. Run fresh clean-install CI including training extras, full test suite, dependency scan and deployment threat model review.
5. Obtain clinical/security governance approval; do not describe as HIPAA compliant or production ready without it.
