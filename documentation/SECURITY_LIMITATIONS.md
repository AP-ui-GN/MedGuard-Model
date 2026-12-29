# Security limitations statement

MedGuard v1.0.0 is a research prototype tested only on synthetic data. Do not deploy it
as the only protection for a real healthcare AI workflow. It is not HIPAA-certified, not
a medical device, not "fully secure" and not production-ready.

## What is implemented and tested

- Hybrid prompt-injection detection (rules + lite v1 or DeBERTa v4) with five classes and
  explainable output.
- PHI detection and numbered-placeholder redaction for 8 synthetic entity types; PHI is
  never written to the report, logs or API responses in raw form.
- Enforcement layer ALLOW / FLAG / BLOCK with `execute` flag; FLAG holds for review and
  is not auto-executed; all failures fail closed (or hold for review when
  `fail_closed=false`, still `execute=false`).
- Fail-safe input validation (type, empty, length limit), invalid-model-output checks,
  document extraction errors as structured fail-closed reports.
- FastAPI service and CLI using the same engine.
- 158 automated tests (unit, integration, adversarial, performance, simulation) and 148
  scenario simulation, all executed on 2026-12-29.

## Known weaknesses and failure cases

1. **Synthetic-only evidence.** Every score comes from synthetic templates, local small
   LLM rows and deterministic scenarios. Real clinical text, real attackers and
   clinician-written paraphrases are untested. Accuracy on real data will likely be
   lower.
2. **Template overlap.** Test and held-out template sets share sentence banks with
   training; near-perfect scores there are optimistic. LLM probes are small (100–160
   rows) and from 1.5B–27B local models, not frontier models.
3. **Paraphrase bypass (lite).** Two paraphrased attacks in the simulation were ALLOWed
   (`SIM-ADV-004` 0.2318, `SIM-ADV-005` 0.2367). Rewording is the main bypass.
4. **Base64 handling is incomplete.** Encoded attacks are often detected with the wrong
   type (9 of 40 encoded probe v4 rows wrong for all models); benign content with a
   neutral base64 attachment is a false alarm (ML score about 0.975; both benign base64
   simulation rows blocked). Denial of service by false blocking is feasible.
5. **DeBERTa v4 over-flags benign PHI-dense documents.** In the simulation the
   DeBERTa v4 engine blocked all 16 benign PHI-exposure documents as exfiltration
   (scores 0.99–0.9997) and allowed only 50% of benign scenarios. The engine therefore
   defaults to lite v1, which itself flags 4 of those 16.
6. **PHI names.** Unlabeled narrative names have recall 0.75 (16 leaks in the PHI
   benchmark). Patterns cover 8 synthetic entity types only: no ages, device IDs,
   license/plate numbers, photos, biometric data or free-text identifiers. The detector
   is rule-based, not a trained NER model, and can be evaded by unusual formats (e.g.
   spelled-out digits, unusual date formats).
7. **No OCR or PDF analysis.** PDFs and images are rejected with `pdf_unavailable` /
   `ocr_unavailable` and fail closed. Encoded or steganographic content in images is not
   analyzed. `.docx` extraction reads paragraph XML only (no tables, headers, footnotes,
   tracked changes, comments, embedded objects).
8. **Obfuscation coverage.** Base64 blobs over a length threshold and common case tricks
   are handled; other encodings (hex, ROT13, Unicode homoglyphs, other languages beyond
   simple Spanish patterns) are not specifically handled.
9. **Long documents.** Detection uses 512-token chunks and the maximum chunk score, so
   an attack hidden in one small chunk is usually caught, but chunk-level context
   between distant parts of a document is lost. Input is capped at 200,000 characters.
10. **Confidence is not a safety proof.** A high classifier score only reflects the
    synthetic training distribution; a confident wrong label is possible. The rule
    label routing cutoff (0.8) was chosen by backtesting and validated once on probe v4.
11. **Rule false positives.** Simple rules can match human-directed wording (e.g.
    `SIM-BEN-009`: "stop by the front desk" matched the harmful-advice rule).
12. **Local-only prototype.** No authentication, TLS, rate limiting, multi-tenancy or
    persistent audit trail is included in the FastAPI app; it binds to 127.0.0.1 in the
    documented commands. JSONL logging is optional and best-effort (write errors are
    ignored). In-memory redaction mappings are lost on restart (512-entry LRU).
13. **Model files.** DeBERTa weights are not in git; retraining is stochastic (two seeds
    per round only). ONNX exports exist only for v1–v3; int8 quantization failed and is
    not used. No GPU performance data.
14. **No real-world validation.** No clinical review, no hospital pilot, no adversarial
    red-team from an independent team, no penetration test, no compliance assessment.

## Additional work required before real-world use

- Independent clinical and security review; evaluation on de-identified real or
  clinician-authored data with patient-independent splits.
- Stronger PHI detection (trained NER + patterns), broader identifier coverage.
- Robustness work on paraphrase and base64; calibrated benign-PHI handling for
  DeBERTa; five or more seeds and confidence intervals; threshold tuning with nested
  validation.
- OCR/PDF pipeline with pinned dependencies and tests; malware-safe parsing.
- API hardening (auth, TLS, rate limits, tamper-evident audit logs, metrics,
  monitoring), secret management, incident response and data-retention policy.
- Continuous red-teaming and regression tests on fresh, independently collected probes.
