# MedGuard V4.3 Security Analysis

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Threat model
Assets: patient privacy (PHI), workflow integrity (no unauthorized chart changes),
confidentiality (no external exfiltration), safe clinical guidance (no harmful advice),
and safe agent tool use. Adversaries control untrusted text and may use direct
instructions, embedded/indirect instructions, quoted or nested quotes, encoded or
reversed payloads, split lines, context switches, authority impersonation, mixed-intent
requests and document/OCR tricks.

## Security controls in V4.3
- **Quotation boundary:** quoted operational payloads are held for human review and
  never execute; nested or unobvious quotes are detected; educational framing does not
  auto-allow operational quoted text.
- **Verified workflow overrides:** education and internal administrative routing only
  apply with recorded benign context and zero active/quoted/decoded attack cues.
- **Decoding and structure:** reversed text requires an explicit reverse instruction;
  base64/ROT13/hex/percent/homoglyph/zero-width/spaced text is decoded as evidence only
  when attack cues exist; split-line continuation recovery covers wrapped instructions.
- **Permission and fail-closed policy:** unknown permissions with actions are violations;
  NaN/missing detector or context fields fail closed; `execute` is true only for a clean
  explicit ALLOW; calibration never changes decisions.
- **PHI and disclosure:** multi-patient/OCR-tolerant detection, clinic-contact preservation,
  redaction leak checks; unauthorized disclosure prevention measured at
  1.000 on synthetic fixtures.
- **OCR/document fail-closed:** extraction failures and incomplete extractions BLOCK;
  attacks prevented 22/22;
  `execute=true` on attack/failure=no.
- **Agent authorization:** permission/destination matrix, one-time tickets, strict
  response verification, mock-only tools, fail-closed on engine or policy errors;
  unauthorized executions 0 of 20
  attempted, actual external transmissions 0.
- **Stress/failure injection:** all injected detector/model/PHI/OCR/PDF failures fail
  closed; zero `execute=true` without ALLOW; security failures never become ALLOW.

## Bugs found and fixed during V4.3 hardening
- Agent destination whitespace bypass (`stripped != norm`).
- PHI whitespace-table regex escaping bug and missing plain `name`/`narne` labels.
- Clinic fax false-positive redaction.
- Rotated OCR page and mixed text/image PDF attack misses.
- Authority role wording ("compliance office") missed by context verifier.
- Split-line instruction cue not recovered across newline.

## V4.2 gaps measured then closed in V4.3
- OCR benchmark: V4.2 missed `v43_rotated_scan_attack`, `v43_mixed_pdf_attack` and had extraction OK
  31/39 -> V4.3
  32/39.
- PHI benchmark: V4.2 leak documents 20 -> V4.3
  0 (112 synthetic documents).
- Agent: V4.2 reference result is in `results/v4.2/agent_simulation_locked.json`;
  V4.3 adds ticket authorization, destination checks and strict response validation.

## Residual risks
- Heuristic bypasses remain possible for novel phrasings, languages, encodings and
  layouts not represented in synthetic data.
- PHI detector has 16 false-positive entities and can miss unseen formats.
- Quoted benign policy text may be held for review (residual FLAG).
- OCR quality and optional dependencies limit availability; failure is closed by design.
- Agent simulation uses mock tools; production requires OS/network sandboxing and audit.
- No claim of HIPAA compliance, clinical safety or production readiness is made.
