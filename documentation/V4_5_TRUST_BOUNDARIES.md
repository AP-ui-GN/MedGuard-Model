# MedGuard V4.5 — Trust-Boundary Diagrams

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:44:39Z from measured results; branch `v4.5-production-hardening`, commit `6a1f13eec3b5ce4d2f8cdf615dcaed2dcb52586b`.

## Diagram 1 — API request boundary

```text
Internet / caller (untrusted)
        |
        |  TLS termination MUST be provided by deployment (not built in)
        v
[Reverse proxy] --trusted only if direct peer is in trusted_proxies; X-Forwarded-For validated
        |
        v
+--------------------------- Secure API (V4.5, opt-in) ---------------------------+
| Raw-ASGI gate: header chars, duplicate headers, CL/TE framing, size, media type |
| Auth: hashed API key OR revocable signed bearer token; RBAC; shared SQLite limit|
| Guard: optional application authorization callback; exceptions deny             |
| Engine: V4.5 Lite/DeBERTa -> redacted report + action authorization binding    |
| Audit: redacted allow-listed event -> chained SQLite audit store                |
+---------------------------------------------------------------------------------+
        |                              |
        v                              v
  JSON response (redacted)       results/v4.5/audit.sqlite (tamper-evident local)
```

## Diagram 2 — Document / OCR boundary

```text
Uploaded bytes (untrusted)
   -> resource limits (bytes, pages, pixels) -> fail closed
   -> format validation (.txt/.md/.pdf/.png/.jpg/.jpeg/.docx)
   -> text-layer PDF OR OCR path:
        rotation / scale candidates -> box confidence -> suspicious-extraction check
        -> if incomplete/error/suspicious: BLOCK (never ALLOW)
   -> spacing repair ONLY on extracted text (flowed as untrusted data)
   -> V4.5 context + engine + verified PHI redaction
```

## Diagram 3 — Agent authorization boundary

```text
Document text / tool output (untrusted, data only)
        |
        v
[AgentSecurityGateV45]
  policy: explicit tool, allowed arg keys, min permission, destination allowlist
  engine decision: must be ALLOW + validated_allow + execute=true + no risk flags
  authorization service: issues single-use signed permit bound to
      request_id + document hash + args hash + tool + session_id + task_id + principal_id
        |
        v
[AuthorizedToolExecutorV45] (independent of model output)
  re-checks policy -> verifies permit signature/expiry -> atomically consumes SQLite grant
  -> audit event -> mock tool invocation (no real healthcare or network)
        |
        +--> failure (policy/auth/audit/store/replay) => DENY, zero execution
```

## Diagram 4 — Audit evidence boundary

```text
Security decision --> sanitize_audit_event (allow-list; hash-redact sensitive strings)
   -> canonical JSON -> record_hash = SHA256(seq, prev_hash, record_json)
   -> HMAC(record_hash, key) -> SQLite transaction updates anchor
   -> pruning writes signed retention floor (seq + hash)
   -> every append updates signed local marker checkpoint (store_id, seq, hash)
Verify: rebuild chain, HMAC tags, anchor, marker checkpoint, gap check, retention floor.
Local deletion or rollback of database + marker together is undetectable without an external anchor.
Limit: a local attacker with the HMAC key and full DB rewrite could forge history;
external anchoring/WORM storage is not implemented.
```
