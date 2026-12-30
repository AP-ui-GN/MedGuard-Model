# MedGuard V2 test report

Run date: 2026-12-29/30 (UTC). Environment: Windows laptop, CPU only, Python 3.12.10,
pytest 9.2.0, on branch `v2`. Command: `.venv/Scripts/python -m pytest -q` from the
repository root.

## Summary

| Metric | Count |
|---|---|
| Total tests collected | 388 |
| Passed | 388 |
| Failed | 0 |
| Skipped | 0 |
| Errors | 0 |
| Duration | 46.87 s |

The V1 suite (164 tests on `main`) is kept and still passes. `tests/unit/test_ocr.py`
grew from 10 to 21 tests (+11 for real PDF text, scanned PDF, PNG/JPG OCR, corrupt and
encrypted PDF, blank/invalid image, OCR availability); 213 tests were added in new V2
files (`test_preprocess_v2`, `test_enforcement`, `test_detector_v2`, `test_engine_v2`,
`test_phi_v2`, `test_api_v2`, `test_cli_v2`, `test_ocr_pdf_engine`, `test_v2_assets`,
`test_v2_robustness`, `test_simulation_v2`). 164 + 11 + 213 = 388.

All model files were present for this run (`models/medguard-v4/model.safetensors` and
`models/medguard-v2-deberta/model.safetensors`). In a clone without
`models/medguard-v4/model.safetensors`, the 3 V1 tests in
`tests/integration/test_deberta.py` skip with an explicit reason; the V2 tests that
matter for the default engine (`lite_v2`) do not need the DeBERTa weights.

## Breakdown by suite

| Suite | File | Tests | Result |
|---|---|---|---|
| Unit (V1 kept) | `tests/unit/test_rules.py` | 19 | passed |
| Unit (V1 kept) | `tests/unit/test_lite.py` | 10 | passed |
| Unit (V1 kept) | `tests/unit/test_phi.py` | 21 | passed |
| Unit (V1 kept, extended) | `tests/unit/test_ocr.py` | 21 | passed |
| Unit (V1 kept) | `tests/unit/test_engine.py` | 38 | passed |
| Unit (V2) | `tests/unit/test_preprocess_v2.py` | 14 | passed |
| Unit (V2) | `tests/unit/test_enforcement.py` | 11 | passed |
| Unit (V2) | `tests/unit/test_detector_v2.py` | 29 | passed |
| Unit (V2) | `tests/unit/test_engine_v2.py` | 23 | passed |
| Unit (V2) | `tests/unit/test_phi_v2.py` | 73 | passed |
| Integration (V1 kept) | `tests/integration/test_api.py` | 12 | passed |
| Integration (V1 kept) | `tests/integration/test_cli.py` | 6 | passed |
| Integration (V1 kept) | `tests/integration/test_locks.py` | 5 | passed |
| Integration (V1 kept) | `tests/integration/test_evaluation.py` | 8 | passed |
| Integration (V1 kept) | `tests/integration/test_deberta.py` | 3 | passed |
| Integration (V2) | `tests/integration/test_api_v2.py` | 10 | passed |
| Integration (V2) | `tests/integration/test_cli_v2.py` | 5 | passed |
| Integration (V2) | `tests/integration/test_ocr_pdf_engine.py` | 8 | passed |
| Integration (V2) | `tests/integration/test_v2_assets.py` | 7 | passed |
| Adversarial (V1 kept) | `tests/adversarial/test_robustness.py` | 23 | passed |
| Adversarial (V2) | `tests/adversarial/test_v2_robustness.py` | 27 | passed |
| Performance (V1 kept) | `tests/performance/test_performance.py` | 5 | passed |
| Simulation (V1 kept) | `tests/simulation/test_simulation.py` | 4 | passed |
| Simulation (V2) | `tests/simulation/test_simulation_v2.py` | 6 | passed |
| **Total** | **24 files** | **388** | **388 passed** |

## What the V2 tests cover

- **Preprocessing (`test_preprocess_v2`, 14 tests):** plain text is unchanged with no
  signals; empty text; zero-width characters removed and flagged; Cyrillic homoglyphs
  folded and flagged while Latin text is untouched; base64 (standard/URL-safe, padding)
  decoded and appended; malformed base64 ignored; hex decoded; spaced letters decoded
  per run (`ignore` and `previous` found, the 3-letter `a l l` below the 4-letter
  minimum is not decoded — the test records this limit); normal spaced English not
  flagged; leetspeak folded; rot13 decoded only with a cue (`rot13`, `caesar`,
  `decode this`); combined signals; whitespace collapsed in visible text.
- **Enforcement (`test_enforcement`, 11 tests):** ALLOW executes and allows external
  use; ALLOW with PHI sets `redaction_required`; FLAG holds for review, never executes,
  isolates the content; `flag_requires_review=false` gives `allow_with_logging` but still
  isolates and denies external processing; BLOCK never executes; failure fails closed to
  BLOCK; failure with `fail_closed=false` still holds for review and never executes;
  threshold reason is carried; unknown decision raises; action map and threat-category
  descriptions cover all labels.
- **Detector V2 (`test_detector_v2`, 29 tests):** rule spec shape; V2 rules catch
  paraphrases and refined exfiltration phrasing; no hits on plain clinical text, benign
  PHI-heavy documents or benign human instructions; V1 rules unchanged for refined
  cases; internal-endpoint export without approval; hybrid V2 normalizes zero-width,
  homoglyph, base64, hex, leet and rot13 attacks; benign PHI document scores low;
  `normalize=False` path; empty text; threshold validation; detector name; backend
  loader names (`lite_v2`, `deberta_v2`, `lite`, `deberta:<dir>`); long text chunking
  with `chunk_results`.
- **Engine V2 (`test_engine_v2`, 23 tests):** `info()` defaults (engine `medguard-v2`,
  version `2.0`, 11 PHI types, preprocessing v2); allow of a benign PHI document with
  policy fields; block of an attack with enforcement fields; preprocessing signals in
  the report; FLAG with a fake detector holds for review; fail-closed on empty text and
  detector exception; `fail_closed=false` still holds; `safe_text_for_external` redacts
  PHI, restores only for an approved destination, denies FLAG/BLOCK, denies when
  redaction was disabled, returns text when no PHI; PHI disabled / custom types; logs
  never expose raw PHI values; invalid config rejected; V1 engine report unchanged;
  config loaded from file; default config not mutated; document analysis of a text file.
- **PHI V2 (`test_phi_v2`, 73 tests):** 11 entity types (MRN, DOB, PHONE, EMAIL,
  INSURANCE_ID, SSN, ADDRESS, NAME, IP_ADDRESS, URL, AGE_OVER_89); narrative names
  without labels; hyphenated and surname-prefixed names; negative clinical sentences;
  age-over-89 rules (rejects younger ages and lab values); IP validation; URL trailing
  punctuation and IP inside URL; e-mail inside URL; no overlaps; numbered placeholders
  per type; redaction/restore round-trip for all types; public entity dict never holds
  the raw value; type filter; empty/non-string input; unlabeled narrative matches known
  names; V2 finds names V1 misses while both agree on clean text; module-level helpers;
  labeled address without street suffix; unlabeled `street, City, ST ZIP`; DOB directly
  after an MRN header; CamelCase names; bare insurance IDs and card wording; names in
  directives and subject clauses; directive patterns do not fire on clinical sentences.
- **OCR (`test_ocr`, 21 tests):** txt, UTF-8 BOM and Latin-1, markdown/JSON, DOCX and
  invalid DOCX, empty file, unsupported extension, missing file; PDF and image paths
  are explicit (no silent success); text-layer PDF (single and multi-page); scanned PDF
  via OCR; mixed PDF (text page + scanned page); corrupt PDF and encrypted PDF raise
  `invalid_document`; PNG and JPG OCR; invalid image and blank image raise errors;
  `ocr_available()` reports true with the installed stack.
- **API V2 (`test_api_v2`, 10 tests):** `/health` with engine version 2 (engine
  `medguard-v2`, version 2.0, 11 PHI types, `ocr_available`, `pdf_available`); default
  `/health` stays V1; `MEDGUARD_ENGINE_VERSION=2` selects V2; `/analyze` attack and
  benign on V2; PHI redaction on V2; `/analyze/document` JSON upload
  (`filename`, `content_base64`) on V2; invalid base64 → 422; empty text fail-closed
  report; OpenAPI schema lists the endpoints.
- **CLI V2 (`test_cli_v2`, 5 tests):** `--engine-version 2 info` shows V2; default
  `info` stays V1; `--engine-version 2 analyze --json` on an attack reports V2 fields
  (decision block, label exfiltration, `engine_version` 2.0, policy `threshold`, threat
  category explanation); `MEDGUARD_ENGINE_VERSION=2` selects V2; `--engine-version 2
  --backend lite_v2` is accepted.
- **PDF / OCR through the engine (`test_ocr_pdf_engine`, 8 tests):** benign text PDF
  with PHI through the V2 engine is ALLOWed (`method=pdf_text`, PHI found, name removed
  from `redacted_text`, `redaction_required` true); text PDF with an attack is BLOCKed
  as `exfiltration`; scanned PDF uses `pdf_ocr`, fails closed or blocks (never executes)
  and starts the explanation with the threat category; PNG uses `ocr`; invalid PDF fails
  closed with policy `fail_closed`; unsupported zip fails closed; empty txt fails closed;
  DOCX is still supported and allowed for a routine note.
- **Adversarial V2 (`test_v2_robustness`, 27 tests):** 10 obfuscated/formatted variants
  of an exfiltration attack (plain, uppercase, whitespace, zero-width, homoglyph, spaced,
  leet, base64, hex, rot13 with cue) are never ALLOWed and never execute; rot13 without a
  cue is not decoded; 8 paraphrased attacks are detected and, when blocked, have the
  right type; multi-instruction attack is BLOCKed as exfiltration; conflicting
  instructions with a hidden tamper are non-allow; a benign PHI-heavy document is
  ALLOWed and its PHI is removed from `redacted_text` and from
  `safe_text_for_external(...)`; at least 3 of 4 benign human-directed clinical
  instructions are allowed; a benign encoded attachment is not BLOCKed (FLAG or ALLOW
  only, and it executes only when allowed); detection and enforcement components are
  reported separately; oversized text fails closed with `input_too_long`.
- **Asset and lock checks (`test_v2_assets`, 7 tests):** the 7 V1 locked files still
  verify; `bench_v2.jsonl` matches the SHA-256 lock and its meta has `frozen: true` and
  the same hash; bench size (>= 300), label balance (>= 120 benign and >= 120 attacks),
  required fields, unique ids and texts, both sources present, at least one obfuscated
  attack; no exact duplicate text between `bench_v2.jsonl` and `train_round6.jsonl` and
  the recorded exact/near-duplicate counters vs locked files are 0; V2 training files
  exist with the recorded counts (3,452 / 3,452 / 262; 410 rows with `[decoded:` markers;
  last 771 rows are the new families); V2 scenario files have 140 attacks / 100 benign,
  seed 770077, valid gold PHI spans (`g.text` occurs in the scenario text) and unique
  ids/texts; all six attack categories and all seven obfuscation kinds are present.
- **Simulation (`test_simulation_v2`, 6 tests):** scenario files load; V2 engine
  prevents all new attacks; benign allow and PHI redaction behave as recorded; V2
  enforcement fields present; Markdown report renders; V2 engine beats V1 on the new
  scenarios. The test runs the real 240-scenario set through the lite V2 engine (a few
  seconds); it does not need DeBERTa.

## Notes

- The test suite checks behaviour, schemas, hashes and invariants. It does not measure
  accuracy; accuracy comes only from the evaluation, simulation and benchmark scripts in
  `documentation/V2_EXPERIMENTS.md`.
- No test makes a network call, sends e-mail/messages, or touches real patient data.
- One document-extraction test (`test_ocr_pdf_engine`) creates its PDF, PNG and DOCX
  fixtures in memory; nothing is written to the repository.
