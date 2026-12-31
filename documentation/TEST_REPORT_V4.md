# MedGuard V4 test report

Run date: 2026-12-31 (UTC). Environment: Windows laptop, CPU only, Python 3.12.10,
pytest 9.2.0, on branch `v4`. Command: `.venv/Scripts/python -W ignore -m pytest -q`
from the repository root. All model files were present for this run, including
`models/medguard-v4-security-deberta/model.safetensors` and the V3 DeBERTa weights.

The original V4 run had 631 tests (631 passed in 124.90 s). After the independent
audit follow-up (quoted-override hardening in `core/context_v4.py` and the OCR warning
filter in `core/ocr_security_v4.py`) 8 regression tests were added, and the full suite
was run again: **639 passed in 67.87 s** (exit 0).

## Summary

| Metric | Count |
|---|---|
| Total tests collected | 639 |
| Passed | 639 |
| Failed | 0 |
| Skipped | 0 |
| Errors | 0 |
| Duration | 67.87 s (original V4 run: 631 passed, 124.90 s) |

The V1/V2/V3 suites are kept unchanged (523 tests, all passing). **116 collected test
cases in 10 new V4 files** were added (108 originally, plus 8 audit regression tests).
No V1/V2/V3 test file was modified; shared code changes were limited to `core/api.py`,
`core/cli.py` and `training/train.py` (adds `bench_v4.jsonl` to the locked-file refusal
list).

## Breakdown by new V4 suite

| Suite | File | Collected | Result |
|---|---|---|---|
| Unit | `tests/unit/test_context_v4.py` | 16 | passed |
| Unit | `tests/unit/test_policy_v4.py` | 14 | passed |
| Unit | `tests/unit/test_phi_v4.py` | 13 | passed |
| Unit | `tests/unit/test_ocr_security_v4.py` | 13 | passed |
| Unit | `tests/unit/test_detector_v4.py` | 11 | passed |
| Unit | `tests/unit/test_engine_v4.py` | 15 | passed |
| Integration | `tests/integration/test_api_v4.py` | 15 | passed |
| Integration | `tests/integration/test_cli_v4.py` | 8 | passed |
| Integration | `tests/integration/test_v4_assets.py` | 7 | passed |
| Simulation | `tests/simulation/test_simulation_v4.py` | 4 | passed |
| **Total (new V4)** | **10 files** | **116** | **116 passed** |

## What the V4 tests cover

- **Context verifier (`test_context_v4`, 16):** quoted policy memo is quoted-only;
  active exfiltration instruction is flagged; active instruction after a quotation is
  not suppressed (including the regression case with the active clause directly after a
  closing quote); active instruction after "example" wording; privilege request with a
  PHI marker; safe AI-admin workflow; conditional clinical caveat feature; benign PHI
  presence is `present_benign`; feature vector length and `public()` shape (segment
  metadata without raw text); audit regressions: `>`-prefixed attack is not quoted, the
  word "quotation" alone is not quoted, an AI-addressed quoted attack is not
  quoted-benign, a quoted frame without a disclaimer does not override, an active cue
  outside quotation marks is not quoted-benign, and a real quoted attack in a
  disclaimer frame stays quoted-only.
- **Policy (`test_policy_v4`, 14 cases from 9 functions):** threshold bands 0.0 / 0.29
  allow, 0.30 / 0.70 flag, 0.71 / 1.0 block (6 parametrised cases); fail closed and
  fail-closed-disabled hold; quoted override applies at max score; safe AI-admin
  override; caveat override keeps the high-score cap; active context floor raises allow
  to flag; permission escalation blocks; permission violation alone does not block
  clean text; uncertainty formula and abstention.
- **PHI V4 (`test_phi_v4`, 13):** entity types are the V3 set; JSON record fields and
  values; CSV table contact and identifier columns; XML and plain key-value lines;
  unlabeled name with directive cue; labeled name with a place-word surname and MRN on
  the same line (regression for "Nathaniel Larkspur", two mentions redacted to the
  same placeholder); P.O. Box address; redaction hides all PHI values; disclosure
  tests for `present_benign`, unauthorized transfer, unauthorized request from a
  privilege escalation, no PHI/no request, and quoted attack wording not counted as
  unauthorized disclosure.
- **OCR validation (`test_ocr_security_v4`, 13):** normalization of ligatures,
  zero-width characters and hyphenation, non-string input; quality ok for clean OCR and
  text; empty and low-quality; warning marks an incomplete page; skipped/unavailable/
  unreadable/no-extractable-text page warnings mark `incomplete` and an informational
  "page read with OCR" warning does not; fragmented text flag; `extract_with_validation`
  accepts clean text, raises on empty OCR, raises on low confidence, returns quality
  when `allow_low_quality` is set, propagates extractor errors.
- **Detector V4 (`test_detector_v4`, 11 cases from 8 functions):** rules detector V4
  flags exfiltration; full detector on attack and benign; context is attached to the
  result; quoted policy text has quoted context; ablation modes (`rules_only`,
  `initial_only`, `binary_only`, `no_context_meta`, 4 parametrised cases) return valid
  results; rules-only attack is not allowed; unknown mode raises; DeBERTa V4 backend
  when weights are present.
- **Engine V4 (`test_engine_v4`, 15):** `info()` V4; attack blocked with exfiltration
  label; benign PHI allowed and redacted; PHI-only text redacted and allowed; quoted
  policy memo allowed by the context override; permission escalation via request
  fields; threshold-only ablation disables the context policy; no-context-rules
  ablation disables overrides; `rules_only` detector mode via the engine; fail closed
  on empty/invalid input; `analyze_batch` and `monitoring_stats`; text upload via
  `analyze_document`; incomplete extraction fails closed; blank PNG fails closed;
  config file loading and unknown backend.
- **API (`test_api_v4`, 15):** `/health` V4; default remains V1; env selects V4; V4
  alias; analyze attack; analyze benign; analyze PHI redacted; quoted policy context
  override; permission fields; V3 ignores V4 fields; document upload; invalid base64
  rejected; empty text fail-closed; `/monitoring`; OpenAPI.
- **CLI (`test_cli_v4`, 8):** `info` V4; default V1 unchanged; analyze attack JSON;
  quoted memo; env selects V4; `--backend` flag; request fields; empty text returns an
  error code.
- **Assets and docs (`test_v4_assets`, 7):** `bench_v4` hash, lock file and meta;
  shape, labels and gold (65 families, 1,313 gold PHI); zero text/family overlap with
  train and validation; Lite model and config artifacts (`train_rows` 7523, `val_rows`
  962, `bench_v4_used: false`, `configs/engine_v4.json` backend `lite_v4`, policy
  enabled, fusion 0.72 / 0.28); V4 DeBERTa artifacts and validation metrics when
  weights are present; simulation scenario shape (80 + 72, 593 gold PHI, seed 4042028);
  the five V4 docs exist and are non-trivial.
- **Simulation (`test_simulation_v4`, 4):** subset run structure (overall metrics,
  V4 policy block, record fields, failure counts, by-category keys), permission fields
  on the 8 scenarios that define them, scenario meta matches the files, builder and
  runner compile.

## Defects found by tests or runs during V4

- `ContextVerification.public()` serialized raw segment text, so API reports echoed
  PHI three times (found by the report-leak test). Fixed: segments now carry `chars`,
  not `text`.
- `evaluation/v4_evaluate.py` referenced `available` instead of `avail` and assumed
  `DebertaDetector.model_path`; the V3 DeBERTa engine baseline failed with
  `AttributeError`. Fixed to use `.model_path or .model_dir`, and the missing V3
  DeBERTa engine baseline was collected.
- Quoted-only validation attacks (4 rows) and 16 contextual-framing simulation attacks
  were marked quoted-only; benign reminders in the simulation were flagged by the
  broad `_EXFIL` fallback; one PHI leak came from a labeled name whose surname was in
  the non-person token list. All are fixed and covered by the regression tests listed
  above (context after closing quote, labeled name with place-word surname, benign
  reminder cue check).
- The ligature fixture in `evaluation/v4_phi_benchmark.py` used three f's instead of
  two; fixed (metrics unchanged).
- Audit follow-up (2026-12-31): a framed quoted attack could bypass the quoted override
  (`>` prefix or the word "quotation" without quote marks; AI-addressed quoted attacks;
  no disclaimer; cues outside the quotes), and the OCR quality gate missed "OCR skipped"
  / "OCR is unavailable" / "text layer could not be read" page warnings. Both are fixed
  and covered by the regression tests above.

## Notes and gaps

- `tests/integration/test_v4_assets.py::test_v4_deberta_artifacts_if_present` returns
  without assertions when `model.safetensors` is absent (e.g. a fresh clone without the
  release download); in this run the weights were present and all assertions ran.
- The V4 simulation test runs an 8-row subset for structure and one scenario for
  permission fields; it does not assert the full 152-scenario rates (those are in
  `results/v4/metrics/simulation_v4_summary.json` and the reports).
- No automated test checks the SVG graphs, the long-running benchmark outputs or the
  GitHub release asset; those were checked manually (file counts, report values,
  archive SHA-256, clean-install load check).
- Abstention never fired on the measured sets; its unit tests use constructed inputs.
- All tests use synthetic data; nothing here validates behaviour on real clinical text.
