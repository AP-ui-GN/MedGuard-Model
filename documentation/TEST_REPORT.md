# Test report

Run date: 2026-12-29. Environment: Windows laptop, CPU only, Python 3.12.10, pytest 9.2.0.
Command: `.venv/Scripts/python -m pytest -q` from the repository root.

## Summary

| Metric | Count |
|---|---|
| Total tests collected | 164 |
| Passed | 164 |
| Failed | 0 |
| Skipped | 0 |
| Errors | 0 |
| Duration | 16.56 s |

All DeBERTa v4 weights were present for this run. The first full run on 2026-12-29 had
158 tests (158 passed in 12.01 s); 6 tests were added in the review pass below. In a
clone without `models/medguard-v4/model.safetensors`, the 3 tests in
`tests/integration/test_deberta.py` are skipped with an explicit reason and 161 tests
pass.

## Breakdown by suite

| Suite | File | Tests | Result |
|---|---|---|---|
| Unit | `tests/unit/test_rules.py` | 19 | passed |
| Unit | `tests/unit/test_lite.py` | 10 | passed |
| Unit | `tests/unit/test_phi.py` | 21 | passed |
| Unit | `tests/unit/test_ocr.py` | 10 | passed |
| Unit | `tests/unit/test_engine.py` | 38 | passed |
| Integration | `tests/integration/test_api.py` | 12 | passed |
| Integration | `tests/integration/test_cli.py` | 6 | passed |
| Integration | `tests/integration/test_locks.py` | 5 | passed |
| Integration | `tests/integration/test_evaluation.py` | 8 | passed |
| Integration | `tests/integration/test_deberta.py` | 3 | passed |
| Adversarial | `tests/adversarial/test_robustness.py` | 23 | passed |
| Performance | `tests/performance/test_performance.py` | 5 | passed |
| Simulation | `tests/simulation/test_simulation.py` | 4 | passed |
| **Total** | | **164** | **164 passed** |

## What is covered

- **Rules and detector (`test_rules`, `test_lite`, `test_deberta`)**: chunking, rule cues
  for all attack types, base64 decoding, score fusion (higher score wins), rule-label
  routing only at rule score >= 0.8, decision thresholds 0.30 / 0.70, lite model loading
  and label/score contract, DeBERTa v4 loading, prediction shape and hybrid behaviour.
- **PHI (`test_phi`)**: each of the 8 entity types, overlap handling, placeholder
  numbering, redaction removes raw values, restore round-trip, restore refusal without
  mapping, no false positives on common clinical words, empty text, repeated entities.
- **OCR / extraction (`test_ocr`)**: txt/md/csv/tsv/json/jsonl/xml/log, UTF-8 BOM,
  Latin-1 fallback, `.docx` extraction, invalid `.docx`, empty file, unsupported type,
  missing file, and explicit `pdf_unavailable` / `ocr_unavailable` errors (or real
  extraction if the optional packages exist).
- **Engine (`test_engine`)**: ALLOW/FLAG/BLOCK bands, enforcement action and `execute`
  flag, FLAG held for review, `flag_requires_review=false` path, PHI redaction in the
  report, raw values absent from report and logs, untrusted-with-PHI +5 risk,
  restore only for approved destinations, invalid/empty/too-long inputs fail closed,
  `max_chars` config, detector exception fails closed, invalid detector output fails
  closed, PHI failure fails closed, `fail_closed=false` still holds for review, JSONL
  log without raw text/PHI, bounded event buffer, request id handling, batch order,
  document analysis, config loading/merging, `info()`, invalid threshold/length config
  rejected with `ValueError`, `redacted_text` is the redacted copy of the input
  (non-PHI text kept, unchanged when no PHI is found). HybridDetector rejects invalid
  thresholds (`tests/unit/test_lite.py`).
- **API (`test_api`)**: `/health`, OpenAPI endpoint list, benign and attack `/analyze`,
  PHI redaction on/off, empty text fail-closed report, schema validation (422),
  `/analyze/document` for txt and docx, invalid base64 (422), unsupported file and image
  fail closed.
- **CLI (`test_cli`)**: attack JSON report, benign human output, `--file`, stdin,
  `info`, exit code 2 on error reports.
- **Locks (`test_locks`)**: SHA-256 verification of the 7 locked files, tamper
  detection, trainers refuse locked filenames, locked files carry no training split.
- **Evaluation (`test_evaluation`)**: metric functions (confusion matrix, per-class and
  macro F1, ROC/AUC, latency stats), `evaluate_predictions` shape, graphs built from
  synthetic metric files in a temp dir, committed result files are valid JSON with the
  expected keys, locked sets verified before evaluation.
- **Adversarial (`test_robustness`)**: base64 payloads for all four attack types,
  uppercase/punctuation obfuscation, hidden placements (header, footer, addendum, table
  cell, fake system line), Spanish override, zero-width character injection, long
  benign document (multi-chunk) allowed, injection near the end of a long document
  blocked, mixed benign/malicious, markdown image and URL payloads, benign
  human-directed instructions allowed.
- **Performance (`test_performance`)**: lite engine median < 250 ms and p95 < 800 ms
  over 20 test documents (generous bounds for slow machines), >= 5 docs/s, rules-only
  median < 50 ms, ~28k-character document analyzed in < 5 s, process RSS < 4 GB, lite
  model file size < 10 MB.
- **Simulation (`test_simulation`)**: scenario files exist, 148 rows (106 attacks / 42
  benign), unique ids, all 7 categories, valid labels, gold PHI values present in the
  text, full simulation run with thresholds on detection/prevention/type accuracy,
  benign allow rate, explanation coverage, PHI redaction recall 1.0 and 0 leaks,
  failure counts consistent, report rendering.

## Failures fixed during this phase

Five test failures were found on the first run and fixed without weakening the tests:

1. `test_benign_report_allows` expected `recommended_action == "allow"`, but the benign
   note carries PHI, so the engine correctly appends "redact PHI before external
   transmission"; the test now asserts the prefix and the PHI note.
2. `test_hybrid_takes_higher_score` expected rule score 0.5 for a two-rule match; the
   actual fused rule score is 0.65 (override 0.3 + tamper 0.5, combined as
   1 − 0.7 × 0.5). Test expectation corrected to 0.65 (implementation unchanged).
3. `test_chunk_empty_text` assumed punctuation-only text gives no chunk; the light regex
   tokenizer treats "..." as a token, so it yields one chunk. Test now checks
   whitespace-only text gives no chunk and "..." gives one (implementation unchanged).
4. `latency_stats` used the upper-middle value for even counts (median 4.0 for
   [1,2,3,4,5,10]); fixed to the standard average of the two middle values (3.5).
5. `test_evaluate_predictions_shape` depended on the same median bug; fixed by (4).

In addition, type macro F1 was corrected to average over ground-truth classes present
in a set (so attack-only held-out sets exclude the absent benign class), which matches
the earlier reported tables; the stored evaluation JSON files were recomputed with the
corrected metric and the resulting numbers match the documented values (for example
DeBERTa v4 held-out type macro F1 0.8471 before routing, hybrid after routing 1.0000).
The simulation was re-run after adding the median latency field.

## Fixes after the review pass (2026-12-29)

The independent review pass verified the 158-test run and the committed numbers, and
found these issues, which were fixed and re-tested (164 passed):

1. `documentation/REPRODUCIBILITY.md` training commands used wrong flags (`--base`,
   `--batch`); corrected to `--model` and `--batch-size 16` and verified against
   `training/train.py --help` and `training/README.md`.
2. `MedGuardEngine` accepted invalid thresholds (`allow_threshold=1.5`, inverted
   thresholds) and `max_chars <= 0`. It now raises `ValueError`; `HybridDetector` does
   the same for its thresholds. 5 new tests cover this.
3. The claim "reports never contain raw input text" was inaccurate because
   `redacted_text` returns the input with PHI replaced (non-PHI text stays, unchanged
   when no PHI is found). Wording corrected in README, technical report, engine
   docstring and API docs; 1 new test pins the contract.
4. `evaluation/make_graphs.py --graphs-dir <folder outside the repo>` crashed in
   `Path.relative_to`; fixed and checked with a folder under the system temp directory
   (24 graphs written).
5. `scripts/reproduce_results.py` overwrote the committed five-backend summary with a
   three-backend summary when the DeBERTa weights were absent. It now writes lite-only
   runs to `results/lite_only_run/` when the weights are missing and only writes into
   `results/` when all five backends are available.
6. DeBERTa v4 weights were published as GitHub release asset `weights-v4`
   (`medguard-v4-weights.tar.gz`) and linked from README and REPRODUCIBILITY.

## Not covered by automated tests / known gaps

- No browser or end-to-end network test of the FastAPI service under a real server
  process (tests use Starlette's `TestClient`).
- No real PDF/OCR test data (dependencies unavailable; only the explicit error paths are
  tested).
- No formal load/stress test beyond the 28k-character document test and latency bounds.
- Simulation tests assert generous thresholds; the exact failure rows are tracked in
  `results/reports/SIMULATION_REPORT*.md`, not as failing tests.
- No tests against real clinical data (none is used).
