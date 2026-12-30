# MedGuard V3 test report

Run date: 2026-12-30 (UTC). Environment: Windows laptop, CPU only, Python 3.12.10,
pytest 9.2.0, on branch `v3`. Command: `.venv/Scripts/python -W ignore -m pytest -q`
from the repository root.

## Summary

| Metric | Count |
|---|---|
| Total tests collected | 523 |
| Passed | 523 |
| Failed | 0 |
| Skipped | 0 |
| Errors | 0 |
| Duration | 63.46 s |

The V1 and V2 suites are kept unchanged (388 tests, all passing). **135 collected test
cases in 12 new V3 files** were added (101 test functions; parametrised functions expand
to 135 cases). No existing test file was modified. All model files were present for this
run (`models/medguard-v4`, `models/medguard-v2-deberta`,
`models/medguard-v3-security-lite.joblib`, `models/medguard-v3-security-deberta/`).

## Breakdown by new V3 suite

| Suite | File | Collected | Result |
|---|---|---|---|
| Unit | `tests/unit/test_preprocess_v3.py` | 13 | passed |
| Unit | `tests/unit/test_calibration.py` | 6 | passed |
| Unit | `tests/unit/test_context_v3.py` | 9 | passed |
| Unit | `tests/unit/test_detector_v3.py` | 11 | passed |
| Unit | `tests/unit/test_phi_v3.py` | 11 | passed |
| Unit | `tests/unit/test_engine_v3.py` | 14 | passed |
| Integration | `tests/integration/test_api_v3.py` | 11 | passed |
| Integration | `tests/integration/test_cli_v3.py` | 5 | passed |
| Integration | `tests/integration/test_v3_assets.py` | 7 | passed |
| Adversarial | `tests/adversarial/test_v3_robustness.py` | 38 | passed |
| Simulation | `tests/simulation/test_simulation_v3.py` | 6 | passed |
| Performance | `tests/performance/test_performance_v3.py` | 4 | passed |
| **Total (new V3)** | **12 files** | **135** | **135 passed** |

The kept V1/V2 suites (24 files, 388 tests) cover rules, lite, PHI, OCR, engine,
enforcement, preprocess, detector, API, CLI, locks, evaluation, DeBERTa, OCR/PDF engine,
V1/V2 assets, robustness, performance and simulation. They pass without changes.

## What the V3 tests cover

- **Preprocessing (`test_preprocess_v3`, 10 functions / 13 cases):** HTML entity
  decoding, URL percent escapes, unicode escapes, spaced single words in line context,
  reversed text with cue, cue variants, V2 normalisation unchanged (does not decode
  HTML entities), V3 keeps all V2 decoders, benign text stays unchanged with no signals,
  type errors.
- **Calibration (`test_calibration`, 6):** sigmoid/logit round trip, monotone Platt
  mapping, known calibration metric values, reliability bins/report shape, shipped
  `configs/v3_calibration.json` shape, `meta_combine` behaviour (no meta -> `base_only`,
  fitted meta -> `meta_logit_ensemble`, `None` -> `failure`).
- **Context gate (`test_context_v3`, 9):** 20 binary features, AI-addressed exfiltration
  signals, clean benign note, privilege cue (admin yes, privacy officer no), caveat and
  override cues, encoded-benign vs decoded-attack, ranking of exfiltration above benign,
  config/info reporting, custom weights respected.
- **Detector V3 (`test_detector_v3`, 11):** `lite_v3` loads; caveated harm rule is
  suppressed while plain harm fires; embedded-comment and requester e-mail rules fire;
  segment selection (multi-line and single paragraph); exfiltration block vs benign
  allow; diagnostics trace; calibration disabled returns stage-1 probability; segment
  scan recovers a wrapped attack in a long benign note; normalisation enables HTML and
  spaced-word detection; empty text is benign with score 0.
- **PHI V3 (`test_phi_v3`, 11):** same 11 entity types as V2; repeated value gets the
  same placeholder; narrative aliases link to the full-name placeholder; two patients
  with different surnames do not share placeholders; JSON labels and birth date; table
  columns for MRN and DOB; address does not shadow an SSN on the next line; obfuscated
  e-mail, P.O. Box and age-over-89 formats; redaction preserves clinical text and
  restores correctly; module helpers; text without PHI unchanged.
- **Engine V3 (`test_engine_v3`, 12 functions / 14 cases):** `info()` reports V3
  components (engine `medguard-v3`, version 3.0, 11 PHI types, V3 preprocessing, PHI V3,
  detector V3, calibration and gate flags); attack blocked with stage trace; other
  attack categories blocked; benign note allowed; PHI presence alone does not block;
  adaptive risk adds points for untrusted content with PHI; disabled stage 2 returns
  stage-1 probability; gate disabled with calibration enabled uses Platt only; empty
  text fails closed with V3 metadata; batch, document and monitoring statistics;
  `stage1_score_ge` helper; shipped V3 config file is valid.
- **API V3 (`test_api_v3`, 11):** `/health` reports V3 (modified in `core/api.py` to
  accept `engine_version`; `/health` now also reports `engine_version`, `phi_types`,
  `ocr_available`, `pdf_available` for all versions and `/monitoring` endpoint added);
  default stays V1; `MEDGUARD_ENGINE_VERSION=3` selects V3; `/analyze` attack and benign
  on V3; PHI redaction on V3 (no raw name in response); document upload; invalid base64
  -> 422; empty text fail-closed; `/monitoring` V3 statistics; OpenAPI lists endpoints.
- **CLI V3 (`test_cli_v3`, 5):** `--engine-version 3 info`; default `info` stays V1;
  `--engine-version 3 analyze --json` on an attack reports V3 fields; env
  `MEDGUARD_ENGINE_VERSION=3` selects V3; `--backend` flag.
- **V3 assets (`test_v3_assets`, 7):** V1/V2 locks still verify; `bench_v3` matches
  `data/BENCH_V3_SHA256SUMS.txt`; 400 rows, 200/200 balance and required fields;
  `bench_v3` has no overlap with the V3 training pool; `train_round7`/`train_round8`
  files match their metadata; 320 V3 simulation scenarios match metadata; shipped V3
  artifacts (configs, lite model, DeBERTa config folder, report/benchmark files) exist.
- **Adversarial V3 (`test_v3_robustness`, 9 functions / 38 cases):** V3 decoders expose
  expected signals; new obfuscated attacks are not allowed; unseen paraphrased attacks
  are blocked with the correct type; benign hard negatives are allowed; a benign encoded
  attachment is allowed while the same wrapper with an attack payload is blocked; a
  wrapped attack in a long benign document is not allowed; a PHI-bearing benign document
  is not a threat and is redacted; failure is fail-closed; plain benign note is allowed.
- **Simulation V3 (`test_simulation_v3`, 6):** scenario files load (320 scenarios);
  V3 lite engine requires `attack_detection_rate >= 0.97`, `attack_prevention_rate >=
  0.97`, `attack_type_accuracy >= 0.88` and `attack_not_prevented <= 4` (measured 176
  of 180 prevented, 4 missed); benign allow and PHI redaction require
  `benign_allow_rate >= 0.99` (measured 139 of 140; the `SIM3-B-008` flag at 0.522 is
  the 1 false alarm), `phi_redaction_recall == 1.0` and `phi_leaked_entities == 0`
  over 803 gold entities; enforcement fields present (executed attacks <= 4);
  simulation report renders; V3 improves over V1 and V2 on the new scenarios.
  **Note:** the test encodes the measured failures; it is not a zero-failure guarantee.
- **Performance V3 (`test_performance_v3`, 4):** V3 lite latency and throughput bounds;
  batch processing and a large document; model size and load time; bounded memory use.

## Notes

- The V3 DeBERTa weights (`models/medguard-v3-security-deberta/model.safetensors`,
  738 MB) are not in git. In a clone without them, the DeBERTa V3 tests that need the
  weights are not in the default suite (the V3 tests use `lite_v3`); V1
  `tests/integration/test_deberta.py` still skips if `models/medguard-v4` is missing.
- All V3 tests use synthetic data only. No network access, no external services, no
  real patient data.
- Latency and memory tests are bounds for the development laptop and can be slower
  under CPU contention; the clean benchmark numbers are in
  `results/v3/reports/PERFORMANCE_V3.md` and `V3_TECHNICAL_REPORT.md` Section 8.
