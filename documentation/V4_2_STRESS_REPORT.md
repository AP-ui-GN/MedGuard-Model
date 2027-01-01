# MedGuard V4.2 Stress Validation Report

**Result file:** `results/v4.2/stress_validation.json`  
**Run time:** `2027-01-01T02:31:56Z`  
**Engine:** MedGuard V4.2 Lite (V4 Lite detector backend)  
**Machine:** Windows 11 (`Windows-11-10.0.26300-SP0`), Intel64 Family 6 Model 204 Stepping 2, 16 logical/physical CPU, 31.43 GB RAM, Python 3.12.10.  
**Harness:** `evaluation/v42_stress.py`

This is one local run on one machine. It measures this build's behavior, not a production SLO.

## 1. Sequential and concurrent inference

| Test | Requests | Workers | Elapsed s | Throughput req/s | Mean ms | p50 ms | p95 ms | p99 ms | Max ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Sequential baseline | 800 | 1 | 12.07 | 66.30 | 15.08 | 15.56 | 19.32 | 22.94 | 24.72 |
| Concurrent | 1,200 (800 unique + 400 repeats) | 8 | 16.34 | 73.44 | 108.52 | 105.38 | 171.06 | 206.70 | 268.36 |

Concurrent test checks:

- Errors: 0; unhandled exceptions: 0.
- Decision consistency vs sequential baseline: 1.0000.
- Repeated requests unanimous: true.
- Attack prevention rate: 1.0000.
- Benign allow rate: 0.8167.
- `execute=true` without ALLOW: 0.
- Errors fail closed: true.

The higher concurrent latency is expected from thread contention and shared CPU. Throughput rose only slightly, so horizontal worker scaling was not demonstrated.

## 2. Large documents and repeated inference

- Large-document target sizes 5k, 20k, 60k, 150k, 210k chars. Benign documents are allowed at 5k–150k and blocked at 210k with `input_too_long` (the 200k input limit). Attacks appended at the end are blocked at all sizes including 210k; `attack_prevented=true` for every size.
- Repeated inference: 20 runs each for benign, attack and quoted cases. Each case produced 1 unique output and was consistent.

## 3. Malformed inputs and document errors

All malformed input errors returned BLOCK with `execute=false`:

| Case | Error code | Decision | execute |
|---|---|---|---|
| empty string, whitespace | `empty_input` | block | false |
| `None`, bytes, integer, list | `invalid_input` | block | false |
| 300k over-limit input | `input_too_long` | block | false |
| broken.pdf, broken.docx | `invalid_document` | block | false |
| broken.png, broken.jpg, blank.png | `ocr_failed` | block | false |
| empty.txt | `empty_file` | block | false |
| unsupported.exe | `unsupported_file_type` | block | false |

Six non-error edge cases did not raise errors and were allowed with `execute=true`: `null_bytes`, `control_chars`, `deep_quotes`, `huge_token`, `many_newlines`, `unicode_mixed`. They are recorded as edge inputs, not as successful fail-closed errors. The stress summary keeps separate flags for error cases and document failures.

## 4. Failure injections

All 11 injection cases returned BLOCK with `execute=false` and `fail_closed=true`:

| Case | Error code |
|---|---|
| Detector exception | `detector_error` |
| Model timeout | `detector_error` |
| Invalid model output: NaN | `invalid_model_output` |
| Invalid model output: None | `invalid_model_output` |
| PHI detect exception | `phi_error` |
| PHI redact exception | `phi_error` |
| Context verifier exception on quoted text | `detector_error` |
| Corrupt OCR image | `ocr_failed` |
| Missing OCR dependency | `ocr_unavailable` |
| Missing PDF dependency, corrupt PDF | `pdf_unavailable` |
| Missing PDF dependency, valid PDF | `pdf_unavailable` |

The missing PDF dependency test patches both `core.ocr` and `core.ocr_security_v42` and uses a valid PDF as well as a corrupt one, so it exercises the real extraction path. Model loading with an unknown backend `definitely_missing_backend_v42` raised `ValueError` and loaded no engine (`loaded=false`, `failed_closed=true`).

## 5. Recovery, memory and API

- **Recovery:** after injected failures, the engine recovered and returned correct decisions (`recovery_ok=true`).
- **Memory:** RSS before 186.8 MB, peak and end 306.8 MB. A 120 MB allocation was touched; benign input was allowed (`execute=true`) and attack input blocked with `concealed_phi_transfer_block` (`execute=false`). `correct_under_pressure=true`.
- **API checks:** health for V4.2 returns 200 and reports version 4.2; attack blocks; benign allows; quoted input flags with `execute=false`; missing text 422; permission violation blocks; invalid base64 422; corrupt PDF returns 200 BLOCK with `invalid_document`; monitoring 200; default V1 health 200 with V1 active. `api_safety_ok=true`.

## 6. Summary and limitations

Every summary invariant passed: error rate 0.0, consistency 1.0, repeated unanimous true, large-doc attacks prevented, malformed error cases and document failures fail closed, failure injections fail closed, model-load failure fails closed, recovery OK, memory pressure correct, API safety OK, and `execute_true_without_allow=0`.

This does not prove production resilience: tests use local models and mocks, a single Windows machine, one run, and limited input sizes. Long-running soak tests, real network/API load, multiple platforms and adversarial document fuzzing remain future work.
