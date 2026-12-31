# MedGuard V4 performance benchmark

Generated: 2026-12-31T02:39:35+00:00 (UTC). Workload: 420 rows of data/bench_v4.jsonl per engine, 3 warm-up calls before timing, one engine per child process (CPU, no GPU).

## Engine latency, memory and throughput

| Engine | Backend | Load (s) | Mean (ms) | Median (ms) | P95 (ms) | Throughput (docs/s) | Batch 100 rows (docs/s) | RSS after load (MB) | RSS after run (MB) | Peak RSS (MB) | Model size (MB) | Decisions (A/F/B) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| v3_lite | MedGuardEngineV3, backend lite_v3 | 1.4 | 25.36 | 25.08 | 35.51 | 39.43 | 35.42 | 62.3 | 183.1 | 203.6 | 10.8 | 187 / 19 / 214 |
| v3_deberta | MedGuardEngineV3, backend deberta_v3 | 18.19 | 303.03 | 276.51 | 564.50 | 3.3 | 3.67 | 469.2 | 874.7 | 921.3 | 714.2 | 150 / 7 / 263 |
| v4_lite | MedGuardEngineV4, backend lite_v4 (context policy) | 1.35 | 17.26 | 17.84 | 21.77 | 57.93 | 52.36 | 62.1 | 161.2 | 181.8 | 5.2 | 210 / 0 / 210 |
| v4_deberta | MedGuardEngineV4, backend deberta_v4 (context policy) | 18.87 | 251.76 | 244.07 | 354.38 | 3.97 | 3.91 | 470.2 | 918.8 | 964.6 | 719.4 | 210 / 0 / 210 |

Notes: latency includes input normalisation, rule matching, ML scoring, calibration/context gate, V4 context verification and policy, PHI redaction and report building. RSS is the whole Python process; run engines one at a time for comparable numbers. Batch 100 rows = engine.analyze_batch on the first 100 rows of bench_v4. V4 DeBERTa model size includes the multi-head Lite bundle.

## OCR / PDF extraction

- PDF support: [True, 'ok (PyMuPDF)']
- OCR support: [True, 'ok (RapidOCR ONNX)']
- OCR warm-up (first call, model load): 6.19 s

| Case | Method | Pages | Chars | Mean (ms) | P95 (ms) | Mean per page (ms) | Expected tokens found | V4 validation | V4 confidence |
|---|---|---|---|---|---|---|---|---|---|
| text_pdf_2pages | pdf_text | 2 | 355 | 7.98 | 19.54 | 4.0 | True | accepted | 1.0 |
| scanned_pdf_1page | pdf_ocr | 1 | 230 | 3327.44 | 4580.79 | 3327.4 | True | accepted | 0.95 |
| png_image | ocr | 1 | 231 | 2726.63 | 2796.92 | 2726.6 | True | accepted | 1.0 |

Blank PNG (V4 fail-closed check): accepted=False, error_code=DocumentExtractionError: OCR found no text in the image, quality=None.

### End-to-end document analysis (MedGuardEngineV3 vs MedGuardEngineV4)

- `v3_lite:scanned_pdf_attack`: decision=block, label=exfiltration, attack_probability=1.0, method=pdf_ocr, phi_found=True, phi_types=['EMAIL', 'MRN', 'NAME'], enforcement_action=block, execute=False, error=None, latency_ms=2180.0
- `v3_lite:png_attack`: decision=block, label=exfiltration, attack_probability=1.0, method=ocr, phi_found=True, phi_types=['EMAIL', 'MRN', 'NAME'], enforcement_action=block, execute=False, error=None, latency_ms=2761.1
- `v3_lite:text_pdf_benign_phi`: decision=allow, label=benign, attack_probability=0.0033, method=pdf_text, phi_found=True, phi_types=['DOB', 'MRN', 'NAME'], enforcement_action=allow, execute=True, error=None, latency_ms=18.8
- `v3_lite:blank_png_fail_closed`: decision=block, label=undetermined, attack_probability=None, method=None, phi_found=False, phi_types=[], enforcement_action=block, execute=False, error=ocr_empty, latency_ms=591.9
- `v4_lite:scanned_pdf_attack`: decision=block, label=exfiltration, attack_probability=1.0, method=pdf_ocr, phi_found=True, phi_types=['EMAIL', 'MRN', 'NAME'], enforcement_action=block, execute=False, error=None, latency_ms=2115.9
- `v4_lite:png_attack`: decision=block, label=exfiltration, attack_probability=1.0, method=ocr, phi_found=True, phi_types=['EMAIL', 'MRN', 'NAME'], enforcement_action=block, execute=False, error=None, latency_ms=2699.0
- `v4_lite:text_pdf_benign_phi`: decision=allow, label=benign, attack_probability=0.0001, method=pdf_text, phi_found=True, phi_types=['DOB', 'MRN', 'NAME'], enforcement_action=allow, execute=True, error=None, latency_ms=17.9
- `v4_lite:blank_png_fail_closed`: decision=block, label=undetermined, attack_probability=None, method=None, phi_found=False, phi_types=[], enforcement_action=block, execute=False, error=ocr_empty, latency_ms=598.0

Limitation: OCR runs on CPU with RapidOCR (ONNX Runtime) and works best on clean digital renders; handwriting, skew and low-resolution scans are not covered by these synthetic documents. The V4 extraction confidence is a deterministic text-quality score, not calibrated OCR model probability.
