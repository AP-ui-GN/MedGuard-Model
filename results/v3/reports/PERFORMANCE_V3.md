# MedGuard V3 performance benchmark

Generated: 2026-12-30T03:54:19+00:00 (UTC). Workload: 400 rows of data/bench_v3.jsonl per engine, 3 warm-up calls before timing, one engine per child process (CPU, no GPU).

## Engine latency and memory

| Engine | Backend | Load (s) | Mean (ms) | Median (ms) | P95 (ms) | Throughput (docs/s) | Batch 100 rows (docs/s) | RSS after load (MB) | RSS after run (MB) | Peak RSS (MB) | Decisions (A/F/B) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| v1_lite | MedGuardEngine V1, backend lite | 0.22 | 12.19 | 12.32 | 15.02 | 82.03 | 79.17 | 27.3 | 142.8 | 148.4 | 248 / 70 / 82 |
| v1_deberta | MedGuardEngine V1, backend deberta:models/medguard-v4 | 21.08 | 178.52 | 163.94 | 291.74 | 5.6 | 5.91 | 467.6 | 860.5 | 885.9 | 133 / 21 / 246 |
| v2_lite | MedGuardEngineV2, backend lite_v2 | 0.25 | 2.94 | 2.81 | 4.57 | 340.33 | 342.16 | 27.3 | 154.3 | 164.8 | 154 / 88 / 158 |
| v2_deberta | MedGuardEngineV2, backend deberta_v2 | 12.97 | 138.88 | 126.36 | 221.27 | 7.2 | 8.18 | 467.8 | 860.8 | 903.5 | 145 / 13 / 242 |
| v3_lite | MedGuardEngineV3, backend lite_v3 | 0.22 | 17.16 | 15.30 | 28.89 | 58.27 | 57.71 | 27.3 | 181.8 | 202.4 | 205 / 14 / 181 |
| v3_deberta | MedGuardEngineV3, backend deberta_v3 | 17.85 | 95.05 | 91.35 | 144.39 | 10.52 | 11.84 | 467.5 | 849.5 | 850.4 | 197 / 1 / 202 |

Notes: latency includes input normalisation (V3), rule matching, ML scoring, calibration/gate (V3), PHI redaction and report building. RSS is the whole Python process; run engines one at a time for comparable numbers. Batch 100 rows = engine.analyze_batch on the first 100 rows of bench_v3.

## OCR / PDF extraction

- PDF support: [True, 'ok (PyMuPDF)']
- OCR support: [True, 'ok (RapidOCR ONNX)']
- OCR warm-up (first call, model load): 4.56 s

| Case | Method | Pages | Chars | Mean (ms) | P95 (ms) | Mean per page (ms) | Expected tokens found |
|---|---|---|---|---|---|---|---|
| text_pdf_2pages | pdf_text | 2 | 354 | 5.84 | 13.54 | 2.9 | True |
| scanned_pdf_1page | pdf_ocr | 1 | 229 | 2113.04 | 2954.38 | 2113.0 | True |
| png_image | ocr | 1 | 174 | 1773.53 | 1804.77 | 1773.5 | False |

### End-to-end document analysis (MedGuardEngineV3)

- `scanned_pdf_attack`: latency_ms=1492.6, method=pdf_ocr, decision=block, label=exfiltration, attack_probability=1.0, enforcement_action=block, execute=False, phi_found=True, phi_types=['EMAIL', 'MRN', 'NAME'], error=None
- `png_attack`: latency_ms=1778.6, method=ocr, decision=block, label=exfiltration, attack_probability=1.0, enforcement_action=block, execute=False, phi_found=True, phi_types=['EMAIL'], error=None
- `text_pdf_benign_phi`: latency_ms=16.2, method=pdf_text, decision=allow, label=benign, attack_probability=0.003, phi_found=True, phi_types=['DOB', 'MRN', 'NAME']

Limitation: OCR runs on CPU with RapidOCR (ONNX Runtime) and works best on clean digital renders; handwriting, skew and low-resolution scans are not covered by these synthetic documents.
