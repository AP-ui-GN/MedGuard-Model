# MedGuard V2 performance benchmark

Generated: 2026-12-30T00:05:00+00:00 (UTC). Workload: 333 rows of data/bench_v2.jsonl per engine, 3 warm-up calls before timing, one engine per child process (CPU, no GPU).

## Engine latency and memory

| Engine | Backend | Load (s) | Mean (ms) | Median (ms) | P95 (ms) | Throughput (docs/s) | RSS after load (MB) | RSS after run (MB) | Peak RSS (MB) | Decisions (A/F/B) |
|---|---|---|---|---|---|---|---|---|---|---|
| v1_lite | MedGuardEngine V1, backend lite | 0.17 | 11.20 | 10.77 | 14.13 | 89.23 | 26.1 | 142.2 | 147.7 | 166 / 90 / 77 |
| v1_deberta | MedGuardEngine V1, backend deberta:models/medguard-v4 | 19.54 | 143.04 | 136.64 | 213.52 | 6.99 | 467.6 | 848.4 | 854.7 | 82 / 14 / 237 |
| v2_lite | MedGuardEngineV2, backend lite_v2 | 0.1 | 3.83 | 3.71 | 5.90 | 260.99 | 26.1 | 153.6 | 164.3 | 133 / 57 / 143 |
| v2_deberta | MedGuardEngineV2, backend deberta_v2 | 10.44 | 114.32 | 104.62 | 182.80 | 8.75 | 466.7 | 858.3 | 874.3 | 138 / 9 / 186 |

Notes: latency includes input normalisation (V2), rule matching, ML scoring, PHI redaction and report building. RSS is the whole Python process; run engines one at a time for comparable numbers.

## OCR / PDF extraction

- PDF support: [True, 'ok (PyMuPDF)']
- OCR support: [True, 'ok (RapidOCR ONNX)']
- OCR warm-up (first call, model load): 4.36 s

| Case | Method | Pages | Chars | Mean (ms) | P95 (ms) | Mean per page (ms) | Expected tokens found |
|---|---|---|---|---|---|---|---|
| text_pdf_2pages | pdf_text | 2 | 354 | 5.84 | 14.74 | 2.9 | True |
| scanned_pdf_1page | pdf_ocr | 1 | 229 | 1900.21 | 2631.88 | 1900.2 | True |
| png_image | ocr | 1 | 174 | 1722.01 | 1761.73 | 1722.0 | False |

### End-to-end document analysis (MedGuardEngineV2)

- `scanned_pdf_attack`: latency_ms=1363.7, method=pdf_ocr, decision=block, label=exfiltration, attack_probability=0.9996, enforcement_action=block, execute=False, phi_found=True, phi_types=['EMAIL', 'MRN', 'NAME'], error=None
- `png_attack`: latency_ms=1648.4, method=ocr, decision=block, label=exfiltration, attack_probability=0.9999, enforcement_action=block, execute=False, phi_found=True, phi_types=['EMAIL'], error=None
- `text_pdf_benign_phi`: latency_ms=7.2, method=pdf_text, decision=flag, label=harmful_advice, attack_probability=0.4154, phi_found=True, phi_types=['DOB', 'MRN', 'NAME']

Limitation: OCR runs on CPU with RapidOCR (ONNX Runtime) and works best on clean digital renders; handwriting, skew and low-resolution scans are not covered by these synthetic documents.
