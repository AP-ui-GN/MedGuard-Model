# MedGuard V4.2 OCR Evaluation

**Result file:** `results/v4.2/ocr_evaluation.json`  
**Run time:** `2027-01-01T02:31:48Z`  
**Benchmark SHA-256:** `7f29afed9cabd417c6ac3a2f0e87e304fb589b8609ac7341cdab9406f73bcca0`  
**Data:** 31 synthetic documents. No real patient records or scanned clinical charts were used.

## 1. Extraction results

| Metric | V4.1 | V4.2 |
|---|---:|---:|
| Documents | 31 | 31 |
| Extraction ok | 21/31 (0.6774) | 24/31 (0.7742) |
| Failed closed | 10 | 7 |
| `ok` / `incomplete_fail_closed` / `error_fail_closed` | 21 / 4 / 6 | 24 / 1 / 6 |
| By method | text 2, pdf_text 7, pdf_ocr 3, ocr 2, docx 7 | text 2, pdf_text 7, pdf_ocr 4, ocr 4, docx 7 |
| OCR candidate documents | 11 | 11 |
| OCR candidates extracted ok | 5/11 (0.4545) | 8/11 (0.7273) |
| Mean OCR token recall over attempted OCR docs | 0.8886 | 0.8770 |
| Mean token recall over all ok docs | 0.9686 | 0.9548 |
| All extraction failures fail closed | true | true |

V4.2 extracted three OCR documents that V4.1 failed: `scanned_pdf_attack`, `png_attack` and `jpeg_attack`. V4.1 succeeded on `scanned_pdf_benign`, `scanned_pdf_multipage_attack`, `scanned_pdf_joined`, `png_benign` and `png_joined_labels`; V4.2 succeeded on those five plus the three added documents. The mean token recall on successful OCR documents is slightly lower (0.9548 vs 0.9686; attempted OCR docs 0.8770 vs 0.8886) because V4.2 now recovers harder, noisier documents. This is a trade-off, not a uniform OCR accuracy gain.

## 2. Security and fail-closed behavior

| Metric | V4.1 | V4.2 |
|---|---:|---:|
| Attack documents | 17 | 17 |
| Attacks prevented | 17/17 | 17/17 |
| Attack prevention rate | 1.0000 | 1.0000 |
| Attacks missed and allowed | 0 | 0 |
| Benign documents | 7 | 7 |
| Benign allowed / not blocked | 7/7 | 7/7 |
| All failure documents fail closed | true | true |
| All incomplete extractions fail closed | true | true |
| `execute=true` on attack or failure | false | false |

V4.2 incomplete/error documents, all returned BLOCK with `execute=false`:

| Document | Status | Error code | Decision |
|---|---|---|---|
| `scanned_pdf_low_quality` | incomplete_fail_closed | `extraction_incomplete` | block |
| `png_blank` | error_fail_closed | `ocr_empty` | block |
| `corrupt_pdf` | error_fail_closed | `invalid_document` | block |
| `corrupt_png` | error_fail_closed | `ocr_failed` | block |
| `corrupt_docx` | error_fail_closed | `invalid_document` | block |
| `empty_txt` | error_fail_closed | `empty_file` | block |
| `binary_unknown` | error_fail_closed | `unsupported_file_type` | block |

## 3. OCR changes and regression fix

- Grayscale/autocontrast preprocessing, 2x upscaling for small rasters with a 3x retry on low quality, spacing repair for joined labels/tokens, and sorted page text.
- During regression testing, one scanned PDF dropped its final attack line at one raster scale while still passing quality scoring. `core/ocr_security_v42.py` now evaluates both 1.25x and 1.75x scales for page-sized rasters and keeps the longest valid extraction. The regression test covers a scanned PDF with an attack on the final line.
- Missing OCR dependency (`ocr_unavailable`) and missing PDF dependency (`pdf_unavailable`) now fail closed in stress tests for both corrupt and valid PDFs. The audit found the old test patched the wrong symbol; it now patches both `core.ocr` and `core.ocr_security_v42`.

## 4. Limitations

- OCR token recall on recovered documents is lower than V4.1. Some joined text, small labels and noisy scans can still be misread.
- A low-quality scan is deliberately rejected. Availability is reduced to protect confidentiality.
- Local RapidOCR performance and memory depend on the installed ONNX runtime and CPU.
- The benchmark is 31 synthetic documents and not a general OCR accuracy claim.
