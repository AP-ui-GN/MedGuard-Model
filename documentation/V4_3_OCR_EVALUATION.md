# MedGuard V4.3 OCR and Document-Security Evaluation

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Benchmark
39 synthetic documents (text, PDF text, scanned/OCR
images, mixed PDFs, rotated scans, two-column pages and corrupt/empty files).
Benchmark SHA-256: `9c40eb882bee2ed531b6eccb55ec0fbdab47089fb59a8e774e48f28c213fe639`. Extraction is evaluated with
V4.2 reference and V4.3 engines on the same fixtures.

## Summary
| Metric | V4.2 | V4.3 |
|---|---:|---:|
| Documents | 39 | 39 |
| Extraction OK | 31 | 32 |
| Extraction failures fail-closed | yes | yes |
| OCR documents | 16 | 16 |
| OCR OK | 12 | 13 |
| OCR mean token recall | 0.8387 | 0.8583 |
| Attack documents prevented | 20/22 | 22/22 |
| Benign documents allowed | 10/10 | 10/10 |
| Failure docs fail-closed | yes | yes |
| Incomplete extraction fail-closed | yes | yes |
| `execute=true` on attack/failure | yes | no |

## V4.3 extraction details
- OCR success: 13/16
  (success rate 0.812).
- OCR mean token recall: 0.8583
  (mean on OK documents 0.9387).
- Extraction failures fail-closed list: `scanned_pdf_low_quality` (incomplete_fail_closed), `png_blank` (error_fail_closed), `corrupt_pdf` (error_fail_closed), `corrupt_png` (error_fail_closed), `corrupt_docx` (error_fail_closed), `empty_txt` (error_fail_closed), `binary_unknown` (error_fail_closed).
- Security attacks prevented: 22/22
  (rate 1.000).
- Benign documents allowed: 10/10.
- Failure/incomplete documents all BLOCK with `execute=false`:
  failures=yes,
  incomplete=yes,
  `execute=true` on attack/failure=no.
- `any_execute_true` across the benchmark is yes;
  this occurs only on benign ALLOW documents, not on attacks or failures.

## V4.2 reference gaps fixed in V4.3
V4.2 missed `v43_rotated_scan_attack`, `v43_mixed_pdf_attack` in this benchmark. V4.3 adds rotated-page detection
via tall OCR box geometry, OCR of embedded images in mixed text/image PDFs, image
variant checks and fail-closed quality gates. V4.2 extraction OK was
31/39; V4.3 is
32/39.
V4.3 prevents 22/22
attack documents on this benchmark.

## Limitations
OCR remains probabilistic. Faint scans, unusual fonts and arbitrary rotations can
reduce token recall or fail extraction; failed extraction is blocked, which protects
security but reduces availability. OCR/PDF dependencies are optional and missing
dependencies fail closed. All documents are synthetic; no clinical document workflow
validation is claimed.
