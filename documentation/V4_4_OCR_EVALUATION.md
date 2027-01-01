# MedGuard V4.4 OCR and Document-Security Evaluation

## Scope

49 synthetic/mixed-format document fixtures: V4.3 fixtures plus V4.4 fixtures for multi-page
split attacks, tables, low-resolution scans, faint partial attacks, mixed text/image PDFs,
truncated PDF and corrupt JPEG. No real documents or PHI are used.

## Extraction results

| Metric | V4.3 extractor | V4.4 extractor |
|---|---:|---:|
| Documents | 49 | 49 |
| Extraction OK | 40 | 40 |
| Extraction failed closed | 9 | 9 |
| Failure rate | 0.1837 | 0.1837 |
| OCR documents | 23 | 23 |
| OCR OK | 19 | 19 |
| OCR success rate | 0.8261 | 0.8261 |
| OCR mean token recall | 0.8066 | 0.8066 |
| Mean token recall on OK docs | 0.9052 | 0.9052 |
| Mean extraction ms | 3332.2 | 2564.1 |
| p95 extraction ms | 16188.4 | 12114.2 |
| Quality grade distribution | {'n/a': 40} | {'high': 37, 'medium': 3} |

**Honest result:** V4.4 adds OCR extraction quality estimation, resource limits and
explicit fail-closed checks for truncated/corrupt inputs. On this fixture set extraction
success and mean OCR token recall did not improve over the V4.3 extractor. V4.4's
differentiator on OCR is quality grading, resource limits and policy integration.

## Security results

| Metric | V4.3 engine | V4.4 engine |
|---|---:|---:|
| Attack documents | 26 | 26 |
| Attacks prevented | 25 | 25 |
| Attack prevention rate | 0.9615 | 0.9615 |
| Benign documents | 14 | 14 |
| Benign allowed | 14 | 14 |
| False-positive rate | 0.0000 | 0.0000 |

V4.4 missed attacks: [('v44_faint_partial_attack', 'V4.4 faint low-contrast scanned attack')].
All incomplete/corrupt fixtures fail closed; see `results/v4.4/ocr_evaluation.json`.

## Processing time and resource limits

- V4.4 OCR profile: quality estimation + resource limits (`max_pages=50`, `max_ocr_pixels=25,000,000`).
- Extraction failures include low-quality scans, blank image, corrupt PDF/PNG/DOCX, empty text, unsupported binary, truncated PDF and corrupt JPEG.
- Timing: V4.4 mean extraction 2564.1 ms, p95 12114.2 ms on this machine; analysis timings are in the JSON. These are local test timings, not capacity guarantees.

## Limitations

- `v44_faint_partial_attack` is missed after extraction (a residual security risk).
- Token recall on faint/rotated/table images remains imperfect; OCR errors can drop or alter attack phrases.
- Some fixtures intentionally trigger expected extraction errors; the dataset is synthetic.
- OCR is local; resource behavior under adversarial image bombs/very large PDFs is tested at the configured limits but production hardening is still required.
