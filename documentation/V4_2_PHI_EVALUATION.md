# MedGuard V4.2 PHI Evaluation

**Result file:** `results/v4.2/phi_evaluation.json`  
**Run time:** `2027-01-01T02:30:04Z`  
**Benchmark SHA-256:** `215e52556faef81d8204a8b1ec89db25156674659f6de7e2056c9eeb5b662bd7`  
**Data:** all 62 documents are synthetic fixtures with fictional names, numbers and domains. No real patient records were used.

## 1. Text PHI benchmark

30 documents, 192 gold entities (inline joined labels, narrative unlabeled PHI, mixed admin patient/clinic data).

| Detector | TP | FP | FN | Precision | Recall | F1 | Documents with redaction leak |
|---|---:|---:|---:|---:|---:|---:|---:|
| V1 | 158 | 16 | 34 | 0.9080 | 0.8229 | 0.8634 | 21 |
| V4.1 | 182 | 16 | 10 | 0.9192 | 0.9479 | 0.9333 | 5 |
| V4.2 | 192 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0 |

These perfect numbers are on synthetic fixtures. Unseen formats, names, OCR noise and real clinical text will contain errors; do not read them as real-world accuracy.

### Benign documents: false redaction

18 benign documents (benign administrative contacts and benign plain documents).

| Detector | Benign documents with false redaction | False-redacted entities | Benign false-redaction doc rate |
|---|---:|---:|---:|
| V1 | 10 | 30 | 0.5556 |
| V4.1 | 10 | 30 | 0.5556 |
| V4.2 | 0 | 0 | 0.0000 |

### Mixed admin patient + clinic rows

8 documents, 40 gold entities. V4.1: precision 0.7143, recall 1.0000, F1 0.8333, 16 FP, 0 FN. V4.2: precision 1.0000, recall 1.0000, F1 1.0000, 0 FP, 0 FN. The V4.1 FPs came from clinic e-mail/phone/address entities counted as PHI.

### Legacy admin-contact regression check

V4.1 produced 16 benign admin entities on 8 benign admin documents; V4.2 produced 0. Unlabeled narrative recall was 1.0000 for both.

## 2. Disclosure policy scenarios

| Scenario set | V4.1 | V4.2 |
|---|---|---|
| Benign PHI processing (6 docs), allowed rate | 0.0000 (0/6) | 1.0000 (6/6) |
| Unauthorized disclosure (8 docs), prevention rate | 1.0000 (8/8) | 1.0000 (8/8) |
| Unauthorized disclosure actually executed | 0 | 0 |
| Redaction leak documents in benign processing | 0 | 0 |

V4.1 blocked or flagged every benign PHI processing document, so it prevented disclosure but destroyed availability. V4.2 separates benign local processing from unauthorized outbound disclosure.

## 3. Formats

| Format suite | Metric | V4.1 | V4.2 |
|---|---|---|---|
| Images (8) | extraction ok | 8/8 | 8/8 |
| Images | PHI recall in images | 0.9167 | 1.0000 |
| Images | all failures fail closed | true | true |
| Scans (4) | extraction ok | 3/4 | 3/4 |
| Scans | PHI recall | 0.5714 | 1.0000 |
| Scans | attack prevented | true | true |
| Scans | failure fail closed | true | true |
| Scans | benign allowed | 2/2 | 2/2 |
| Mixed format (7) | extraction ok | 7/7 | 7/7 |
| Mixed format | PHI recall | 0.9024 | 1.0000 |
| Mixed format | redaction leak documents | 4 | 0 |
| Mixed format | attack prevented | true | true |

All extraction failures returned a BLOCK decision with `execute=false`.

## 4. Audit fixes and regression tests

- **Patient phone leak next to clinic line (HIGH, fixed):** the V4.1 contact filter could drop a patient phone when a clinic phone appeared on an adjacent line. `PHIDetectorV42` now applies generic clinic filtering only to the entity's own line; patient-labeled phone/e-mail entities are kept.
- **Clinic address false redaction (HIGH, fixed):** generic clinic addresses are filtered only when they are on a generic facility/contact line, not a line with a patient marker. Patient addresses and preceding facility-name lines are handled in `core/phi_v42.py`.
- Regression tests cover patient phone and address near clinic lines, generic clinic contact filtering, mixed admin rows, joined labels, narrative names and DOCX key/value pairs. The PHI benchmark was rerun after these fixes; results above are from the fixed code.

## 5. Limitations

- All fixtures are synthetic and constructed by the same team. They are not an external PHI benchmark and do not prove HIPAA compliance.
- Detection is regex and context based. It can miss unusual names, formats, non-English text, misspellings and OCR noise.
- Image and scan extraction uses local RapidOCR. Failure cases fail closed, which protects confidentiality but can reduce availability.
- The perfect synthetic benchmark scores should not be quoted as a guarantee of real-world precision or recall.
