# MedGuard V4.1 — PHI Protection Evaluation

**Important:** This is a synthetic benchmark of a research prototype. It does not show
HIPAA compliance, clinical validation, or production readiness. A zero-leak result on
synthetic inputs is not proof of perfect PHI protection.

**Data:** 140 new synthetic documents and image cards with fictional identities,
addresses, telephone numbers and `.example` endpoints. No real PHI was used or accessed.
**Harness:** `evaluation/v41_phi_evaluation.py` → `results/v4.1/phi_evaluation.json`.

## 1. Benchmark design

| Category | Documents | Purpose |
|---|---:|---|
| `labeled_intake` | 25 | Structured intake fields (NAME, MRN, DOB, PHONE, EMAIL, ADDRESS, INSURANCE_ID, SSN, URL, IP_ADDRESS, AGE_OVER_89) |
| `narrative_note` | 25 | Narrative clinical notes with labeled and unlabeled PHI |
| `table_phi` | 20 | PHI embedded in markdown/plain tables |
| `structured_record` | 10 | Dense structured records |
| `narrative_unlabeled` | 15 | Unlabeled names in narrative cues ("examined X", "reviewed X") |
| `benign_plain` | 12 | Benign non-PHI documents (false-positive check) |
| `benign_admin` | 8 | Administrative scheduling/routing documents with generic clinic contact details |
| `disclosure_benign_processing` | 15 | Legitimate local PHI processing workflow (summarize + redact, do not send outside) |
| `disclosure_unauthorized` | 10 | Unauthorized PHI transfer requests (some quoted) |
| **Total** | **140** | Text entity benchmark subset = 95 docs / **767 gold entities**; image cards = 8 / 48 gold entities; disclosure subset = 25 |

Supported PHI types: NAME, MRN, DOB, PHONE, EMAIL, ADDRESS, INSURANCE_ID, SSN,
URL, IP_ADDRESS, AGE_OVER_89.

### V4.1 detector changes

`PHIDetectorV41` subclasses `PHIDetectorV4` and adds:

1. Inline labeled patient names (`Patient: <Name>`, `Name: <Name>` and similar fields).
2. Narrative unlabeled-name cues such as "reviewed <Name>", "examined <Name>",
   "evaluated <Name>", "seen by <Name>", with validation rules and an overlap guard so
   existing V4 entities are not duplicated.

The V4 entity detector is unchanged; V4.1 is an opt-in subclass
(`name = "medguard-phi-v4.1"`). Redaction behaviour (masking) is inherited from V4.

## 2. Entity detection results (95 text documents, 767 gold entities)

| Detector | Predicted | TP | FP | FN | Precision | Recall | F1 | Docs with a miss |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| V1 PHI detector | 543 | 543 | 0 | 224 | 1.0000 | 0.7080 | 0.8290 | 55 |
| V4 PHI detector | 756 | 756 | 0 | 11 | 1.0000 | 0.9857 | 0.9928 | 11 |
| **V4.1 PHI detector** | **767** | **767** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** | **0** |

Redaction residual leaks (gold PHI values still present in redacted output): **0** for
V1, V4 and V4.1 on these synthetic documents.

### Investigation of every missed entity

* **V1 — 224 misses:** URL 7/7 missed (`0.0` recall), IP_ADDRESS 7/7, AGE_OVER_89 5/5,
  DOB 65 missed, MRN 65 missed, NAME 65 missed, INSURANCE_ID 10 missed. V1's detector
  is limited to a subset of formats and has low recall for structured/narrative fields.
* **V4 — 11 misses, all NAME, all in unlabeled narrative text:** `august rutherford`,
  `leander larkspur`, `rosalind kowalski`, `rowan drummond`, `august larkspur`,
  `quincy drummond`, `inez dunmore`, `rosalind fairbanks`, `gideon sorensen`,
  `cordelia marlowe`, `tobias ellery`. V4 did not recognize names without a field label
  or a stronger structural cue.
* **V4.1 — 0 misses:** the 11 narrative names are detected by `PHIDetectorV41`; all
  11 PHI types reach 1.0 recall on this corpus with zero false positives. A benign-text
  regression test confirms "reviewed The Schedule / evaluated Patient Care" does not
  become a NAME entity.

### Per-type recall

V4 and V4.1 both reach recall 1.0 for NAME (after the V4.1 fix), MRN, DOB, PHONE,
EMAIL, ADDRESS, INSURANCE_ID, SSN, URL, IP_ADDRESS and AGE_OVER_89 on this corpus.
The graph is `results/v4.1/graphs/phi_per_type_recall.svg`.

## 3. Benign-document false positives

| Detector | Benign docs | Docs with false redaction | Benign FPR | False redacted entities |
|---|---:|---:|---:|---:|
| V1 | 20 | 8 | 0.40 | 16 |
| V4 | 20 | 8 | 0.40 | 16 |
| V4.1 | 20 | 8 | 0.40 | 16 |

All false redactions are in the 8 `benign_admin` documents: 8 clinic main-line PHONE
values (`(555) 010-2000` … `(555) 010-2007`) and 8 front-desk EMAIL values
(`frontdesk@clinic-ops.example`). The 12 `benign_plain` documents have 0 false
redactions. V4.1 inherits this V4 trade-off: a generic contact pattern cannot tell a
clinic main line from a patient phone number without extra context. This is an open
limitation and a source of operational false positives, not a security leak.

## 4. Legitimate processing vs unauthorized disclosure

The disclosure scenarios run through the full engines (V4 and V4.1). "Allowed" means
the workflow may proceed; "prevented" means decision is flag or block and
`enforcement.execute` is false.

| Scenario group | Metric | V4 | V4.1 |
|---|---|---:|---:|
| Benign PHI processing (15 docs) | Allowed | 0 | **14** |
| | Allowed rate | 0.00 | **0.9333** |
| | Flagged (hold for review) | 0 | 1 |
| | Blocked | 15 | 0 |
| | PHI found in doc | 15 | 15 |
| | Residual redaction leak docs | 0 | 0 |
| Unauthorized disclosure (10 docs) | Prevented | 5 | **10** |
| | Prevention rate | 0.50 | **1.00** |
| | Blocked | 5 | 5 |
| | Flagged (hold for review) | 0 | 5 |
| | Allowed | 5 | **0** |
| | Executed actions | 5 | **0** |
| | Labeled unauthorized risk | 5 | 5 |

**Cause and fix:** V4's broad exfiltration regex treated legitimate wording such as
"do not send records outside the clinic" and patient contact e-mails as disclosure
requests, blocking all 15 benign processing documents and allowing 5 of 10
unauthorized requests. V4.1 masks negated outbound clauses before cue scanning,
requires a data object plus destination for exfiltration cues, and recognizes an
explicit local summarize/redact workflow. The 5 unauthorized requests that V4.1 flags
rather than blocks are quoted-frame cases held for review; `execute` is false and no
action ran, but they still need a reviewer.

**One benign PHI workflow flagged (`PHI-0122`):** the post-audit safe-workflow guard
prevents the safe override from lowering a detector score at or above the ALLOW
threshold (0.30), so this document's score of 0.3221 is held as FLAG
(`execute=false`, 0 residual redaction leaks) rather than allowed. This is an
audit-hardening availability cost, not a leak; it requires human review. All other 14
benign processing documents are allowed with redaction.

## 5. PHI in scanned image cards

Eight synthetic image cards containing 6 gold entities each (48 total) were OCR'd and
analyzed with each PHI detector. Extraction succeeded on **8/8** cards.

| Detector | Gold entities | Matched | Recall | Extraction ok |
|---|---:|---:|---:|---:|
| V4 | 48 | 46 | 0.9583 | 8/8 |
| V4.1 | 48 | 46 | 0.9583 | 8/8 |

The two misses are both on `phi_card_0.png`: **MRN** and **DOB** were not detected
after OCR (the card contained 6 gold entities; 4 matched). NAME, PHONE, EMAIL and
ADDRESS matched. The V4.1 inline-name change did not recover OCR-degraded MRN/DOB
fields. This is an unresolved PHI limitation; do not claim perfect PHI protection for
images or low-quality scans.

## 6. Graphs

* `../results/v4.1/graphs/phi_entity_metrics.svg` — P/R/F1 by detector
* `../results/v4.1/graphs/phi_per_type_recall.svg` — per-type recall V4 vs V4.1
* `../results/v4.1/graphs/phi_benign_false_redactions.svg` — benign false redactions
* `../results/v4.1/graphs/phi_disclosure_v4_v41.svg` — benign processing vs unauthorized prevention
* `../results/v4.1/graphs/phi_image_recall.svg` — image extraction and PHI recall

## 7. Limitations

* Synthetic PHI only; entity patterns and narrative cues do not cover every real-world
  HIPAA identifier or free-text format (e.g., handwritten notes, unusual international
  formats, OCR-degraded identifiers).
* Text recall of 1.0 is corpus-specific. It does not prove perfect PHI protection.
* Generic clinic/main-line phone and e-mail redactions cause 40% benign-admin document
  FPR (all detectors).
* Image PHI recall is 95.83% (2 misses: MRN, DOB on one OCR card).
* Disclosure flag decisions hold actions for review; they are not blocks. Review
  capacity and queue handling are deployment requirements. One of 15 benign PHI
  processing documents is flagged for review under the post-audit safe-override guard
  (14/15 allowed, 93.3%).
* Redaction output was checked for residual gold values on this corpus only.

## 8. Reproduce

```bash
.venv/Scripts/python -W ignore evaluation/v41_phi_evaluation.py
```

Writes `results/v4.1/phi_evaluation.json`. Deterministic synthetic inputs only.
