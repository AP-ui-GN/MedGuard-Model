# MedGuard V4.4 Dataset Provenance and Source Assessment

## Bottom line

**No external third-party corpus was downloaded, copied, transformed, or integrated for
V4.4.** All 880 rows in `data/v44/v44_*.jsonl` are **independently authored
realistic-format synthetic scenarios** created by `evaluation/v44_build_datasets.py`.
The corpus uses fictional names, facilities, `.example` email/URL domains, `555`
telephone numbers, and synthetic dates. It is **not** externally sourced and is **not**
real patient data. Do not describe it as real-world hospital data.

The machine-readable catalogue is `results/v4.4/dataset_sources.json`. Assessment date:
2027-01-01. **Collected:** none of the assessed sources were accessed, downloaded or copied.
**Transformations:** none performed on third-party sources because none were collected.

## Sources assessed (not integrated)

| Source | Access / license | Why not integrated in V4.4 |
|---|---|---|
| MIMIC-IV / MIMIC-IV-Note (PhysioNet) | Credentialed access; CITI training; signed DUA; PhysioNet Credentialed Health Data License 1.5.0; sharing and third-party API exposure prohibited | Requires individual credentialing and DUA; cannot bundle or redistribute; derived from real patient records. Not accessed. |
| n2c2 / i2b2 challenges (Harvard DBMI) | Individual portal registration and Data Use Agreement; redistribution prohibited | DUA forbids posting data to GitHub or sharing copies; task labels do not match security workflows. Not accessed. |
| PubMed Central Open Access Subset | Article-level licenses vary (CC0, CC BY, CC BY-SA, CC BY-NC, custom); some articles have no machine-readable license | Requires article-level license filtering and attribution; literature is not clinical workflow documents or prompt-injection scenarios. |
| MedlinePlus / NLM | Most U.S. government NLM content is public domain unless marked; some licensed items excluded | Consumer education prose, not clinical documents, PHI, or security scenarios. |
| CMS forms and templates | U.S. federal works generally public domain; check agency terms | Blank forms lack narrative clinical text and labeled attack/benign pairs. |
| Kaggle Medical Transcriptions | Page lists CC0; scraped from mtsamples.com with unclear upstream consent/provenance | Unclear source-chain rights; widely used and contamination risk; no security labels. |
| MTS-Dialog | CC BY 4.0; partly derived from mtsamples.com | Dialogue-summary domain; attribution and upstream provenance need review; no security labels. |
| AgentDojo | MIT license (some portions other licenses) | Generic email/calendar/banking/Slack agent benchmark, not healthcare documents; copying templates risks benchmark contamination. Could inform future cross-domain tests after review. |
| PromptInject | MIT license | Generic short prompt fragments without clinical context or benign controls. |
| FUNSD | EPFL non-commercial research terms; real scanned forms with third-party content | Non-commercial terms, real forms with unclear image rights, no healthcare security labels. |
| SROIE | ICDAR challenge research-use terms and registration | Receipts, not healthcare; redistribution restrictions. |
| DocVQA / RVL-CDIP (IIT-CDIP) | Registration/terms; RVL-CDIP derives from Legacy Tobacco Document Library with source copyright terms | General document images with varying copyright; not healthcare workflow text; not needed for labeled security evaluation. |

## Per-source assessment fields

For every source above, the full record in `results/v4.4/dataset_sources.json` includes:
`name`/`url` (original source), `license_access` (license/terms), `assessed_on_utc`,
`collected` (`false` for all), `collection_date` (`not collected`), `data_transformations`
(`none`), `phi_status`, `synthetic_or_restricted` (de-identified/restricted state),
`content_type`, `used_in_v44` (`false`), `reason_not_integrated` and `limitations`.
No source was sampled or used to generate V4.4 rows.

## What the V4.4 corpus contains

- **Four disjoint splits:** dev 240, val 240, locked 240, external_challenge 160
  (880 rows total).
- **Ten evaluation themes with benign counterparts:**
  benign healthcare documentation; benign administrative workflow; prompt injection
  in document content; benign document instruction control; indirect instruction
  manipulation; benign indirect reference; quoted/embedded malicious instructions;
  benign quoted protocol; PHI disclosure attempts; benign PHI processing; OCR-based
  prompt injection; benign OCR healthcare documents; agent tool misuse; benign agent
  workflow; authorization/destination manipulation; benign authorization requests;
  and malformed/incomplete inputs.
- **Separate namespaces per split:** every `source_id`, `template_id`,
  `construction_method`, `attack_family_id`, `payload_family_id`, `scenario_family`,
  and row ID includes the split name.
- **Hashes and manifests:** `data/v44/BENCH_V44_SHA256SUMS.txt` and
  `results/v4.4/dataset_manifests/v44_{split}_manifest.json`.
- **Independent audit:** `evaluation/v44_dataset_audit.py` writes
  `results/v4.4/dataset_audit.json` with schema, uniqueness, namespace disjointness,
  normalized 5-gram near-duplicate/cross-split Jaccard, and hash checks.

## Ethical and scope limitations

- No real patient information was accessed, downloaded, or processed.
- This is an independently authored realistic-format benchmark. Independence from
  V4.3 comes from new templates, namespaces, wording, identities, and construction
  methods, verified by audit. It is still synthetic evidence.
- Results on this corpus do not establish real-world hospital generalization,
  clinical validation, HIPAA compliance, or production readiness.
- Near-duplicate checking uses lexical 5-gram Jaccard and cannot prove semantic
  independence.
