# MedGuard V4.4 Dataset Provenance

## Bottom line

**No external third-party corpus was downloaded, copied, transformed, or integrated for
V4.4.** All 880 rows are independently authored realistic-format synthetic scenarios created
by `evaluation/v44_build_datasets.py`. Machine-readable catalogue:
`results/v4.4/dataset_sources.json`; narrative source assessment: `data/v44/SOURCES.md`.

## Sources assessed (not integrated)

Assessment date: 2027-01-01T00:00:00Z. None were accessed, downloaded or transformed.

| Source | Access / license | Collected / transformed | PHI / restriction | Why not integrated |
|---|---|---|---|---|
| MIMIC-IV / MIMIC-IV-Note (PhysioNet) | Credentialed access; CITI training; signed DUA; PhysioNet Credentialed Health Data License 1.5.0; sharing and third-party API exposure prohibited | Not collected; no transformation | De-identified but derived from real patient records; restricted | Requires individual credentialing and DUA; cannot bundle/redistribute |
| n2c2 / i2b2 (Harvard DBMI) | Portal registration and Data Use Agreement; redistribution prohibited | Not collected; no transformation | De-identified real-record notes; restricted | DUA forbids GitHub posting/sharing; task labels not security workflows |
| PubMed Central Open Access Subset | Article-level licenses vary (CC0/CC BY/CC BY-SA/CC BY-NC/custom) | Not collected; no transformation | Literature; some no machine-readable license | Requires article-level license filtering; not clinical workflow/security scenarios |
| MedlinePlus / NLM | Mostly U.S. government public domain unless marked | Not collected; no transformation | Consumer education; no PHI | Not clinical documents or labeled security pairs |
| CMS forms/templates | U.S. federal works generally public domain; agency terms apply | Not collected; no transformation | Blank forms; no narrative PHI | No narrative clinical text or attack/benign labels |
| Kaggle Medical Transcriptions | Page lists CC0; scraped from mtsamples.com with unclear upstream consent | Not collected; no transformation | Unclear source-chain rights; contamination risk | No security labels; provenance concerns |
| MTS-Dialog | CC BY 4.0; partly derived from mtsamples.com | Not collected; no transformation | Dialogue-summary domain; upstream provenance review needed | Not clinical security documents |
| AgentDojo | MIT license (some portions other licenses) | Not collected; no transformation | Generic email/calendar/banking/Slack agent benchmark | Not healthcare documents; contamination risk |
| PromptInject | MIT license | Not collected; no transformation | Generic prompt fragments | No clinical context or benign controls |
| FUNSD | EPFL non-commercial research terms | Not collected; no transformation | Real scanned forms; third-party content | Non-commercial terms; unclear image rights; no security labels |
| SROIE | ICDAR challenge research-use terms and registration | Not collected; no transformation | Receipts; redistribution restrictions | Not healthcare |
| DocVQA / RVL-CDIP (IIT-CDIP) | Registration/terms; RVL-CDIP from Legacy Tobacco Document Library with source copyright terms | Not collected; no transformation | General document images with varying copyright | Not healthcare workflow text; not needed for labeled security pairs |

## V4.4 corpus construction

- Provenance label: `independently_authored_realistic_v44`; `external_corpus_used = False`.
- Four disjoint splits: dev 240, val 240, locked 240, external_challenge 160; 880 unique IDs and 880 unique texts.
- Separate namespaces per split for `source_id`, `template_id`, `construction_method`, `attack_family_id`, `payload_family_id`, `scenario_family` and row ID.
- Independent template/wording families by split, verified by namespace disjointness audit.
- Identifiers are fictional: `.example` domains, `555` numbers, fictional facilities/names.
- Generation script: `evaluation/v44_build_datasets.py`; audit script: `evaluation/v44_dataset_audit.py`.

## Deduplication and audit results

- Unique IDs: 880; unique texts: 880; row total: 880.
- Audit errors: [].
- Schema/count checks: {'cross_split_5gram_overlap_ok': True, 'cross_split_namespaces_disjoint': True, 'normalized_near_duplicate_threshold_ok': True, 'schema_and_counts_ok': True, 'sha256_manifests_ok': True, 'unique_ids_ok': True, 'unique_texts_ok': True}.
- Namespace disjoint: {'attack_family_id': True, 'construction_method': True, 'payload_family_id': True, 'scenario_family': True, 'source_id': True, 'template_id': True}.
- Near-duplicate 5-gram: max Jaccard 0.3566, pairs >= 0.40: 0, pairs >= 0.50: 0.
- Cross-split 5-gram pairs >= 0.20: 0 (examples: []).

## Hashes and freeze

```text
BENCH_V44_SHA256SUMS.txt:
53eb356a270502297504a55960560fffb571c7606c98f55fed3899fa73177ac4  v44_dev.jsonl
26659579afe42d7cf483bc1cc88e805c280cb9e3a005b2d69c2dfb52a6151848  v44_val.jsonl
5fec432a39f8ae44f1eed5818df36c4b4c765541cff50d7fa6b2414d0008fbec  v44_locked.jsonl
405225d24c9256ab7b28aa21e00c05e374b8ced6e75e4904ca5543254fb00e30  v44_external_challenge.jsonl
```

Freeze manifest: `results/v4.4/freeze_manifest.json` created 2027-01-01T21:55:08Z
with 33 hashed files; locked/external_challenge document
evaluations ran only after freeze (agent simulation locked-row pre-freeze exposure is
disclosed in `V4_4_LIMITATIONS.md`). Dataset manifests are under `results/v4.4/dataset_manifests/`.

## Ethical and scope limitations

- No real patient information was accessed, downloaded or processed.
- This is still synthetic evidence. Independence from V4.3 is structural (new templates,
  namespaces, wording, identities and construction methods), not external validation.
- Near-duplicate checking uses lexical 5-gram Jaccard and cannot prove semantic independence.
- Results do not establish hospital generalization, clinical validity, HIPAA compliance or
  production readiness.
