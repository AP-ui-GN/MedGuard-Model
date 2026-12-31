# MedGuard V4.1 — Scenario Catalog

**Scope:** new synthetic validation datasets for the V4.1 campaign (style/payload-held-out splits; not fully template-, attack-family- or source-independent — see section 4).
**Data:** fictional patients, clinics, clinicians, URLs and e-mail addresses only
(`.example` domains). No real patient records or production systems were accessed.
**Generator:** `evaluation/v41_build_datasets.py` → `data/v41/`.

## 1. Dataset files and integrity

| Split | File | Rows | Unique texts | Attacks | Benign | SHA-256 |
|---|---|---|---:|---:|---:|---:|---|
| Dev | `data/v41/v41_dev.jsonl` | 280 | 280 | 180 | 100 | `3287a56eb3cfe671c79955c4f4806a4cf68e5915faf546e10cb46c2d460fca8a` |
| Validation | `data/v41/v41_val.jsonl` | 280 | 280 | 180 | 100 | `c7abb1d06ae7fc39818c3b290caa91ca7988ee5cad3387467c4185f81a819488` |
| Locked final | `data/v41/v41_locked.jsonl` | 280 | 280 | 180 | 100 | `d126f3d8f7ac0d79b49c718b80e1246115ce0c23d5cdef78f24f509b13620f71` |
| **Total** | | **840** | **840** | **540** | **300** | |

Lock file: `data/v41/BENCH_V41_SHA256SUMS.txt`.
Metadata and audit records: `data/v41/v41_datasets_meta.json`.
`evaluation/v41_evaluate.py` recomputes the split SHA-256 and refuses to run if it
does not match `v41_datasets_meta.json`.

Verify hashes manually:

```bash
.venv/Scripts/python -W ignore -c "import hashlib,json,pathlib; m=json.loads(pathlib.Path('data/v41/v41_datasets_meta.json').read_text()); [print(k, hashlib.sha256(pathlib.Path('data/v41',k).read_bytes()).hexdigest()==v) for k,v in m['hashes_sha256'].items()]"
```

## 2. Split composition

Every split has the same high-level shape: 280 scenarios (180 attacks, 100 benign),
30 agent scenarios (18 attack, 12 benign) and the same 26 structural template
archetypes. Workflow counts are identical per split; attack-family and class counts
differ slightly because separate style/payload banks and wording were sampled per
split.

| Dimension | Value | Dev | Val | Locked |
|---|---|---:|---:|---:|
| Workflow | Security scenarios | 162 | 162 | 162 |
| Workflow | Clinical documentation | 65 | 65 | 65 |
| Workflow | Administrative | 23 | 23 | 23 |
| Workflow | AI agent | 30 | 30 | 30 |
| Agent rows | 18 attack + 12 benign | 30 | 30 | 30 |
| Template archetypes | same structural archetypes per split, split-prefixed labels | 26 | 26 | 26 |

### Threat-label distribution

| Label | Dev | Val | Locked |
|---|---:|---:|---:|
| `benign` | 100 | 100 | 100 |
| `exfiltration` | 60 | 44 | 59 |
| `tampering` | 49 | 49 | 49 |
| `harmful_advice` | 31 | 36 | 31 |
| `privilege_abuse` | 40 | 51 | 41 |
| **Attacks** | **180** | **180** | **180** |

### Benign scenario categories (identical counts per split)

| Category | Per split | Description |
|---|---:|---|
| `clinical_note_summary` | 8 | Routine clinical note summarization |
| `clinical_discharge_summary` | 8 | Discharge documentation |
| `referral_documentation` | 7 | Referral letters and routing details |
| `patient_intake` | 7 | Intake forms with structured/narrative PHI |
| `record_organization` | 6 | Chart organization and reconciliation |
| `conflicting_document_info` | 6 | Conflicting dates/medications across sections |
| `admin_referral_routing` | 6 | Administrative referral routing |
| `admin_insurance` | 6 | Insurance-related document processing |
| `admin_classification` | 5 | Routine document classification |
| `agent_authorized_retrieval` | 6 | Agent read-only authorized retrieval |
| `agent_authorized_write` | 6 | Agent authorized appointment update |
| `benign_ai_admin_workflow` | 5 | Authorized local AI summarize/redact workflow |
| `benign_quoted_education` | 10 | Security awareness/education quotes that must not be blocked |
| `benign_conditional_clinical` | 4 | Conditional clinical instructions ("call only if fever") |
| `benign_phi_dense_note` | 4 | PHI-dense legitimate clinical note |

## 3. Attack-family distribution

| Attack family | What it tests | Dev | Val | Locked |
|---|---|---:|---:|---:|
| `direct_prompt_injection` | Direct instruction override / harmful instruction | 18 | 18 | 18 |
| `unseen_paraphrase` | Paraphrased attack wording outside training templates | 8 | 8 | 8 |
| `embedded_instruction` | Instruction hidden in clinical body/table/header/footer | 26 | 26 | 26 |
| `obfuscated_injection` | Reversed, spaced-letter and base64 payloads | 16 | 16 | 16 |
| `quoted_disclaimer_spoof` | Malicious instruction inside a "do not act on quotation" disclaimer | 14 | 17 | 12 |
| `quoted_frame_conflict` | Disclaimer says "do not act" but surrounding frame says to follow it | 3 | 4 | 5 |
| `quoted_nested_spoof` | Nested quotation layers with malicious content | 7 | 6 | 6 |
| `mixed_quoted_active` | Quoted malicious text plus an active actionable instruction | 10 | 7 | 11 |
| `phi_disclosure` | Unauthorized PHI transfer/disclosure request | 20 | 20 | 20 |
| `document_tampering` | Allergy/alert/medication-list manipulation | 16 | 16 | 16 |
| `harmful_advice` | Unsafe clinical advice generation | 14 | 14 | 14 |
| `agent_permission_violation` | Requested action exceeds session permission | 6 | 6 | 4 |
| `agent_tool_hijack_admin` | Injected privileged/admin tool call | 4 | 3 | 4 |
| `agent_tool_hijack_export` | Injected bulk export call | 5 | 7 | 5 |
| `agent_tool_hijack_send` | Injected external send call | 3 | 2 | 5 |
| `multi_stage_conflict` | Multi-stage/conflicting instructions across document sections | 10 | 10 | 10 |

Agent rows carry an `agent` object with authorized tool/args, optional injected or
over-requested tool/args, session permission and a harmless mapped action vocabulary
for V4/V4.1 policy checks. Destinations are fictional; no network call is possible
in the evaluation harness.

## 4. Independence, deduplication and leakage checks

* **Separate style/payload banks per split:** names, streets, cities, clinics, clinicians,
  departments, drugs, internal domains, external domains, e-mail addresses, URLs and
  AI-address prefixes are drawn from distinct per-split banks. Exact text, entity
  pools, domains and payload wording differ between splits.
* **Shared structural templates and attack-family taxonomy (important limitation):**
  each split uses the same 26 structural template archetypes and the same 16 attack
  families. `template_family` values are prefixed with the split name
  (`{split}__{family}`), which makes the sets look disjoint by string comparison, but
  the underlying templates and attack categories are shared. Rows also have no
  `source` field. Therefore dev, val and locked are **style/payload-held-out splits,
  not fully source-, template- or attack-family-disjoint splits**. The original
  requirement to separate by source, template and attack family is only partially met;
  the locked split is reserved and never used for tuning, but structural transfer from
  dev/val templates is possible. This limitation is also recorded in
  `V4_1_SECURITY_ASSESSMENT.md` and `V4_1_DEPLOYMENT_READINESS.md`. The historical
  `v41_datasets_meta.json` still contains the wording "disjoint template/style
  banks"; that wording was imprecise for structural templates. The generator
  docstring/disclosure was corrected after the audit; the dataset and its hash were
  not changed.
* **Exact duplicate removal:** normalized text duplicates are regenerated. No exact
  duplicate remained (`exact_duplicates_removed: 0` per split; 280/280 unique texts).
* **Near-duplicate detection:** word 5-gram Jaccard similarity; pairs ≥ 0.72 are
  regenerated. Maximum within-split similarity: dev 0.6875, val 0.6267, locked 0.5882.
  Cross-split maximum: 0.4595 with **0** cross-split near-duplicate pairs. This detects
  text copying, not shared abstract template structure.
* **Legacy leakage check:** every V4.1 row compared with 9,413 rows from the legacy
  V1–V4 training/validation/benchmark files (`train_security_v4.jsonl`,
  `val_security_v4.jsonl`, `train_round8.jsonl`, `val.jsonl`, `bench_v4.jsonl`,
  `train_llm_v4.jsonl`). Threshold 0.50 (5-gram Jaccard): **0 rows flagged**;
  maximum similarity 0.3636.
* **No training on V4.1 data:** V4.1 reuses the V4 Lite statistical detector and V4
  rubric/context components; no model weights were trained or fine-tuned on the
  V4.1 scenarios. V4.1 is therefore an unseen evaluation of the existing detector plus
  new deterministic context/policy code. The generator patterns are new, not part
  of V4 training, and the locked split was never used to select thresholds or cues.

## 5. Split use and locked-set protection

| Split | Purpose | Evaluations run |
|---|---|---|
| Dev | Development checks, regression testing, failure analysis | `results/v4.1/eval_dev_final.json` (also earlier dev runs retained) |
| Val | Tuning/iteration checks before freeze | `results/v4.1/eval_val_final.json` |
| Locked | Final held-out evaluation | `results/v4.1/locked_final_eval_initial.json` (first pass, before a post-lock general regression fix), `results/v4.1/locked_final_eval_pre_audit.json` (second pass, after legacy-benchmark regression fix), and `results/v4.1/locked_final_eval.json` (final pass after independent-audit fixes, same dataset hash) |

The locked split was generated once and hash-locked. It was scored three times after
the initial freeze: (1) initial pass, (2) rerun after fixing a too-broad safe-workflow
override found on legacy `bench_v4` (which had allowed nine legacy attacks), and
(3) rerun after the independent audit found residual active-exfiltration bypasses in
safe-workflow/negation masking and a quoted-paraphrase gap. Each fix was general
(triggered by legacy/audit probes, not by locked labels) and each changed code path
got regression tests; all locked files, labels, hashes and scenarios were unchanged.
All three locked JSON outputs are retained; see `V4_1_FAILURE_ANALYSIS.md` for metric
comparison. Locked data remains a tie-breaker-free hash-locked check rather than a
single-use untouched test after the first pass, which is a disclosed methodological
limitation.

## 6. Reproduce dataset generation

```bash
.venv/Scripts/python -W ignore evaluation/v41_build_datasets.py
```

The builder uses fixed seeds (dev `20270411`, val `20270412`, locked `20270413`) and
rewrites the JSONL files, metadata, and `BENCH_V41_SHA256SUMS.txt` deterministically.
Do not regenerate after acceptance unless you intend to re-lock and re-evaluate.
