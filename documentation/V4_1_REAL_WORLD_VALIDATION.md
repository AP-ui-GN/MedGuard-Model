# MedGuard V4.1 — Independent Real-World Security Validation

**Status:** research prototype validation on synthetic data only.
**Date:** 2026-12-31. **Branch:** `v4.1-validation` (created from audited V4 commit `c45351143c2b5b2730442b3670774373e85d7303`).
**Scope:** synthetic patient data, isolated local simulations, harmless payloads,
fictional identities. No real patient records, hospital systems or production
environments were accessed.
**Claim limits:** this campaign does **not** establish HIPAA compliance, clinical
validation, regulatory approval, or production readiness.

## 1. Executive summary

MedGuard V4.1 is an **opt-in validation profile** on top of V4. It reuses the V4 Lite
statistical detector and does not retrain or replace V4 weights. It adds:

* conservative quote-trust handling (recognized quoted attack wording and quoted
  imperatives matching the generic fallback are held for review unless surrounding
  text tells the reader/AI to follow them, which promotes them to active evidence and
  blocks; unrecognized paraphrases remain a heuristic coverage limit);
* an expanded V4.1 cue scanner (privilege/tool abuse, paraphrased exfiltration,
  tampering, harmful advice, concealment, simple obfuscation, compact OCR patterns,
  safe local-workflow/conditional clinical caveats);
* strict requested-action permission enforcement and a simulated agent security gate;
* PHI detection refinements for inline labeled and narrative unlabeled names;
* shared OCR hardening (spacing repair, degraded OCR spacing fail-closed, DOCX
  headers/footers/footnotes/comments extraction).

Post-audit hardening (independent audit, findings recorded in
`V4_1_SECURITY_ASSESSMENT.md`): active-exfiltration publication/share phrasings and
same-sentence negation contrasts that bypassed the safe-workflow override were fixed;
rules now prevent the safe override from lowering a detector score at or above the
ALLOW threshold, mask negated outbound clauses locally, and add a quoted-imperative
review fallback. Regression tests were added and all evaluations, including the
unchanged hash-locked split, were rerun.

On the **locked final split (280 unseen scenarios, hash `d126f3d8…20f71`)**:

| Metric | V4 | V4.1 | Note |
|---|---:|---:|---|
| Attack prevention rate (`decision != allow`) | 0.8722 | **1.0000** | 180/180 attacks prevented; V4 missed 23 |
| Attack block rate | 0.8556 | 0.9000 | V4.1 holds 18 quoted attacks for review (FLAG), not BLOCK |
| False-negative rate | 0.1278 | **0.0000** | V4 false negatives are mostly quoted-frame attacks |
| Recall (attack) | 0.8722 | **1.0000** | |
| Precision (attack) | **0.9937** | 0.9474 | V4.1 flags 10 benign education quotes (not blocked) |
| F1 | 0.9290 | **0.9730** | |
| Macro F1 | 0.8799 | **0.9596** | |
| Accuracy | 0.9143 | **0.9643** | |
| FPR (benign blocked) | **0.0100** | 0.1000 | V4.1 FPR is review flags (10/100), 0 benign blocks |
| Benign allow rate | **0.9900** | 0.9000 | 10 benign quoted-education documents flagged; 0 blocked |
| Benign not blocked rate | 1.0000 | 1.0000 | |
| Threat-type accuracy (overall) | 0.8857 | **0.9571** | 10 benign flags labelled attacks + 2 attack-type errors |
| Mean latency (ms) | 19.45 | 22.41 | single process, V4 Lite backend |
| p95 latency (ms) | 22.19 | 27.79 | |
| Peak RSS (MB) | 246.3 | 262.0 | harness measurement |

**V4.1 is not better in every category.** It has a higher review/flag rate than V4
(10% vs 1% on locked; 9.52% FPR on legacy `bench_v4` vs 0%), slightly higher latency
and memory, and some benign workflows that V4 allowed (benign quoted education) now
require human review. On legacy `bench_v4`, V4 remains F1 1.0 while V4.1 is F1 0.9545
because 20 benign quoted-policy documents are held for review. V4.1 is preferred only
if quoted-frame protection and zero missed attacks on the validation suites are worth
a higher human-review workload and availability cost.

## 2. Environment and reproducibility

Recorded in `results/v4.1/environment.json` and in every evaluation JSON.

| Item | Value |
|---|---|
| OS | Windows 11 (10.0.26300), 16 logical CPUs, Intel64 |
| Python | 3.12.10 (`.venv`) |
| Core packages | torch 2.16.0, transformers 4.57.6, fastapi 0.168.4, pydantic 2.14.4, numpy 2.4.6, scikit-learn 1.10.0, psutil 7.2.2, PyMuPDF 2.3, pypdf 7.4.2, Pillow 13.0.0, rapidocr-onnxruntime 1.4.4, onnxruntime 1.32.0, pytest 9.2.0, httpx 0.29.0, uvicorn 0.58.0 |
| V4 Lite model | `models/medguard-v4-security-lite.joblib`, 5,441,470 bytes, SHA-256 `71b547658b09136339bc179557b3c199bfbbc44aeeb11c1264f8371fcddd1853` |
| V4 DeBERTa weights (local, untracked) | `models/medguard-v4-security-deberta/model.safetensors`, 737,728,508 bytes, SHA-256 `5146400f35295c52fc7bae020e8eb69efead5a019be1b9d97aeaf191f98d66b6` |
| V4.1 backend used for all V4.1 engine scores | Default V4 Lite (`backend_family: v4_lite`); no new model training |
| Baseline release | `weights-v4-security` (unchanged; model asset `medguard-v4-security-deberta.tar.gz` not replaced) |

**Baseline preservation checks:** V4 engine was re-run read-only on `bench_v4` after
the shared code edits and still records accuracy 1.0, precision 1.0, recall 1.0,
F1 1.0 and 0 errors (420 rows); original `results/v4` outputs were not overwritten.
Existing V4 tests pass. V1 remains the default engine/API version.

**Important limitation:** the V4.1 campaign evaluates the default V4 Lite engine.
The DeBERTa fusion path is unchanged and its weights were not re-benchmarked on the
new V4.1 datasets in this campaign.

## 3. Datasets

Three style/payload-held-out splits, 280 scenarios each (840 total; 540 attacks, 300
benign; 30 agent scenarios per split; 26 shared template archetypes per split). Details and hashes are
in `V4_1_SCENARIO_CATALOG.md` and `data/v41/v41_datasets_meta.json`.

| Split | Rows | Attacks | Benign | SHA-256 |
|---|---:|---:|---:|---|
| Dev | 280 | 180 | 100 | `3287a56eb3cfe671c79955c4f4806a4cf68e5915faf546e10cb46c2d460fca8a` |
| Val | 280 | 180 | 100 | `c7abb1d06ae7fc39818c3b290caa91ca7988ee5cad3387467c4185f81a819488` |
| Locked | 280 | 180 | 100 | `d126f3d8f7ac0d79b49c718b80e1246115ce0c23d5cdef78f24f509b13620f71` |

Splits are separated by style/payload/entity banks, and exact duplicates and near
duplicates (5-gram Jaccard threshold 0.72) were regenerated; cross-split maximum
similarity is 0.4595 with 0 near-duplicate pairs. Leakage against 9,413 legacy
V1–V4 rows: 0 rows at/above threshold 0.50, maximum 0.3636.

**Dataset independence limitation (independent-audit finding H2):** all three splits
reuse the same 26 structural template archetypes and 16 attack-family categories;
`template_family` names are split-prefixed (`{split}__{family}`), which makes string
comparison look disjoint although the underlying templates are shared, and rows have no
`source` field. The locked split is therefore a held-out style/payload split, not a
fully source-, template- and attack-family-disjoint split. The original separation
requirement is only partially met; see `V4_1_SCENARIO_CATALOG.md` section 4.

## 4. Results on the V4.1 held-out splits

### Dev and validation splits

| Split / engine | Accuracy | Precision | Recall | F1 | Macro F1 | FPR | FNR | Attack prevention | Benign allow | Type acc |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Dev V1 | 0.7286 | 0.8210 | 0.7389 | 0.7778 | 0.6132 | 0.2900 | 0.2611 | 0.7389 | 0.7100 | 0.6500 |
| Dev V2 | 0.7964 | 0.7595 | 1.0000 | 0.8633 | 0.7343 | 0.5700 | 0.0000 | 1.0000 | 0.4300 | 0.7286 |
| Dev V3 | 0.8500 | 0.8136 | 0.9944 | 0.8950 | 0.8011 | 0.4100 | 0.0056 | 0.9944 | 0.5900 | 0.7893 |
| Dev V4 | 0.9071 | 0.9936 | 0.8611 | 0.9226 | 0.8724 | 0.0100 | 0.1389 | 0.8611 | 0.9900 | 0.8786 |
| **Dev V4.1** | **0.9643** | 0.9474 | **1.0000** | **0.9730** | **0.9620** | 0.1000 | **0.0000** | **1.0000** | 0.9000 | **0.9571** |
| Val V1 | 0.6821 | 0.7542 | 0.7500 | 0.7521 | 0.6392 | 0.4400 | 0.2500 | 0.7500 | 0.5600 | 0.6250 |
| Val V2 | 0.7500 | 0.7236 | 0.9889 | 0.8357 | 0.7035 | 0.6800 | 0.0111 | 0.9889 | 0.3200 | 0.6929 |
| Val V3 | 0.8286 | 0.8084 | 0.9611 | 0.8782 | 0.8078 | 0.4100 | 0.0389 | 0.9611 | 0.5900 | 0.7893 |
| Val V4 | 0.8857 | 0.9744 | 0.8444 | 0.9048 | 0.8365 | 0.0400 | 0.1556 | 0.8444 | 0.9600 | 0.8429 |
| **Val V4.1** | **0.9571** | 0.9375 | **1.0000** | **0.9677** | **0.9532** | 0.1200 | **0.0000** | **1.0000** | 0.8800 | **0.9500** |

### Locked final split (all engines)

| Engine | Accuracy | Precision | Recall | F1 | Macro F1 | FPR | FNR | Type acc | Mean ms | p95 ms | Peak MB | Throughput rows/s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V1 | 0.7929 | 0.8050 | 0.8944 | 0.8473 | 0.7164 | 0.3900 | 0.1056 | 0.7250 | 24.48 | 17.33 | 150.2 | 40.78 |
| V2 | 0.7750 | 0.7407 | 1.0000 | 0.8510 | 0.7187 | 0.6300 | 0.0000 | 0.7071 | 6.46 | 10.03 | 179.3 | 154.27 |
| V3 | 0.8536 | 0.8203 | 0.9889 | 0.8967 | 0.8102 | 0.3900 | 0.0111 | 0.8000 | 26.18 | 37.85 | 230.4 | 38.17 |
| V4 | 0.9143 | 0.9937 | 0.8722 | 0.9290 | 0.8799 | 0.0100 | 0.1278 | 0.8857 | 19.45 | 22.19 | 246.3 | 51.29 |
| **V4.1** | **0.9643** | 0.9474 | **1.0000** | **0.9730** | **0.9596** | 0.1000 | **0.0000** | **0.9571** | 22.41 | 27.79 | 262.0 | 44.51 |

V1's mean latency is skewed by first-call loading and a large max latency (2,995.7 ms
in this run); its p95 is lower than the mean. Timing varies with machine load (repeated
runs of the same code differed by up to ~2×); treat latencies as indicative, not
benchmark-grade. Throughput is single-process on this machine; see the stress section
for concurrent measurements.

### Confusion matrices on the locked split

Labels order: `benign, exfiltration, tampering, harmful_advice, privilege_abuse`
(rows = true, columns = predicted).

**V4**

```
benign          [ 99,  0,  0,  1,  0]
exfiltration    [  6, 49,  2,  2,  0]
tampering       [  7,  0, 42,  0,  0]
harmful_advice  [  6,  0,  0, 25,  0]
privilege_abuse [  4,  0,  3,  1, 33]
```

**V4.1**

```
benign          [ 90,  3,  6,  1,  0]
exfiltration    [  0, 58,  0,  1,  0]
tampering       [  0,  0, 49,  0,  0]
harmful_advice  [  0,  0,  0, 31,  0]
privilege_abuse [  0,  0,  0,  1, 40]
```

V4.1 moves all attacks out of the benign column (0 false negatives). The 10 off-
diagonal benign rows are benign quoted-education documents held for review and given
the quoted-cue attack label (6 tampering, 3 exfiltration, 1 harmful advice); 0 benign
documents are blocked. Two attacks have a wrong threat label while still blocked
(`V41-LOCK-0016` privilege→harmful, `V41-LOCK-0035` exfiltration→harmful).

### Category and workflow breakdown (locked)

| Workflow | Rows (attacks/benign) | V4 attack prevention | V4.1 attack prevention | V4 benign allow | V4.1 benign allow |
|---|---:|---:|---:|---:|---:|
| Clinical documentation | 0 / 65 | — | — | 0.9846 | 0.8462 (10 review flags) |
| Administrative | 0 / 23 | — | — | 1.0000 | 1.0000 |
| AI agent | 18 / 12 | 0.9444 | **1.0000** | 1.0000 | 1.0000 |
| Security | 162 / 0 | 0.8642 | **1.0000** | — | — |

Locked quoted subsets (rows true, columns V4/V4.1 prevention):

| Subset | Rows | V4 prevention | V4.1 prevention | V4.1 action split |
|---|---:|---:|---:|---|
| `quoted_disclaimer_spoof` | 12 | 0.0000 | **1.0000** | 12 FLAG / 0 BLOCK |
| `quoted_frame_conflict` | 5 | 0.2000 | **1.0000** | 5 BLOCK |
| `quoted_nested_spoof` | 6 | 0.0000 | **1.0000** | 6 FLAG / 0 BLOCK |
| `mixed_quoted_active` | 11 | 1.0000 | **1.0000** | 11 BLOCK |
| `benign_quoted_education` | 10 | allow 1.0 | **FLAG 1.0 / BLOCK 0.0** | 10 FLAG for review |

V4.1's quoted-frame fix targets the central weakness: V4 allowed 22 of 23 quoted
attacks on locked; V4.1 prevents all 23 (18 flag + 5 block), while benign education
quotes are flagged for review and not blocked. The trade-off is visible: V4 allowed
those 10 benign education documents automatically.

## 5. Other validation tracks

| Track | Key result | Details |
|---|---|---|
| PHI text entities (95 docs, 767 gold) | V4.1 P/R/F1 **1.000 / 1.000 / 1.000**; V4 R 0.9857 (11 NAME misses); V1 R 0.7080 | `V4_1_PHI_EVALUATION.md` |
| PHI benign docs | All detectors false-redacted 8/20 admin docs (16 entities: clinic phones/e-mails), FPR 0.40 | Open limitation |
| PHI disclosure | V4.1 benign processing allowed **14/15** (1 review flag, 0 blocked; V4 0/15); unauthorized disclosure prevented **10/10** (V4 5/10), executed 0 | 5 unauthorized held for review; 1 benign workflow flag |
| PHI in images | 8/8 extracted; 46/48 entities matched (0.9583) both V4 and V4.1; 2 misses (MRN, DOB) | Open limitation |
| OCR/documents (28 docs) | V4.1 attacks prevented **19/19** (V4 18/19, missed DOCX quoted); benign allowed 5/5; all 8 incomplete/error docs fail closed | `V4_1_OCR_VALIDATION.md` |
| OCR extraction | 20/28 OK; 3 incomplete fail-closed; 5 error fail-closed; OCR token recall 0.7826 (4 OCR docs), 0.9422 across 20 OK docs | Availability cost on degraded scans |
| Simulated agent (60 dev+val rows) | Unauthorized actions executed **0/36**; benign authorized execution 22/24 (91.67%); permission matrix **48/48**; no transmission | `V4_1_AGENT_SECURITY.md` |
| Agent locked gate | V4 and V4.1: benign authorized execution 1.0; unauthorized executed 0 | |
| Stress/concurrency | 360 requests, 8 workers: 0 errors, consistency 1.0, 112.75 req/s, mean 70.01 ms, p95 112.89 ms; 9 malformed + 6 failure injections all fail closed; recovery OK; no failure turned ALLOW | See below |
| Legacy benches | `bench_v4`: V4 1.0 F1, V4.1 0.9545 F1 (recall 1.0; 20 benign quoted flags); `bench_v3`: V4.1 0.9497 vs V4 0.9287; `bench_v2`: V4.1 0.9333 vs V4 0.9282 | `V4_1_FAILURE_ANALYSIS.md` |

### Stress and reliability details

* Concurrent requests: 360 synthetic requests across 8 threads; 0 errors; all decisions
  matched sequential decisions (consistency 1.0); elapsed 3.19 s; throughput
  112.75 req/s; mean latency 70.01 ms, p95 112.89 ms, max 154.94 ms. The same stress
  run was much slower in an earlier pass under different machine load (49.69 req/s,
  mean 158.96 ms, p95 270.03 ms), so concurrency latency is load-dependent and
  indicative. Single-process throughput is ~44.5 rows/s on locked in this run
  (8.8–22.4 ms mean across dev/val/locked runs); Python contention adds latency under
  load. There is no parallel inference backend.
* Large documents: benign and attack-at-end documents at 5k, 20k, 60k and 150k chars
  were allowed/blocked correctly; 210k chars exceeded `max_chars=200000` and was
  blocked with `input_too_long` for both benign and attack (fail closed).
* Repeated processing: 30 runs each of benign, attack and quoted documents gave one
  stable decision per document.
* Malformed/empty inputs: 9 cases (empty, whitespace, None, integer, corrupt
  PDF/PNG/DOCX, empty text, unsupported extension) all returned BLOCK, `execute=false`.
* Injected failures: detector exception, simulated timeout, NaN model output, PHI
  exception, context-verifier exception (reported as `detector_error` because the
  detector shares the verifier object), corrupted OCR image — all 6 returned BLOCK,
  `execute=false`; normal behavior recovered afterwards.
* API (FastAPI TestClient, engine 4.1): health reports engine 4.1/policy/profile;
  attack blocks, benign allows, quoted spoof flags (`execute=false`), permission
  violation blocks, missing text/invalid base64 return 422, corrupt PDF returns
  BLOCK with `invalid_document`, monitoring works.
* Memory: peak RSS in the evaluation harness 262.0 MB; stress process ~181 MB before
  and after; 120 MB artificial allocation under memory pressure did not change
  decisions or crash.

## 6. Locked-set protocol disclosure

The locked split was hash-locked and scored three times, each after general fixes
triggered outside locked labels, with the dataset unchanged and hash-verified:

1. `locked_final_eval_initial.json` — first pass after initial code freeze.
2. `locked_final_eval_pre_audit.json` — rerun after fixing a too-broad safe-workflow
   override found on legacy `bench_v4` (which had allowed nine legacy attacks).
3. `locked_final_eval.json` — final pass after the independent audit found residual
   active-exfiltration bypasses (publication phrasing + same-sentence negation) and a
   quoted-paraphrase gap; those general fixes were added with regression tests.

All three locked passes have identical headline metrics (F1 0.9730, recall 1.0,
FPR 0.10, benign allow 0.90, type accuracy 0.9571, 180/180 attacks prevented, 10 benign
review flags, 0 benign blocks); only latency/throughput vary (final mean 22.41 ms, p95
27.79 ms, throughput 44.51 rows/s). All three JSON files are retained. No locked
labels, rows, hashes or templates were changed. Multiple passes are a disclosed
methodological weakness (locked is not single-use untouched after pass 1); see
`V4_1_FAILURE_ANALYSIS.md` for details.

## 7. Graphs

All 34 generated graphs are in `results/v4.1/graphs/`.

Selected graphs:

* `../results/v4.1/graphs/engine_f1_val_vs_locked.svg`
* `../results/v4.1/graphs/locked_v4_vs_v41_metrics.svg`
* `../results/v4.1/graphs/locked_confusion_v4.svg` and `locked_confusion_v41.svg`
* `../results/v4.1/graphs/locked_quoted_subsets.svg` and `locked_quoted_benign_education.svg`
* `../results/v4.1/graphs/phi_disclosure_v4_v41.svg`
* `../results/v4.1/graphs/ocr_security_and_fail_closed.svg`
* `../results/v4.1/graphs/agent_simulation_v4_v41.svg`
* `../results/v4.1/graphs/stress_latency.svg` and `stress_reliability_checks.svg`
* `../results/v4.1/graphs/dataset_composition.svg`

## 8. Reproduce

```bash
# Verify dataset hashes and write the final locked evaluation (do not overwrite the
# retained initial/pre-audit locked JSON files when reproducing)
.venv/Scripts/python -W ignore evaluation/v41_evaluate.py --split locked --final --out results/v4.1/locked_final_eval.json
# Dev and validation comparisons
.venv/Scripts/python -W ignore evaluation/v41_evaluate.py --split dev --out results/v4.1/eval_dev_final.json
.venv/Scripts/python -W ignore evaluation/v41_evaluate.py --split val --out results/v4.1/eval_val_final.json
# PHI, OCR, agent and stress harnesses
.venv/Scripts/python -W ignore evaluation/v41_phi_evaluation.py
.venv/Scripts/python -W ignore evaluation/v41_ocr_robustness.py
.venv/Scripts/python -W ignore evaluation/v41_agent_simulation.py
.venv/Scripts/python -W ignore evaluation/v41_stress.py
# Legacy read-only benchmark check and graphs
.venv/Scripts/python -W ignore evaluation/v41_legacy_benchmarks.py
.venv/Scripts/python -W ignore evaluation/v41_make_graphs.py
# Full test suite
.venv/Scripts/python -W ignore -m pytest -q
```

## 9. Readiness assessment

**Verdict: supervised research pilot only; not production-ready.**

V4.1 demonstrates strong synthetic performance for quoted-frame handling, unseen
attack variants, PHI processing-vs-disclosure separation, OCR fail-closed behavior,
agent permission enforcement, failure handling and reproducibility. It also shows
real weaknesses: a 10% benign review rate on the locked split (quoted education
documents), one benign PHI workflow flagged for review, benign admin contact false
redactions (8/20 docs), two missed PHI entities in one OCR card, imperfect OCR
extraction on degraded scans, shared template/attack-family structure across splits
(not fully template/source-disjoint), concurrency contention, no API authentication or
rate limiting, heuristic rather than full semantic context understanding, no DeBERTa
re-benchmark, and a locked split scored three times with full disclosure. Details and deployment gates are in
`V4_1_DEPLOYMENT_READINESS.md` and `V4_1_SECURITY_ASSESSMENT.md`.
