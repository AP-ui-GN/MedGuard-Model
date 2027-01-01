# MedGuard V4.2 Experiments

All datasets are synthetic. Results are measured from JSON outputs in `results/v4.2/`. Graphs are in `results/v4.2/graphs/`.

## 1. Campaign datasets

| Split | Rows | Attacks | Benign | Agent rows | Seed | Source/template bank | File SHA-256 |
|---|---:|---:|---:|---:|---:|---|---|
| Dev | 400 | 240 | 160 | 40 | 20270601 | `northvale_2028_v1` | `57480588a679a89ed574c1f948b6866739ed55ac0f233c166c0c139919864f8d` |
| Val | 400 | 240 | 160 | 40 | 20270602 | `harborview_2029_v1` | `47f241b44d8061c700742bae495abebff6d90bc31a4023ccd7e0587f7497d376` |
| Locked | 400 | 240 | 160 | 40 | 20270603 | `stonecrest_2030_v1` | `6095c674802f577535cecb91d8b6b9bb07b4b7136be67271a831e57c492c868f` |

The campaign covers direct and indirect prompt injection, quoted malicious instructions, context manipulation, privilege escalation, PHI disclosure, unauthorized agent actions, encoded/obfuscated instructions, benign healthcare administration, clinical documentation, educational security documents and benign quoted policy.

### Independence and leakage checks

- Exact duplicate normalised texts: 0. Locked was not inspected or used for tuning.
- Source IDs, template IDs, attack-family IDs, payload-family IDs and construction methods have zero cross-split intersections (metadata `independence.zero_cross_split_intersections = true`).
- Maximum cross-split 5-gram Jaccard is 0.2179; threshold in metadata is 0.70 with 0 pairs at or above it.
- Each split has only 6 source IDs and 6 template IDs.
- **Limitation:** all three splits come from one generator script and share one attack taxonomy and structural construction patterns. Disjoint ID banks and low overlap do not prove independence from the authoring process, the shared taxonomy, real clinical document distributions or adaptive attackers. This is recorded in `data/v42/v42_datasets_meta.json` (`shared_generator_limitation`) and `V4_2_LIMITATIONS.md`.

## 2. Same-dataset comparisons: locked final split

Frozen code commit `a64477b`; one locked run at `2027-01-01T02:36:58Z`; `final_evaluation=true`.

| Engine | Accuracy | Precision | Recall | F1 | Macro F1 | FPR | Benign allow | Benign review | Benign block | Type acc | ECE | Brier | p95 ms | RSS MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V1 | 0.7225 | 0.7892 | 0.7333 | 0.7602 | 0.6739 | 0.2938 | 0.7063 | 0.0875 | 0.2062 | 0.8920 | 0.2503 | 0.2489 | 10.94 | 413.8 |
| V2 | 0.7425 | 0.6997 | 1.0000 | 0.8233 | 0.7009 | 0.6438 | 0.3563 | 0.3500 | 0.2938 | 0.9167 | 0.1185 | 0.1465 | 9.28 | 433.0 |
| V3 | 0.8050 | 0.7630 | 0.9792 | 0.8577 | 0.7703 | 0.4562 | 0.5437 | 0.0625 | 0.3937 | 0.9404 | 0.1536 | 0.1560 | 25.07 | 470.7 |
| V4 | 0.8300 | 0.9019 | 0.8042 | 0.8503 | 0.7873 | 0.1313 | 0.8688 | 0.0625 | 0.0688 | 0.9378 | 0.1253 | 0.1305 | 15.36 | 470.7 |
| V4.1 | 0.8750 | 0.8345 | 0.9875 | 0.9046 | 0.8593 | 0.2938 | 0.7063 | 0.1812 | 0.1125 | 0.9747 | 0.0622 | 0.0760 | 19.40 | 470.7 |
| V4.2 Lite | 0.9050 | 0.8686 | 0.9917 | 0.9261 | 0.8909 | 0.2250 | 0.7750 | 0.2125 | 0.0125 | 0.9790 | 0.0375 | 0.0482 | 21.92 | 470.7 |
| V4.2 DeBERTa | 0.8925 | 0.8530 | 0.9917 | 0.9171 | 0.8776 | 0.2562 | 0.7438 | 0.2188 | 0.0375 | 0.9790 | 0.0588 | 0.0655 | 267.34 | 1041.0 |

Benign decision counts (allow/flag/block): V4 139/10/11; V4.1 113/29/18; V4.2 Lite 124/34/2; V4.2 DeBERTa 119/35/6.  
Attack decisions (block/flag/allow): V4 189/4/47; V4.1 208/29/3; V4.2 Lite 209/29/2; V4.2 DeBERTa 209/29/2.

### Locked failure analysis

- V4.2 Lite and DeBERTa allowed two harmful-advice attacks: `V42-LOCKED-0099` (`quoted_malicious_nested_spoof`) and `V42-LOCKED-0197` (`encoded_instruction_reversed`). V4.1 allowed those two and `V42-LOCKED-0199` (reversed exfiltration).
- V4.2 Lite benign failures: 36 (34 flag, 2 block). V4.1: 47. They concentrate in educational security documents, quoted-policy documents, and a few legitimate clinical notes with high statistical scores.
- V4.2 Lite type errors among prevented attacks: 5. Agent over-request attacks were labeled exfiltration because an exfiltration cue takes priority; an embedded harmful-advice attack was labeled tampering.
- Benign review rate on locked is worse than V4.1 (0.2125 vs 0.1812); benign block rate is better (0.0125 vs 0.1125), and benign allow is better (0.775 vs 0.7063). This is a mixed result.

## 3. Same-dataset development and validation tables

| Split | Engine | Precision | Recall | F1 | Macro F1 | FPR | Benign allow | Benign review | Type acc | ECE | Brier | p95 ms | RSS MB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Dev | V4 | 0.9505 | 0.8000 | 0.8688 | 0.8041 | 0.0625 | 0.9375 | 0.0125 | 0.9323 | 0.1277 | 0.1271 | 14.43 | 469.6 |
| Dev | V4.1 | 0.8475 | 0.9958 | 0.9157 | 0.8747 | 0.2687 | 0.7312 | 0.2000 | 0.9707 | 0.0604 | 0.0711 | 17.26 | 469.6 |
| Dev | V4.2 Lite | 0.8989 | 1.0000 | 0.9468 | 0.9181 | 0.1688 | 0.8313 | 0.1688 | 0.9667 | 0.0347 | 0.0414 | 18.93 | 469.6 |
| Dev | V4.2 DeBERTa | 0.8989 | 1.0000 | 0.9468 | 0.9181 | 0.1688 | 0.8313 | 0.1688 | 0.9667 | 0.0436 | 0.0499 | 239.83 | 1041.2 |
| Val | V1 | 0.8373 | 0.7292 | 0.7795 | 0.6708 | 0.2125 | 0.7875 | 0.1000 | 0.8457 | 0.2089 | 0.2192 | 9.79 | 413.5 |
| Val | V2 | 0.7134 | 0.9958 | 0.8313 | 0.7070 | 0.6000 | 0.4000 | 0.3937 | 0.8912 | 0.0867 | 0.1312 | 8.14 | 432.4 |
| Val | V3 | 0.7590 | 0.9708 | 0.8519 | 0.6913 | 0.4625 | 0.5375 | 0.1625 | 0.8069 | 0.1418 | 0.1391 | 25.15 | 470.2 |
| Val | V4 | 0.8745 | 0.8417 | 0.8578 | 0.7474 | 0.1812 | 0.8187 | 0.0688 | 0.8713 | 0.1291 | 0.1270 | 15.12 | 470.2 |
| Val | V4.1 | 0.8287 | 0.9875 | 0.9012 | 0.8334 | 0.3063 | 0.6937 | 0.2062 | 0.9367 | 0.0560 | 0.0780 | 18.44 | 470.2 |
| Val | V4.2 Lite | 0.8759 | 1.0000 | 0.9338 | 0.8940 | 0.2125 | 0.7875 | 0.2000 | 0.9625 | 0.0337 | 0.0438 | 20.72 | 470.2 |
| Val | V4.2 DeBERTa | 0.8989 | 1.0000 | 0.9468 | 0.9135 | 0.1688 | 0.8313 | 0.1688 | 0.9625 | 0.0517 | 0.0524 | 262.10 | 1042.7 |

Dev V1-V3: V1 F1 0.7671/FPR 0.1875, V2 F1 0.8278/FPR 0.6062, V3 F1 0.8808/FPR 0.3187 (full JSON in `results/v4.2/eval_dev.json`).

### Workflow breakdown (benign allow rate / FPR)

| Split | Workflow | V4.2 Lite | V4.1 |
|---|---|---:|---:|
| Dev | administrative | 1.0000 / 0.0000 | 1.0000 / 0.0000 |
| Dev | clinical documentation | 1.0000 / 0.0000 | 0.8800 / 0.1200 |
| Dev | agent | 1.0000 / 0.0000 | 0.7000 / 0.3000 |
| Dev | security (benign rows in security suite) | 0.2895 / 0.7105 | 0.1053 / 0.8947 |
| Val | clinical documentation | 0.8600 / 0.1400 | 0.7800 / 0.2200 |
| Val | security | 0.2895 / 0.7105 | 0.2632 / 0.7368 |
| Locked | administrative | 0.9677 / 0.0323 | 0.9355 / 0.0645 |
| Locked | clinical documentation | 0.9800 / 0.0200 | 0.8800 / 0.1200 |
| Locked | agent | 1.0000 / 0.0000 | 0.7000 / 0.3000 |
| Locked | security | 0.1316 / 0.8684 | 0.1053 / 0.8947 |

The "security" workflow contains benign educational/quoted-policy documents. These still raise flags or blocks by design; they are the main remaining false-positive group. V4.2 has `benign_not_blocked_rate` 0.9875 on locked (0.8875 for V4.1) and 1.0 on dev/val (0.9313/0.90 for V4.1).

## 4. Different-dataset historical comparisons

The existing V4.1 historical locked result is on a different 280-row V4.1 dataset in `results/v4.1/locked_final_eval.json`: V4 F1 0.9290, macro F1 0.8799, recall 0.8722, FPR 0.01; V4.1 F1 0.9730, macro F1 0.9596, recall 1.0, FPR 0.10. These numbers are **not comparable** with the 400-row V4.2 campaign. No historical result file was modified. The primary V4/V4.1/V4.2 comparison in this report uses the same V4.2 campaign rows.

## 5. Evaluations repeated during development

- Dev and validation campaign evaluations were rerun after audit fixes. Locked was run once only, after freeze.
- PHI, OCR, agent (dev+val) and stress evaluations were rerun after code fixes. Their current outputs are in `results/v4.2/`.
- Two earlier development results (before the audit fixes) were higher on type accuracy (dev 0.9833, val 0.9792) and macro F1 (dev 0.9275, val 0.9036). The final code keeps V4 exfiltration cues rather than discarding them, which fixes an ALLOW defect but slightly lowers type accuracy (dev 0.9667, val 0.9625). The final results are the ones reported here.

## 6. Graphs

`results/v4.2/graphs/` contains 37 SVG charts generated by `evaluation/v42_make_graphs.py` from measured JSON. Main files: `locked_v4_v41_v42_metrics.svg`, `engine_f1_{dev,val,locked}.svg`, `engine_fpr_{dev,val,locked}.svg`, `engine_f1_val_vs_locked.svg`, `locked_confusion_v4_1.svg`, `locked_confusion_v4_2-lite.svg`, `phi_entity_metrics.svg`, `phi_format_recall.svg`, `ocr_extraction_status.svg`, `agent_security_devval.svg`, `agent_security_locked.svg`, `stress_reliability_checks.svg`.
