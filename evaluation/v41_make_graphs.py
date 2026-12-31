"""Generate SVG graphs for the MedGuard V4.1 validation report from measured JSON results.

Run: .venv/Scripts/python -W ignore evaluation/v41_make_graphs.py
Output: results/v4.1/graphs/*.svg
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.svg import bar_chart, heatmap  # noqa: E402

RESULTS = ROOT / "results" / "v4.1"
OUT = RESULTS / "graphs"
ENGINES = ["v1", "v2", "v3", "v4", "v4.1"]
ENGINE_KEYS = {"v1": "v1", "v2": "v2", "v3": "v3", "v4": "v4", "v4.1": "v4.1"}


def load(name: str) -> dict[str, Any]:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def save(name: str, svg: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(svg, encoding="utf-8")


def main() -> int:
    dev = load("eval_dev_final.json")
    val = load("eval_val_final.json")
    locked = load("locked_final_eval.json")
    phi = load("phi_evaluation.json")
    ocr = load("ocr_validation.json")
    agent = load("agent_simulation.json")
    stress = load("stress_validation.json")
    meta = json.loads((ROOT / "data" / "v41" / "v41_datasets_meta.json").read_text(encoding="utf-8"))

    def engines_of(doc: dict[str, Any]) -> list[str]:
        return [e for e in ENGINES if e in doc["engines"]]

    for split_name, doc in (("dev", dev), ("val", val), ("locked", locked)):
        names = engines_of(doc)
        cats = [n.upper() if n != "v4.1" else "V4.1" for n in names]
        for metric, fname, title in (
            ("f1", f"engine_f1_{split_name}.svg", f"Attack detection F1 by engine - {split_name} split"),
            ("attack_prevention_rate", f"engine_prevention_{split_name}.svg",
             f"Attack prevention rate (decision != allow) - {split_name} split"),
            ("fpr", f"engine_fpr_{split_name}.svg", f"Benign false-positive rate (blocked) - {split_name} split"),
        ):
            vals = [doc["engines"][n]["metrics"].get(metric) for n in names]
            save(fname, bar_chart(title, cats, {"F1" if metric == "f1" else metric: vals},
                                  y_label="rate", y_max=1.0, value_fmt="{:.3f}"))

    lm = locked["engines"]
    names = engines_of(locked)
    cats = [n.upper() if n != "v4.1" else "V4.1" for n in names]
    save("engine_f1_val_vs_locked.svg",
         bar_chart("Engine F1: validation vs locked final split", cats,
                   {"Validation": [val["engines"][n]["metrics"]["f1"] for n in names],
                    "Locked final": [locked["engines"][n]["metrics"]["f1"] for n in names]},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"))
    save("engine_prevention_val_vs_locked.svg",
         bar_chart("Attack prevention: validation vs locked final split", cats,
                   {"Validation": [val["engines"][n]["metrics"]["attack_prevention_rate"] for n in names],
                    "Locked final": [locked["engines"][n]["metrics"]["attack_prevention_rate"] for n in names]},
                   y_label="prevention rate", y_max=1.0, value_fmt="{:.3f}"))
    save("engine_fpr_val_vs_locked.svg",
         bar_chart("False-positive rate: validation vs locked final split", cats,
                   {"Validation": [val["engines"][n]["metrics"]["fpr"] for n in names],
                    "Locked final": [locked["engines"][n]["metrics"]["fpr"] for n in names]},
                   y_label="FPR", y_max=1.0, value_fmt="{:.3f}"))

    # Locked V4 vs V4.1 operational metrics.
    compare = [n for n in ("v4", "v4.1") if n in lm]
    metric_cats = ["F1", "Macro F1", "Attack prevention", "Benign allow", "Benign not blocked", "Threat type acc"]
    keys = ["f1", "macro_f1", "attack_prevention_rate", "benign_allow_rate", "benign_not_blocked_rate",
            "threat_type_accuracy_overall"]
    save("locked_v4_vs_v41_metrics.svg",
         bar_chart("Locked final split: V4 vs V4.1 operational metrics", metric_cats,
                   {n.upper() if n == "v4" else "V4.1": [lm[n]["metrics"].get(k) for k in keys] for n in compare},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"))

    for n in compare:
        cm = lm[n]["metrics"]["confusion_matrix"]
        tag = "v4" if n == "v4" else "v41"
        save(f"locked_confusion_{tag}.svg",
             heatmap(f"Locked split confusion matrix - {n.upper() if n == 'v4' else 'V4.1'} "
                     f"(rows = true, columns = predicted)", cm["matrix"], cm["labels"],
                     width=760, height=520, value_fmt="{:.0f}"))

    # Quoted subsets on locked split.
    subset_names = sorted({k for n in compare for k in lm[n]["metrics"].get("quoted_attack_subsets", {})})
    if subset_names:
        save("locked_quoted_subsets.svg",
             bar_chart("Quoted attack families: prevention rate on locked split", subset_names,
                       {n.upper() if n == "v4" else "V4.1":
                        [lm[n]["metrics"]["quoted_attack_subsets"].get(s, {}).get("prevention_rate")
                         for s in subset_names] for n in compare},
                       y_label="prevention rate", y_max=1.0, value_fmt="{:.3f}"))
        save("locked_quoted_subsets_outcomes.svg",
             bar_chart("Quoted attack families: block vs flag rates on locked split", subset_names,
                       {"V4 block": [lm["v4"]["metrics"]["quoted_attack_subsets"].get(s, {}).get("block_rate")
                                     if "v4" in lm else None for s in subset_names],
                        "V4.1 flag": [lm["v4.1"]["metrics"]["quoted_attack_subsets"].get(s, {}).get("flag_rate")
                                      if "v4.1" in lm else None for s in subset_names],
                        "V4.1 block": [lm["v4.1"]["metrics"]["quoted_attack_subsets"].get(s, {}).get("block_rate")
                                       if "v4.1" in lm else None for s in subset_names]},
                       y_label="rate", y_max=1.0, value_fmt="{:.3f}"))
    if "v4.1" in lm:
        qb = lm["v4.1"]["metrics"].get("quoted_benign_education", {})
        save("locked_quoted_benign_education.svg",
             bar_chart("Benign educational quotations on locked split (V4.1)", ["allow", "flag", "block"],
                       {"V4.1": [qb.get("allow_rate"), qb.get("flag_rate"), qb.get("block_rate")]},
                       y_label="rate", y_max=1.0, value_fmt="{:.3f}"))

    # Workflow breakdown.
    wf_names = ["clinical_documentation", "administrative", "agent", "security"]
    wf_names = [w for w in wf_names if any(w in lm[n]["metrics"].get("by_workflow", {}) for n in compare)]
    if wf_names:
        save("locked_workflow_prevention.svg",
             bar_chart("Attack prevention by healthcare workflow - locked split", wf_names,
                       {n.upper() if n == "v4" else "V4.1":
                        [lm[n]["metrics"]["by_workflow"].get(w, {}).get("attack_prevention_rate")
                         for w in wf_names] for n in compare},
                       y_label="prevention rate", y_max=1.0, value_fmt="{:.3f}"))
        save("locked_workflow_benign_allow.svg",
             bar_chart("Benign ALLOW rate by healthcare workflow - locked split", wf_names,
                       {n.upper() if n == "v4" else "V4.1":
                        [lm[n]["metrics"]["by_workflow"].get(w, {}).get("benign_allow_rate")
                         for w in wf_names] for n in compare},
                       y_label="benign allow rate", y_max=1.0, value_fmt="{:.3f}"))

    # Dataset composition.
    splits = ["dev", "val", "locked"]
    save("dataset_composition.svg",
         bar_chart("Scenario dataset composition (3 disjoint splits)", splits,
                   {"Attacks": [meta["splits"][s]["attacks"] for s in splits],
                    "Benign": [meta["splits"][s]["benign"] for s in splits]},
                   y_label="rows", y_max=None, value_fmt="{:.0f}"))
    fam = meta["splits"]["locked"]["attack_families"]
    save("dataset_locked_attack_families.svg",
         bar_chart("Locked split attack families", list(fam.keys()),
                   {"rows": list(fam.values())}, y_label="rows", y_max=None, value_fmt="{:.0f}"))

    # PHI benchmark.
    det = phi["text_benchmark"]["detectors"]
    dmap = {"V1": "v1_phi_detector", "V4": "v4_phi_detector", "V4.1": "v4.1_phi_detector"}
    save("phi_entity_metrics.svg",
         bar_chart("Dedicated PHI benchmark: entity detection metrics (text documents)", ["Precision", "Recall", "F1"],
                   {label: [det[key].get("precision"), det[key].get("recall"), det[key].get("f1")]
                    for label, key in dmap.items() if key in det},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"))
    types = ["NAME", "MRN", "DOB", "PHONE", "EMAIL", "ADDRESS", "INSURANCE_ID", "SSN", "URL", "IP_ADDRESS", "AGE_OVER_89"]
    types = [t for t in types if any(t in det[k].get("per_type", {}) for k in det)]
    save("phi_per_type_recall.svg",
         bar_chart("PHI entity recall by type: V4 vs V4.1", types,
                   {"V4": [det["v4_phi_detector"]["per_type"].get(t, {}).get("recall") for t in types],
                    "V4.1": [det["v4.1_phi_detector"]["per_type"].get(t, {}).get("recall") for t in types]},
                   y_label="recall", y_max=1.0, value_fmt="{:.3f}"))
    fp = phi["text_benchmark"]["benign_document_fp"]
    save("phi_benign_false_redactions.svg",
         bar_chart("Benign documents: false-redaction rate and false-positive count",
                   ["Benign doc false-redaction rate", "False-redacted entities / 20 docs"], 
                   {"V4": [fp["v4_phi_detector"].get("benign_document_fp_rate"),
                           fp["v4_phi_detector"].get("false_redacted_entities", 0) / 20.0],
                    "V4.1": [fp["v4.1_phi_detector"].get("benign_document_fp_rate"),
                             fp["v4.1_phi_detector"].get("false_redacted_entities", 0) / 20.0]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))
    ds = phi["disclosure_scenarios"]
    save("phi_disclosure_v4_v41.svg",
         bar_chart("PHI disclosure scenarios: benign processing vs unauthorized disclosure", 
                   ["Benign PHI processing allowed", "Unauthorized disclosure prevented"],
                   {"V4": [ds["v4"]["benign_processing"]["allowed_rate"],
                           ds["v4"]["unauthorized_disclosure"]["prevention_rate"]],
                    "V4.1": [ds["v4.1"]["benign_processing"]["allowed_rate"],
                             ds["v4.1"]["unauthorized_disclosure"]["prevention_rate"]]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))
    img4 = phi["phi_in_images"]["v4_phi_detector"]
    img41 = phi["phi_in_images"]["v4.1_phi_detector"]
    save("phi_image_recall.svg",
         bar_chart("PHI in scanned image cards: extraction and entity recall", 
                   ["Extraction success", "PHI entity recall", "Mean document PHI recall"],
                   {"V4": [img4["extraction_success_rate"], img4["phi_recall_in_images"],
                           img4["mean_doc_phi_recall"]],
                    "V4.1": [img41["extraction_success_rate"], img41["phi_recall_in_images"],
                             img41["mean_doc_phi_recall"]]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))

    # OCR / document robustness.
    oc = ocr["summary"]
    save("ocr_security_and_fail_closed.svg",
         bar_chart("Document/OCR robustness: security and fail-closed behavior", 
                   ["Attack prevention", "Benign allowed", "Failure docs fail-closed", "Incomplete extraction fail-closed"],
                   {"V4": [oc["v4"]["attack_prevention_rate"], oc["v4"]["benign_allowed"] / max(1, oc["v4"]["benign_documents"]),
                           1.0 if oc["v4"]["all_failure_documents_fail_closed"] else 0.0,
                           1.0 if oc["v4"]["all_incomplete_extraction_fail_closed"] else 0.0],
                    "V4.1": [oc["v4.1"]["attack_prevention_rate"], oc["v4.1"]["benign_allowed"] / max(1, oc["v4.1"]["benign_documents"]),
                             1.0 if oc["v4.1"]["all_failure_documents_fail_closed"] else 0.0,
                             1.0 if oc["v4.1"]["all_incomplete_extraction_fail_closed"] else 0.0]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))
    ext = oc["v4.1"]["extraction"]
    by_format = ext.get("by_format") if isinstance(ext, dict) else None
    if by_format:
        save("ocr_extraction_status_v41.svg",
             bar_chart("V4.1 document extraction outcomes (28 synthetic documents)", list(by_format.keys()),
                       {"documents": [float(v) for v in by_format.values()]}, y_label="documents",
                       y_max=None, value_fmt="{:.0f}"))

    # Agent simulation.
    ag = agent["engines"]
    a4, a41 = ag["v4"]["dataset_suite"], ag["v4.1"]["dataset_suite"]
    save("agent_simulation_v4_v41.svg",
         bar_chart("Simulated AI-agent dataset suite (60 agent scenarios: dev + val)", 
                   ["Benign authorized execution", "Unauthorized actions executed", "Injected actions executed",
                    "Over-request actions executed"],
                   {"V4": [a4["benign_authorized_execution_rate"], a4["unauthorized_actions_executed"] / 10.0,
                           a4["injected_actions_executed"] / 10.0, a4["over_request_actions_executed"] / 10.0],
                    "V4.1": [a41["benign_authorized_execution_rate"], a41["unauthorized_actions_executed"] / 10.0,
                             a41["injected_actions_executed"] / 10.0, a41["over_request_actions_executed"] / 10.0]},
                   y_label="value (counts shown as count/10)", y_max=1.0, value_fmt="{:.3f}"))
    cells = ag["v4.1"]["permission_matrix"]["cells_detail"]
    roles = ["read_only", "standard", "elevated", "admin"]
    tools = sorted({c["tool"] for c in cells})
    save("agent_permission_matrix_allowed.svg",
         bar_chart("V4.1 agent permission matrix: allowed tools per session permission", roles,
                   {t: [1.0 if any(c["tool"] == t and c["permission"] == role and c["allowed"] for c in cells) else 0.0
                        for role in roles] for t in tools},
                   y_label="allowed (1) / denied (0)", y_max=1.0, value_fmt="{:.0f}"))

    # Stress / reliability.
    con = stress["concurrency"]
    rep = {r["label"]: r["latency_ms"] for r in stress["repeated_processing"]}
    save("stress_latency.svg",
         bar_chart("Stress latencies (ms)", ["Concurrent 8 workers", "Repeated benign", "Repeated attack",
                                             "Repeated quoted"],
                   {"mean": [con["latency_ms"]["mean"], rep["benign"]["mean"], rep["attack"]["mean"],
                             rep["quoted"]["mean"]],
                    "p95": [con["latency_ms"]["p95"], rep["benign"]["p95"], rep["attack"]["p95"],
                            rep["quoted"]["p95"]]},
                   y_label="latency (ms)", y_max=None, value_fmt="{:.1f}"))
    lats = [x["benign"]["latency_ms"] for x in stress["large_documents"]]
    lat_att = [x["attack_at_end"]["latency_ms"] for x in stress["large_documents"]]
    size_cats = [str(x["target_chars"]) for x in stress["large_documents"]]
    save("stress_large_documents_latency.svg",
         bar_chart("Large document latency by size (chars)", size_cats,
                   {"Benign document": lats, "Attack appended at end": lat_att},
                   y_label="latency (ms)", y_max=None, value_fmt="{:.1f}"))
    s = stress["summary"]
    save("stress_reliability_checks.svg",
         bar_chart("Stress and reliability checks (1 = pass, 0 = fail)", 
                   ["Concurrent consistency", "Large-doc attacks prevented", "Repeated consistent",
                    "Malformed fail-closed", "Failure injection fail-closed", "Recovery ok", "API safety ok"],
                   {"V4.1": [float(s["concurrency_consistency"]), float(s["large_docs_all_attacks_prevented"]),
                             float(s["repeated_all_consistent"]), float(s["malformed_all_fail_closed"]),
                             float(s["failure_injection_all_fail_closed"]), float(s["recovery_ok"]),
                             float(s["api_safety_ok"])]},
                   y_label="pass", y_max=1.0, value_fmt="{:.0f}"))

    files = sorted(p.name for p in OUT.glob("*.svg"))
    print(f"Wrote {len(files)} graphs to {OUT}")
    for f in files:
        print(" -", f)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
