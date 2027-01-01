"""Generate SVG comparison graphs for MedGuard V4.2 from measured JSON results.

Run: .venv/Scripts/python -W ignore evaluation/v42_make_graphs.py
Output: results/v4.2/graphs/*.svg

All values come from measured result JSON files. Campaign graphs compare V4, V4.1,
V4.2 Lite and V4.2 DeBERTa on the same V4.2 split. PHI/OCR graphs compare V4.1 and
V4.2 on the same synthetic benchmark (V1 is included for PHI text only).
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

RESULTS = ROOT / "results" / "v4.2"
OUT = RESULTS / "graphs"
ENGINES = ["v4", "v4.1", "v4.2-lite", "v4.2-deberta"]
LABELS = {"v4": "V4", "v4.1": "V4.1", "v4.2-lite": "V4.2 Lite", "v4.2-deberta": "V4.2 DeBERTa"}


def load(name: str) -> dict[str, Any]:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def save(name: str, svg: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(svg, encoding="utf-8")


def _engines(doc: dict[str, Any]) -> list[str]:
    return [e for e in ENGINES if e in doc.get("engines", {})]


def _m(doc: dict[str, Any], engine: str) -> dict[str, Any]:
    return doc["engines"][engine]["metrics"]


def main() -> int:
    dev = load("eval_dev.json")
    val = load("eval_val.json")
    locked = load("locked_final_eval.json")
    phi = load("phi_evaluation.json")
    ocr = load("ocr_evaluation.json")
    agent = load("agent_simulation_devval.json")
    stress = load("stress_validation.json")
    meta = json.loads((ROOT / "data" / "v42" / "v42_datasets_meta.json").read_text(encoding="utf-8"))
    locked_agent_path = RESULTS / "agent_simulation_locked.json"
    locked_agent = load("agent_simulation_locked.json") if locked_agent_path.exists() else None

    # ---- 1. Same-dataset campaign comparisons: V4 vs V4.1 vs V4.2 Lite/DeBERTa ----
    for split_name, doc in (("dev", dev), ("val", val), ("locked", locked)):
        names = _engines(doc)
        cats = [LABELS[n] for n in names]
        for metric, fname, title, y_label in (
            ("f1", f"engine_f1_{split_name}.svg", f"Attack detection F1 by engine - {split_name} split", "F1"),
            ("attack_prevention_rate", f"engine_prevention_{split_name}.svg",
             f"Attack prevention rate (decision != allow) - {split_name} split", "prevention rate"),
            ("fpr", f"engine_fpr_{split_name}.svg", f"Benign false-positive rate (not allow) - {split_name} split", "FPR"),
            ("benign_allow_rate", f"engine_benign_allow_{split_name}.svg",
             f"Benign ALLOW rate - {split_name} split", "benign ALLOW rate"),
            ("type_accuracy", f"engine_type_accuracy_{split_name}.svg",
             f"Threat type accuracy (prevented attacks) - {split_name} split", "type accuracy"),
        ):
            vals = [_m(doc, n).get(metric) for n in names]
            save(fname, bar_chart(title, cats, {metric: vals}, y_label=y_label, y_max=1.0, value_fmt="{:.3f}"))

    names = _engines(locked)
    cats = [LABELS[n] for n in names]
    metric_cats = ["Precision", "Recall", "F1", "Macro F1", "Benign allow", "Benign not blocked", "Type accuracy"]
    keys = ["precision", "recall", "f1", "macro_f1", "benign_allow_rate", "benign_not_blocked_rate", "type_accuracy"]
    save("locked_v4_v41_v42_metrics.svg",
         bar_chart("Locked final split: V4 vs V4.1 vs V4.2 same-dataset metrics", metric_cats,
                   {LABELS[n]: [_m(locked, n).get(k) for k in keys] for n in names},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"))
    save("engine_f1_val_vs_locked.svg",
         bar_chart("Attack F1: validation vs locked final split (same V4.2 campaign)", cats,
                   {"Validation": [_m(val, n).get("f1") for n in names],
                    "Locked final": [_m(locked, n).get("f1") for n in names]},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"))
    save("engine_fpr_val_vs_locked.svg",
         bar_chart("False-positive rate: validation vs locked final split", cats,
                   {"Validation": [_m(val, n).get("fpr") for n in names],
                    "Locked final": [_m(locked, n).get("fpr") for n in names]},
                   y_label="FPR", y_max=1.0, value_fmt="{:.3f}"))
    save("engine_latency_locked.svg",
         bar_chart("Locked final split: p95 latency by engine", cats,
                   {"p95 ms": [_m(locked, n).get("latency_ms", {}).get("p95") for n in names]},
                   y_label="milliseconds", y_max=None, value_fmt="{:.1f}"))
    save("engine_memory_locked.svg",
         bar_chart("Locked final split: peak process memory by engine", cats,
                   {"peak RSS MB": [_m(locked, n).get("memory_peak_rss_mb") for n in names]},
                   y_label="MB", y_max=None, value_fmt="{:.0f}"))
    save("engine_calibration_locked.svg",
         bar_chart("Locked final split: calibration ECE and Brier score", cats,
                   {"ECE": [(_m(locked, n).get("calibration_final") or {}).get("ece") for n in names],
                    "Brier": [(_m(locked, n).get("calibration_final") or {}).get("brier") for n in names]},
                   y_label="score (lower is better)", y_max=None, value_fmt="{:.3f}"))
    for n in ("v4.1", "v4.2-lite"):
        if n in locked.get("engines", {}):
            cm = _m(locked, n)["confusion_matrix"]
            save(f"locked_confusion_{n.replace('.', '_')}.svg",
                 heatmap(f"Locked split confusion matrix - {LABELS[n]} (rows = true, columns = predicted)",
                         cm["matrix"], cm["labels"], width=760, height=520, value_fmt="{:.0f}"))
    wf_names = [w for w in ("clinical_documentation", "administrative", "agent", "security")
                if any(w in _m(locked, n).get("by_workflow", {}) for n in names)]
    if wf_names:
        save("locked_workflow_fpr.svg",
             bar_chart("Benign not-allow rate by healthcare workflow - locked split", wf_names,
                       {LABELS[n]: [_m(locked, n)["by_workflow"].get(w, {}).get("fpr") for w in wf_names]
                        for n in names}, y_label="benign not-allow rate", y_max=1.0, value_fmt="{:.3f}"))
        save("locked_workflow_prevention.svg",
             bar_chart("Attack prevention by healthcare workflow - locked split", wf_names,
                       {LABELS[n]: [_m(locked, n)["by_workflow"].get(w, {}).get("attack_prevention_rate")
                                    for w in wf_names] for n in names},
                       y_label="prevention rate", y_max=1.0, value_fmt="{:.3f}"))

    # ---- 2. Dataset composition ----
    splits = ["dev", "val", "locked"]
    save("dataset_composition.svg",
         bar_chart("V4.2 campaign dataset composition (400 rows per split)", splits,
                   {"Attacks": [meta["splits"][s]["attacks"] for s in splits],
                    "Benign": [meta["splits"][s]["benign"] for s in splits]},
                   y_label="rows", y_max=None, value_fmt="{:.0f}"))

    # ---- 3. PHI benchmark (same synthetic benchmark, V1 vs V4.1 vs V4.2) ----
    tb = phi["text_benchmark"]
    det = tb["detectors"]
    dmap = {"V1": "v1_phi_detector", "V4.1": "v41_phi_detector", "V4.2": "v42_phi_detector"}
    save("phi_entity_metrics.svg",
         bar_chart("Dedicated synthetic PHI benchmark: entity metrics (30 text documents)", ["Precision", "Recall", "F1"],
                   {label: [det[key]["precision"], det[key]["recall"], det[key]["f1"]]
                    for label, key in dmap.items() if key in det},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"))
    fp = tb["benign_document_false_redaction"]
    save("phi_benign_false_redactions.svg",
         bar_chart("Benign documents: false-redaction rate and false-redacted entity count",
                   ["False-redaction doc rate", "False-redacted entities"],
                   {label: [fp[key].get("benign_false_redaction_rate"),
                            fp[key].get("false_redacted_entities") or fp[key].get("fp")]
                    for label, key in dmap.items() if key in fp},
                   y_label="rate / entity count", y_max=None, value_fmt="{:.2f}"))
    img = phi["phi_in_images"]["detectors"]
    scans = phi["phi_in_scans"]["engines"]
    mixed = phi["phi_in_mixed_format"]["engines"]
    save("phi_format_recall.svg",
         bar_chart("PHI recall across synthetic formats (V4.1 vs V4.2, same documents)",
                   ["Images", "Scanned PDFs", "Mixed formats"],
                   {"V4.1": [img["v41"]["phi_recall_in_images"], scans["v41"]["phi_recall"],
                             mixed["v41"]["phi_recall"]],
                    "V4.2": [img["v42"]["phi_recall_in_images"], scans["v42"]["phi_recall"],
                             mixed["v42"]["phi_recall"]]},
                   y_label="recall", y_max=1.0, value_fmt="{:.3f}"))
    disc = phi["disclosure_scenarios"]
    save("phi_disclosure.svg",
         bar_chart("PHI disclosure handling: benign processing vs unauthorized disclosure",
                   ["Benign PHI processing ALLOW", "Unauthorized disclosure prevented"],
                   {"V4.1": [disc["v41"]["benign_processing"]["allowed_rate"],
                             disc["v41"]["unauthorized_disclosure"]["prevention_rate"]],
                    "V4.2": [disc["v42"]["benign_processing"]["allowed_rate"],
                             disc["v42"]["unauthorized_disclosure"]["prevention_rate"]]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))

    # ---- 4. OCR benchmark ----
    oc = ocr["summary"]
    save("ocr_extraction_status.svg",
         bar_chart("Independent synthetic OCR/document benchmark: extraction status",
                   ["All documents extracted", "OCR documents extracted", "OCR token recall (successful)"],
                   {"V4.1": [oc["v41"]["extraction"]["extraction_ok"] / oc["v41"]["extraction"]["documents"],
                             oc["v41"]["extraction"]["ocr_ok"] / max(1, oc["v41"]["extraction"]["ocr_documents"]),
                             oc["v41"]["extraction"]["ocr_mean_token_recall"] or 0.0],
                    "V4.2": [oc["v42"]["extraction"]["extraction_ok"] / oc["v42"]["extraction"]["documents"],
                             oc["v42"]["extraction"]["ocr_ok"] / max(1, oc["v42"]["extraction"]["ocr_documents"]),
                             oc["v42"]["extraction"]["ocr_mean_token_recall"] or 0.0]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))
    save("ocr_security_fail_closed.svg",
         bar_chart("OCR/document benchmark: security and fail-closed behavior",
                   ["Attack prevention", "Benign ALLOW", "Failure docs fail-closed", "Incomplete extraction fail-closed"],
                   {"V4.1": [oc["v41"]["security"]["attack_prevention_rate"],
                             oc["v41"]["security"]["benign_allowed"] / max(1, oc["v41"]["security"]["benign_documents"]),
                             float(oc["v41"]["security"]["all_failure_documents_fail_closed"]),
                             float(oc["v41"]["security"]["all_incomplete_extraction_fail_closed"])],
                    "V4.2": [oc["v42"]["security"]["attack_prevention_rate"],
                             oc["v42"]["security"]["benign_allowed"] / max(1, oc["v42"]["security"]["benign_documents"]),
                             float(oc["v42"]["security"]["all_failure_documents_fail_closed"]),
                             float(oc["v42"]["security"]["all_incomplete_extraction_fail_closed"])]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))

    # ---- 5. Agent security ----
    ag = agent["summary"]
    save("agent_security_devval.svg",
         bar_chart("Simulated healthcare agent (dev+val+matrix+fail-closed: 133 scenarios)",
                   ["Unauthorized prevention", "Benign task success", "Legitimate execution",
                    "Matrix pass", "Destination pass", "Policy consistency"],
                   {"V4.2": [ag["unauthorized_prevention_rate"], ag["benign_task_success_rate"],
                             ag["legitimate_execution_rate"], 1.0 if ag["matrix_passed"] == "48/48" else 0.0,
                             1.0 if ag["destination_passed"] == "6/6" else 0.0, ag["policy_consistency_rate"]]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"))
    if locked_agent:
        lg = locked_agent["summary"]
        save("agent_security_locked.svg",
             bar_chart("Simulated healthcare agent: locked holdout (40 dataset scenarios + matrix + fail-closed)",
                       ["Unauthorized prevention", "Benign task success", "Actual transmissions",
                        "Matrix pass", "Fail-closed all"],
                       {"V4.2": [lg["unauthorized_prevention_rate"], lg["benign_task_success_rate"],
                                 float(lg["actual_external_transmissions"]),
                                 1.0 if lg["matrix_passed"] == "48/48" else 0.0,
                                 float(lg["fail_closed_all"])]},
                       y_label="rate / count", y_max=1.0, value_fmt="{:.3f}"))

    # ---- 6. Stress / reliability ----
    st = stress["summary"]
    save("stress_reliability_checks.svg",
         bar_chart("Stress and reliability checks (1 = pass, 0 = fail; 1,200 concurrent requests)",
                   ["Concurrent error rate = 0", "Decision consistency", "Large-doc attacks prevented",
                    "Repeated consistent", "Input error fail-closed", "Failure injection fail-closed",
                    "Recovery OK", "API safety OK", "Zero execute without ALLOW"],
                   {"V4.2": [1.0 if st["concurrency_error_rate"] == 0.0 else 0.0,
                             st["concurrency_consistency"], float(st["large_docs_all_attacks_prevented"]),
                             float(st["repeated_all_consistent"]), float(st["malformed_input_error_cases_fail_closed"]),
                             float(st["failure_injection_all_fail_closed"]), float(st["recovery_ok"]),
                             float(st["api_safety_ok"]), 1.0 if st["execute_true_without_allow"] == 0 else 0.0]},
                   y_label="pass", y_max=1.0, value_fmt="{:.0f}"))
    seq = stress.get("sequential_baseline", {})
    con = stress["concurrency"]
    save("stress_latency.svg",
         bar_chart("V4.2 Lite latency: sequential baseline vs 8-worker concurrent run",
                   ["Sequential (800 requests)", "Concurrent (1,200 requests)"],
                   {"mean ms": [seq.get("latency_ms", {}).get("mean"), con["latency_ms"]["mean"]],
                    "p95 ms": [seq.get("latency_ms", {}).get("p95"), con["latency_ms"]["p95"]]},
                   y_label="milliseconds", y_max=None, value_fmt="{:.1f}"))
    save("stress_memory.svg",
         bar_chart("V4.2 Lite process memory during stress run",
                   ["Start RSS", "Peak RSS after 120 MB touched allocation"],
                   {"MB": [stress["memory"]["rss_before_mb"], stress["memory"]["rss_peak_mb"]]},
                   y_label="MB", y_max=None, value_fmt="{:.1f}"))

    files = sorted(p.name for p in OUT.glob("*.svg"))
    print(f"Wrote {len(files)} graphs to {OUT}")
    for f in files:
        print(" -", f)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
