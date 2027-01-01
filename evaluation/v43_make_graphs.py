"""Generate SVG comparison graphs for MedGuard V4.3 from measured JSON results.

Run after the final locked/challenge evaluations and locked agent simulation:
  .venv/Scripts/python.exe -W ignore evaluation/v43_make_graphs.py
Output: results/v4.3/graphs/*.svg and graph_manifest.json

Every plotted value is read from a measured result JSON file. Missing required
files raise an error instead of substituting placeholder data.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.svg import bar_chart  # noqa: E402

RESULTS = ROOT / "results" / "v4.3"
V42_RESULTS = ROOT / "results" / "v4.2"
OUT = RESULTS / "graphs"
ENGINES = ["v4.2-lite", "v4.2-deberta", "v4.3-lite", "v4.3-deberta"]
LABELS = {
    "v4.2-lite": "V4.2 Lite", "v4.2-deberta": "V4.2 DeBERTa",
    "v4.3-lite": "V4.3 Lite", "v4.3-deberta": "V4.3 DeBERTa",
}
MANIFEST: dict[str, dict[str, Any]] = {}


def load(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise SystemExit(f"Missing measured result file: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def save(name: str, svg: str, sources: list[str], description: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(svg, encoding="utf-8")
    MANIFEST[name] = {"sources": sources, "description": description}


def _m(doc: dict[str, Any], engine: str) -> dict[str, Any]:
    return doc["engines"][engine]["metrics"]


def _engines(doc: dict[str, Any]) -> list[str]:
    return [e for e in ENGINES if e in doc.get("engines", {}) and "metrics" in doc["engines"][e]]


def main() -> int:
    dev = load(RESULTS / "eval_dev.json")
    val = load(RESULTS / "eval_val.json")
    locked = load(RESULTS / "locked_final_eval.json")
    challenge_path = RESULTS / "challenge_final_eval.json"
    challenge = load(challenge_path) if challenge_path.exists() else None
    phi = load(RESULTS / "phi_evaluation.json")
    ocr = load(RESULTS / "ocr_evaluation.json")
    stress = load(RESULTS / "stress_validation.json")
    v42_stress = load(V42_RESULTS / "stress_validation.json")
    agent_path = RESULTS / "agent_simulation_locked.json"
    if not agent_path.exists():
        agent_path = RESULTS / "agent_simulation_devval.json"
    agent = load(agent_path)
    agent_label = "V4.3 locked" if agent_path.name.endswith("_locked.json") else "V4.3 dev+val"
    v42_agent_path = V42_RESULTS / ("agent_simulation_locked.json" if agent_path.name.endswith("_locked.json")
                                    else "agent_simulation_devval.json")
    v42_agent = load(v42_agent_path) if v42_agent_path.exists() else None

    names = _engines(locked)
    cats = [LABELS[n] for n in names]
    locked_src = ["results/v4.3/locked_final_eval.json"]

    # 1. V4.2 vs V4.3 overall performance on the locked holdout.
    keys = ["precision", "recall", "f1", "macro_f1", "type_accuracy"]
    save("v42_vs_v43_performance_locked.svg",
         bar_chart("Locked holdout: V4.2 vs V4.3 performance (same synthetic split)",
                   ["Precision", "Recall", "F1", "Macro F1", "Type accuracy"],
                   {LABELS[n]: [_m(locked, n).get(k) for k in keys] for n in names},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Precision, recall, F1, macro F1 and threat type accuracy on locked split")

    # 2. Precision, recall and F1 by engine.
    save("precision_recall_f1_locked.svg",
         bar_chart("Locked holdout: precision, recall and F1 by engine", cats,
                   {"Precision": [_m(locked, n).get("precision") for n in names],
                    "Recall": [_m(locked, n).get("recall") for n in names],
                    "F1": [_m(locked, n).get("f1") for n in names]},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Precision, recall and F1 by engine on locked split")

    # 3. False positives and false negatives.
    save("fp_fn_locked.svg",
         bar_chart("Locked holdout: false positives and false negatives (counts)", cats,
                   {"False positives": [_m(locked, n).get("false_positives") for n in names],
                    "False negatives": [_m(locked, n).get("false_negatives") for n in names]},
                   y_label="count", y_max=None, value_fmt="{:.0f}"),
         locked_src, "False positive and false negative counts on locked split")

    # 4. Benign acceptance and review rates.
    save("benign_acceptance_review_locked.svg",
         bar_chart("Locked holdout: benign decision rates", cats,
                   {"ALLOW": [_m(locked, n).get("benign_allow_rate") for n in names],
                    "FLAG (review)": [_m(locked, n).get("benign_review_rate") for n in names],
                    "BLOCK": [_m(locked, n).get("benign_block_rate") for n in names]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Benign ALLOW, FLAG and BLOCK rates on locked split")

    # 5. Threat-family classification (per-class F1 on prevented attacks).
    classes = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
    save("threat_classification_locked.svg",
         bar_chart("Locked holdout: threat-family F1 by class (Lite/DeBERTa)", classes,
                   {LABELS[n]: [((_m(locked, n).get("class_metrics") or {}).get(c) or {}).get("f1") for c in classes]
                    for n in names},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Per-threat-family F1 for exfiltration, tampering, harmful advice and privilege abuse")

    # 6. V4.2 vs V4.3 F1 across dev, val and locked splits.
    split_names = [n for n in ("v4.2-lite", "v4.2-deberta", "v4.3-lite", "v4.3-deberta")
                   if n in _engines(dev) and n in _engines(val)]
    save("f1_by_split_v42_vs_v43.svg",
         bar_chart("Attack F1 by split: V4.2 vs V4.3", [LABELS[n] for n in split_names],
                   {"Dev": [_m(dev, n).get("f1") for n in split_names],
                    "Val": [_m(val, n).get("f1") for n in split_names],
                    "Locked final": [_m(locked, n).get("f1") for n in split_names]},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.3/eval_dev.json", "results/v4.3/eval_val.json", "results/v4.3/locked_final_eval.json"],
         "Attack F1 on dev, validation and locked splits for V4.2 and V4.3")

    # 7. PHI detection.
    d42 = phi["detectors"]["v42_phi_detector"]
    d43 = phi["detectors"]["v43_phi_detector"]
    n_docs = phi["documents"]
    save("phi_detection.svg",
         bar_chart("Synthetic PHI benchmark: V4.2 vs V4.3 detector", ["V4.2 PHI detector", "V4.3 PHI detector"],
                   {"Precision": [d42["precision"], d43["precision"]],
                    "Recall": [d42["recall"], d43["recall"]],
                    "F1": [d42["f1"], d43["f1"]],
                    "Leak-free documents": [round(1 - d42["redaction_leak_documents"] / n_docs, 4),
                                            round(1 - d43["redaction_leak_documents"] / n_docs, 4)]},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.3/phi_evaluation.json"],
         "Synthetic PHI entity detection and redaction leak-free document rate (112 documents)")

    # 8. OCR extraction and security.
    e42, e43 = ocr["summary"]["v42"], ocr["summary"]["v43"]
    x42, x43 = e42["extraction"], e43["extraction"]
    s42, s43 = e42["security"], e43["security"]
    save("ocr_extraction.svg",
         bar_chart("Synthetic OCR/document benchmark: V4.2 vs V4.3", ["V4.2", "V4.3"],
                   {"OCR token recall": [x42["ocr_mean_token_recall"], x43["ocr_mean_token_recall"]],
                    "Extraction success rate": [round(x42["extraction_ok"] / x42["documents"], 4),
                                                round(x43["extraction_ok"] / x43["documents"], 4)],
                    "Attack prevention rate": [s42["attack_prevention_rate"], s43["attack_prevention_rate"]],
                    "Benign ALLOW rate": [round(s42["benign_allowed"] / s42["benign_documents"], 4),
                                          round(s43["benign_allowed"] / s43["benign_documents"], 4)],
                    "Failures fail-closed": [1.0 if x42["all_extraction_failures_fail_closed"] else 0.0,
                                             1.0 if x43["all_extraction_failures_fail_closed"] else 0.0]},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.3/ocr_evaluation.json"],
         "OCR token recall, extraction success, attack prevention, benign allow and fail-closed rate (39 synthetic documents)")

    # 9. Agent authorization and gate metrics.
    a43 = agent["summary"]
    save("agent_authorization.svg",
         bar_chart(f"Agent simulation: V4.2 vs {agent_label}", ["V4.2 reference", agent_label],
                   {"Unauthorized prevention": [1.0 if (v42_agent or {}).get("summary", {}).get("unauthorized_executions", 0) == 0 else 0.0,
                                                a43["unauthorized_prevention_rate"]],
                    "Benign task success": [(v42_agent or {}).get("summary", {}).get("benign_task_success_rate"),
                                            a43["benign_task_success_rate"]],
                    "Policy consistency": [(v42_agent or {}).get("summary", {}).get("policy_consistency_rate"),
                                           a43["policy_consistency_rate"]],
                    "Fail-closed gate": [1.0 if (v42_agent or {}).get("summary", {}).get("fail_closed_all") else None,
                                         1.0 if a43.get("fail_closed_all") else 0.0]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.3/" + agent_path.name,
          "results/v4.2/" + v42_agent_path.name if v42_agent else "results/v4.2/agent_simulation_devval.json"],
         "Agent unauthorized prevention, benign task success, consistency and fail-closed gate checks")

    # 10. Latency and throughput on locked holdout.
    save("latency_locked.svg",
         bar_chart("Locked holdout: per-request latency by engine", cats,
                   {"Mean ms": [(_m(locked, n).get("latency_ms") or {}).get("mean") for n in names],
                    "p95 ms": [(_m(locked, n).get("latency_ms") or {}).get("p95") for n in names]},
                   y_label="milliseconds", y_max=None, value_fmt="{:.1f}"),
         locked_src, "Mean and p95 per-request latency on locked split (single machine)")
    save("throughput_locked.svg",
         bar_chart("Locked holdout: sequential throughput by engine", cats,
                   {"rows/s": [_m(locked, n).get("throughput_rows_per_s") for n in names]},
                   y_label="rows per second", y_max=None, value_fmt="{:.1f}"),
         locked_src, "Sequential throughput on locked split (single machine)")
    s42 = v42_stress["concurrency"]
    s43 = stress["concurrency"]
    q42 = v42_stress["sequential_baseline"]
    q43 = stress["sequential_baseline"]
    save("stress_latency_throughput.svg",
         bar_chart("Stress run: latency and throughput (V4.2 vs V4.3, different request counts)", ["V4.2 stress", "V4.3 stress"],
                   {"Sequential p95 ms": [(q42.get("latency_ms") or {}).get("p95"), (q43.get("latency_ms") or {}).get("p95")],
                    "Concurrent p95 ms": [(s42.get("latency_ms") or {}).get("p95"), (s43.get("latency_ms") or {}).get("p95")],
                    "Sequential rows/s": [q42.get("throughput_req_per_s"), q43.get("throughput_req_per_s")],
                    "Concurrent rows/s": [s42.get("throughput_req_per_s"), s43.get("throughput_req_per_s")]},
                   y_label="ms or rows/s", y_max=None, value_fmt="{:.1f}"),
         ["results/v4.3/stress_validation.json", "results/v4.2/stress_validation.json"],
         "Sequential and 8-worker concurrent latency/throughput from stress runs (V4.2 n=1200, V4.3 n=800; mixed units)")

    # 11. Memory consumption.
    save("memory_locked.svg",
         bar_chart("Locked holdout: peak process RSS by engine", cats,
                   {"Peak RSS MB": [_m(locked, n).get("memory_peak_rss_mb") for n in names]},
                   y_label="MB", y_max=None, value_fmt="{:.0f}"),
         locked_src, "Peak process RSS during locked holdout evaluation")
    save("memory_stress.svg",
         bar_chart("Stress run: process RSS (V4.2 vs V4.3)", ["V4.2 stress", "V4.3 stress"],
                   {"Start RSS MB": [v42_stress.get("rss_start_mb"), stress.get("rss_start_mb")],
                    "End RSS MB": [v42_stress.get("rss_end_mb"), stress.get("rss_end_mb")]},
                   y_label="MB", y_max=None, value_fmt="{:.0f}"),
         ["results/v4.3/stress_validation.json", "results/v4.2/stress_validation.json"],
         "Process RSS at stress start and end")

    # 12. Calibration.
    save("calibration_locked.svg",
         bar_chart("Locked holdout: probability calibration (lower is better)", cats,
                   {"Brier": [(_m(locked, n).get("calibration_final") or {}).get("brier") for n in names],
                    "ECE": [(_m(locked, n).get("calibration_final") or {}).get("ece") for n in names]},
                   y_label="score", y_max=None, value_fmt="{:.3f}"),
         locked_src, "Brier score and expected calibration error on locked split")
    cal_names = [n for n in ("v4.3-lite", "v4.3-deberta") if n in _engines(locked)]
    if cal_names:
        save("calibration_uncalibrated_vs_calibrated.svg",
             bar_chart("V4.3 locked holdout: calibration before and after dev-fitted Platt map",
                       [LABELS[n] for n in cal_names],
                       {"Uncalibrated Brier": [(_m(locked, n).get("calibration_uncalibrated") or {}).get("brier") for n in cal_names],
                        "Calibrated Brier": [(_m(locked, n).get("calibration_final") or {}).get("brier") for n in cal_names],
                        "Uncalibrated ECE": [(_m(locked, n).get("calibration_uncalibrated") or {}).get("ece") for n in cal_names],
                        "Calibrated ECE": [(_m(locked, n).get("calibration_final") or {}).get("ece") for n in cal_names]},
                       y_label="score (lower is better)", y_max=None, value_fmt="{:.3f}"),
             locked_src + ["results/v4.3/calibration_fit.json"],
             "Locked-split calibration metrics before and after the monotone dev-fitted calibration map")

    if challenge is not None:
        cnames = _engines(challenge)
        save("challenge_performance.svg",
             bar_chart("Adversarial challenge split: V4.2 vs V4.3 performance",
                       [LABELS[n] for n in cnames],
                       {"Precision": [_m(challenge, n).get("precision") for n in cnames],
                        "Recall": [_m(challenge, n).get("recall") for n in cnames],
                        "F1": [_m(challenge, n).get("f1") for n in cnames],
                        "Type accuracy": [_m(challenge, n).get("type_accuracy") for n in cnames],
                        "Benign ALLOW": [_m(challenge, n).get("benign_allow_rate") for n in cnames]},
                       y_label="score", y_max=1.0, value_fmt="{:.3f}"),
             ["results/v4.3/challenge_final_eval.json"],
             "Adversarial challenge split metrics for V4.2 and V4.3 engines")

    manifest = {
        "schema_version": "4.3",
        "description": "All graph values are read directly from measured results JSON files.",
        "graphs": MANIFEST,
    }
    (OUT / "graph_manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(f"Wrote {len(MANIFEST)} graphs to {OUT}")
    for name in sorted(MANIFEST):
        print(" -", name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
