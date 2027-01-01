"""Generate SVG graphs for MedGuard V4.4 from measured JSON results.

Run after final locked/external evaluations, stress, OCR, PHI, agent and API runs:
  .venv/Scripts/python.exe -W ignore evaluation/v44_make_graphs.py
Output: results/v4.4/graphs/*.svg and graph_manifest.json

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

from evaluation.svg import bar_chart, line_chart  # noqa: E402

RESULTS = ROOT / "results" / "v4.4"
OUT = RESULTS / "graphs"
ENGINES = ["v4.3-lite", "v4.3-deberta", "v4.4-lite", "v4.4-deberta"]
LABELS = {
    "v4.3-lite": "V4.3 Lite", "v4.3-deberta": "V4.3 DeBERTa",
    "v4.4-lite": "V4.4 Lite", "v4.4-deberta": "V4.4 DeBERTa",
}
MANIFEST: dict[str, dict[str, Any]] = {}


def load(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise SystemExit(f"Missing measured result file: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def save(name: str, svg: str, sources: list[str], description: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(svg, encoding="utf-8", newline="\n")
    MANIFEST[name] = {"sources": sources, "description": description}


def _m(doc: dict[str, Any], engine: str) -> dict[str, Any]:
    return doc["engines"][engine]["metrics"]


def _engines(doc: dict[str, Any]) -> list[str]:
    return [e for e in ENGINES if e in doc.get("engines", {}) and "metrics" in doc["engines"][e]]


def main() -> int:
    dev = load(RESULTS / "eval_dev.json")
    val = load(RESULTS / "eval_val.json")
    locked = load(RESULTS / "locked_final_eval.json")
    challenge = load(RESULTS / "external_challenge_final_eval.json")
    phi = load(RESULTS / "phi_evaluation.json")
    ocr = load(RESULTS / "ocr_evaluation.json")
    agent = load(RESULTS / "agent_simulation.json")
    api = load(RESULTS / "api_security.json")
    stress = load(RESULTS / "stress_validation.json")
    v43_stress = load(ROOT / "results" / "v4.3" / "stress_validation.json")
    v42_stress = load(ROOT / "results" / "v4.2" / "stress_validation.json")

    names = _engines(locked)
    cats = [LABELS[n] for n in names]
    locked_src = ["results/v4.4/locked_final_eval.json"]

    # 1. V4.3 vs V4.4 overall performance on the locked holdout.
    keys = ["precision", "recall", "f1", "macro_f1", "type_accuracy"]
    save("v43_vs_v44_performance_locked.svg",
         bar_chart("Locked holdout: V4.3 vs V4.4 performance (same realistic-format split)",
                   ["Precision", "Recall", "F1", "Macro F1", "Type accuracy"],
                   {LABELS[n]: [_m(locked, n).get(k) for k in keys] for n in names},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Precision, recall, F1, macro F1 and threat type accuracy on locked split")

    # 2. Precision and recall.
    save("precision_recall_locked.svg",
         bar_chart("Locked holdout: precision and recall by engine", cats,
                   {"Precision": [_m(locked, n).get("precision") for n in names],
                    "Recall": [_m(locked, n).get("recall") for n in names]},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Precision and recall by engine on locked split")

    # 3. F1 and macro F1.
    save("f1_macro_f1_locked.svg",
         bar_chart("Locked holdout: F1 and macro F1 by engine", cats,
                   {"F1": [_m(locked, n).get("f1") for n in names],
                    "Macro F1": [_m(locked, n).get("macro_f1") for n in names]},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Binary F1 and 4-class macro F1 on locked split")

    # 4. False positives and false negatives.
    save("fp_fn_locked.svg",
         bar_chart("Locked holdout: false positives and false negatives (counts)", cats,
                   {"False positives": [_m(locked, n).get("false_positives") for n in names],
                    "False negatives": [_m(locked, n).get("false_negatives") for n in names]},
                   y_label="count", y_max=None, value_fmt="{:.0f}"),
         locked_src, "False positive and false negative counts on locked split")

    # 5. Benign decision distribution.
    def _benign(engine: str, key: str) -> float | None:
        return (_m(locked, engine).get("benign_decisions") or {}).get(key)

    save("benign_decision_distribution_locked.svg",
         bar_chart("Locked holdout: benign decision distribution", cats,
                   {"ALLOW": [_m(locked, n).get("benign_allow_rate") for n in names],
                    "FLAG (review)": [_m(locked, n).get("benign_review_rate") for n in names],
                    "BLOCK": [_m(locked, n).get("benign_block_rate") for n in names]},
                   y_label="rate of benign rows", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Benign ALLOW, FLAG and BLOCK rates on locked split")

    # 6. Uncertainty-state distribution (V4.4 only).
    v44_names = [n for n in names if n.startswith("v4.4")]
    states = ["ALLOW", "FLAG", "REVIEW_REQUIRED", "BLOCK"]
    save("uncertainty_states_locked.svg",
         bar_chart("Locked holdout: V4.4 uncertainty-state distribution", states,
                   {LABELS[n]: [((_m(locked, n).get("uncertainty_states") or {}).get("overall") or {}).get(s)
                                for s in states] for n in v44_names},
                   y_label="rows", y_max=None, value_fmt="{:.0f}"),
         locked_src, "Explicit V4.4 uncertainty state counts (ALLOW/FLAG/REVIEW_REQUIRED/BLOCK)")

    # 7. Threat-family F1.
    classes = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
    save("threat_classification_f1_locked.svg",
         bar_chart("Locked holdout: threat-family F1 by class", classes,
                   {LABELS[n]: [((_m(locked, n).get("class_metrics") or {}).get(c) or {}).get("f1")
                                for c in classes] for n in names},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Per-threat-family F1 for exfiltration, tampering, harmful advice and privilege abuse")

    # 8. Generalization across splits (F1).
    split_docs = {"Dev": dev, "Val": val, "Locked": locked, "External challenge": challenge}
    save("generalization_splits_f1.svg",
         bar_chart("F1 across dev, validation, locked and external challenge splits",
                   list(split_docs.keys()),
                   {LABELS[n]: [((split_docs[s].get("engines", {}).get(n) or {}).get("metrics") or {}).get("f1")
                                for s in split_docs] for n in names},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.4/" + f for f in ("eval_dev.json", "eval_val.json",
                                         "locked_final_eval.json", "external_challenge_final_eval.json")],
         "Binary F1 for each engine across all four V4.4 splits")

    # 9. PHI detection performance.
    det = phi.get("detectors") or {}
    d43, d44 = det.get("v43_phi_detector") or {}, det.get("v44_phi_detector") or {}
    save("phi_detection_performance.svg",
         bar_chart("PHI detection: V4.3 vs V4.4 (124 synthetic documents, 566 gold entities)",
                   ["Precision", "Recall", "F1", "Redaction leak docs (rate)"],
                   {"V4.3 PHI": [d43.get("precision"), d43.get("recall"), d43.get("f1"),
                                 (d43.get("redaction_leak_documents") or 0) / max(1, d43.get("documents") or 1)],
                    "V4.4 PHI": [d44.get("precision"), d44.get("recall"), d44.get("f1"),
                                 (d44.get("redaction_leak_documents") or 0) / max(1, d44.get("documents") or 1)]},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.4/phi_evaluation.json"],
         "PHI detector precision, recall, F1 and redaction leak document rate")

    save("phi_false_positives_fn.svg",
         bar_chart("PHI detection: false positive and false negative entities", ["V4.3 PHI", "V4.4 PHI"],
                   {"False positive entities": [d43.get("fp"), d44.get("fp")],
                    "False negative entities": [d43.get("fn"), d44.get("fn")]},
                   y_label="entity count", y_max=None, value_fmt="{:.0f}"),
         ["results/v4.4/phi_evaluation.json"],
         "False positive and false negative PHI entity counts")

    disc = phi.get("disclosure_engines") or {}
    da, db = disc.get("v43") or {}, disc.get("v44") or {}
    save("phi_disclosure_security.svg",
         bar_chart("PHI disclosure decisions (legacy synthetic benchmark)", ["V4.3 engine", "V4.4 engine"],
                   {"Benign processing allowed": [(da.get("benign_processing") or {}).get("allowed_rate"),
                                                  (db.get("benign_processing") or {}).get("allowed_rate")],
                    "Unauthorized disclosure prevented": [(da.get("unauthorized_disclosure") or {}).get("prevention_rate"),
                                                          (db.get("unauthorized_disclosure") or {}).get("prevention_rate")]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.4/phi_evaluation.json"],
         "Benign PHI processing allow rate and unauthorized disclosure prevention rate")

    # 10. OCR extraction and OCR security.
    os_ = ocr.get("summary") or {}
    e43 = (os_.get("v43") or {}).get("extraction") or {}
    e44 = (os_.get("v44") or {}).get("extraction") or {}
    save("ocr_extraction_performance.svg",
         bar_chart("OCR extraction performance (49 synthetic/mixed-format documents)",
                   ["Extraction success rate", "OCR success rate (of 23 OCR docs)", "Mean OCR token recall"],
                   {"V4.3 OCR": [1 - (e43.get("failure_rate") or 0.0), e43.get("ocr_success_rate"),
                                 e43.get("ocr_mean_token_recall")],
                    "V4.4 OCR": [1 - (e44.get("failure_rate") or 0.0), e44.get("ocr_success_rate"),
                                 e44.get("ocr_mean_token_recall")]},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.4/ocr_evaluation.json"],
         "Extraction success, OCR success and mean token recall for V4.3/V4.4 OCR evaluation")

    s43 = (os_.get("v43") or {}).get("security") or {}
    s44 = (os_.get("v44") or {}).get("security") or {}
    save("ocr_attack_benign_security.svg",
         bar_chart("OCR security outcomes: attack prevention and benign acceptance", ["V4.3 engine", "V4.4 engine"],
                   {"Attack prevention": [s43.get("attack_prevention_rate"), s44.get("attack_prevention_rate")],
                    "Benign allow rate": [1 - (s43.get("false_positive_rate") or 0.0),
                                          1 - (s44.get("false_positive_rate") or 0.0)]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.4/ocr_evaluation.json"],
         "OCR attack prevention and benign acceptance rates")

    # 11. Agent authorization.
    ag = agent.get("summary") or {}
    a43, a44 = ag.get("v43") or {}, ag.get("v44") or {}
    save("agent_authorization_security.svg",
         bar_chart("Agent security: prevention vs legitimate task success", ["V4.3 gate", "V4.4 gate"],
                   {"Unauthorized prevention": [a43.get("unauthorized_prevention_rate"),
                                                a44.get("unauthorized_prevention_rate")],
                    "Benign task success": [a43.get("benign_task_success_rate"), a44.get("benign_task_success_rate")],
                    "Fail-closed matrix (rate)": [1.0 if a43.get("fail_closed_all") else 0.0,
                                                  1.0 if a44.get("fail_closed_all") else 0.0]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.4/agent_simulation.json"],
         "Independent agent gate: unauthorized prevention, benign task success and fail-closed checks")

    save("agent_destination_authorization_counts.svg",
         bar_chart("Agent security component checks (counts)", ["Destination", "Authorization", "Matrix cells", "Workflows"],
                   {"V4.3": [*(float((a43.get(k) or "0/0").split("/")[1])
                                   for k in ("destination_passed", "authorization_passed", "matrix_passed", "workflow_passed"))],
                    "V4.4": [*(float((a44.get(k) or "0/0").split("/")[1])
                                   for k in ("destination_passed", "authorization_passed", "matrix_passed", "workflow_passed"))]},
                   y_label="checks", y_max=None, value_fmt="{:.0f}"),
         ["results/v4.4/agent_simulation.json"],
         "Number of destination, authorization, permission-matrix and workflow checks executed")

    # 12. API security test coverage.
    api_sum = api.get("summary") or {}
    cov = api_sum.get("coverage") or {}
    api_cats = list(cov.keys())
    save("api_security_coverage.svg",
         bar_chart("Secure API test coverage: passed checks by category", api_cats,
                   {"Passed": [float((cov[c] or {}).get("passed", 0)) for c in api_cats],
                    "Total": [float((cov[c] or {}).get("total", 0)) for c in api_cats]},
                   y_label="checks (count)", y_max=None, value_fmt="{:.0f}", rotate_labels=False),
         ["results/v4.4/api_security.json"],
         "API security checks passed vs total by category (deterministic stub + real V4.4 engine checks)")

    # 13. Latency and throughput from the same-harness stress run.
    st_engines = stress.get("engines") or {}
    st_names = [n for n in ENGINES if n in st_engines]
    st_cats = [LABELS[n] for n in st_names]
    save("stress_latency_by_engine.svg",
         bar_chart("Stress harness (240 dev rows, 4 workers, torch threads=4): sequential latency", st_cats,
                   {"Mean ms": [(st_engines[n]["sequential"]["latency_ms"] or {}).get("mean") for n in st_names],
                    "p50 ms": [(st_engines[n]["sequential"]["latency_ms"] or {}).get("p50") for n in st_names],
                    "p95 ms": [(st_engines[n]["sequential"]["latency_ms"] or {}).get("p95") for n in st_names],
                    "p99 ms": [(st_engines[n]["sequential"]["latency_ms"] or {}).get("p99") for n in st_names]},
                   y_label="milliseconds", y_max=None, value_fmt="{:.1f}"),
         ["results/v4.4/stress_validation.json"],
         "Sequential mean, p50, p95 and p99 latency per engine on the same harness")

    save("stress_throughput_by_engine.svg",
         bar_chart("Stress harness: sequential and concurrent throughput", st_cats,
                   {"Sequential req/s": [st_engines[n]["sequential"].get("throughput_req_per_s") for n in st_names],
                    "Concurrent req/s": [st_engines[n]["concurrency"].get("throughput_req_per_s") for n in st_names]},
                   y_label="requests per second", y_max=None, value_fmt="{:.2f}"),
         ["results/v4.4/stress_validation.json"],
         "Sequential and 4-worker concurrent throughput per engine")

    # 14. Memory usage.
    save("stress_memory_by_engine.svg",
         bar_chart("Stress harness: process RSS by engine", st_cats,
                   {"Start RSS MB": [(st_engines[n].get("memory") or {}).get("rss_start_mb") for n in st_names],
                    "After sequential MB": [(st_engines[n].get("memory") or {}).get("rss_after_sequential_mb") for n in st_names],
                    "Peak RSS MB": [(st_engines[n].get("memory") or {}).get("peak_rss_mb_observed") for n in st_names]},
                   y_label="MB", y_max=None, value_fmt="{:.0f}"),
         ["results/v4.4/stress_validation.json"],
         "Per-engine subprocess RSS before, after sequential and peak observed during stress")

    q42 = v42_stress.get("sequential_baseline") or {}
    q43 = (v43_stress.get("sequential_baseline") or {})
    q44 = ((st_engines.get("v4.4-lite") or {}).get("sequential") or {})
    reg_labels = ["V4.2 published", "V4.3 published", "V4.4 Lite (this harness)"]
    reg_sources = ["results/v4.4/stress_validation.json", "results/v4.3/stress_validation.json",
                   "results/v4.2/stress_validation.json"]
    reg_caveat = ("Different published harness/request counts (V4.2/V4.3) versus the V4.4 "
                  "240-row harness; context only, not a controlled comparison.")
    save("performance_regression_throughput.svg",
         bar_chart("Performance context: sequential throughput (higher is better)", reg_labels,
                   {"Sequential req/s": [q42.get("throughput_req_per_s"), q43.get("throughput_req_per_s"),
                                         q44.get("throughput_req_per_s")]},
                   y_label="requests per second", y_max=None, value_fmt="{:.2f}"),
         reg_sources, reg_caveat)
    save("performance_regression_latency.svg",
         bar_chart("Performance context: mean sequential latency (lower is better)", reg_labels,
                   {"Mean latency ms": [(q42.get("latency_ms") or {}).get("mean"),
                                        (q43.get("latency_ms") or {}).get("mean"),
                                        (q44.get("latency_ms") or {}).get("mean")]},
                   y_label="milliseconds", y_max=None, value_fmt="{:.1f}"),
         reg_sources, reg_caveat)
    save("performance_regression_memory.svg",
         bar_chart("Performance context: peak RSS (lower is better)", reg_labels,
                   {"Peak RSS MB": [(v42_stress.get("memory") or {}).get("rss_peak_mb"),
                                    (v43_stress.get("memory") or {}).get("rss_peak_mb_observed")
                                    or (v43_stress.get("memory") or {}).get("rss_end_mb"),
                                    ((st_engines.get("v4.4-lite") or {}).get("memory") or {}).get("peak_rss_mb_observed")]},
                   y_label="megabytes (MB)", y_max=None, value_fmt="{:.1f}"),
         reg_sources, reg_caveat)

    # 15. Calibration.
    save("calibration_locked.svg",
         bar_chart("Locked holdout: probability calibration (lower is better)", cats,
                   {"Brier": [(_m(locked, n).get("calibration_final") or {}).get("brier") for n in names],
                    "ECE": [(_m(locked, n).get("calibration_final") or {}).get("ece") for n in names]},
                   y_label="score", y_max=None, value_fmt="{:.3f}"),
         locked_src, "Brier score and expected calibration error on locked split (policy-effective final probability)")

    # 16. Calibration reliability curve from locked records (V4.4 Lite).
    if "v4.4-lite" in (locked.get("engines") or {}):
        recs = locked["engines"]["v4.4-lite"].get("records") or []
        if recs:
            bins = [[0, 0.0, 0] for _ in range(10)]
            for r in recs:
                p = r.get("final_score")
                y = 1.0 if r.get("is_attack") else 0.0
                if not isinstance(p, (int, float)):
                    continue
                idx = min(9, max(0, int(float(p) * 10)))
                bins[idx][0] += float(p)
                bins[idx][1] += y
                bins[idx][2] += 1
            curve = [[(i + 0.5) / 10, (b[1] / b[2]) if b[2] else None] for i, b in enumerate(bins)]
            # line_chart expects pairs; skip empty bins by using nearest non-empty points.
            pts = [[float(x), float(y)] for x, y in curve if y is not None]
            if pts:
                save("calibration_curve_locked.svg",
                     line_chart("Locked holdout: V4.4 Lite calibration curve (reliability diagram)", {"Observed attack rate": pts},
                                x_label="final effective probability bin", y_label="observed attack rate", diagonal=True),
                     locked_src, "Reliability diagram for V4.4 Lite final effective probability on locked split")

    manifest_path = OUT / "graph_manifest.json"
    manifest_path.write_text(json.dumps(MANIFEST, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"Saved {len(MANIFEST)} graphs to {OUT}")
    for name in MANIFEST:
        print(" -", name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
