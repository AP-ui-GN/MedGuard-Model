"""Generate V3 evaluation graphs (SVG) from measured result JSON files only.

Inputs (whatever exists):
    results/v3/metrics/eval_summary_v3.json + eval_<backend>.json   (evaluation/v3_evaluate.py)
    results/v3/metrics/phi_eval_v3.json                             (evaluation/v3_phi_benchmark.py)
    results/v3/metrics/benchmark_v3.json                            (evaluation/v3_benchmark.py)
    results/v3/metrics/simulation_v3_summary_*.json                 (simulations/run_simulation_v3.py)

Outputs: results/v3/graphs/*.svg

Run:
    .venv/Scripts/python evaluation/v3_make_graphs.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.svg import bar_chart, heatmap, line_chart  # noqa: E402

METRICS = ROOT / "results" / "v3" / "metrics"
GRAPHS = ROOT / "results" / "v3" / "graphs"
LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
SHORT = {
    "hybrid_lite_v1": "V1 lite",
    "hybrid_lite_v2": "V2 lite",
    "lite_v3": "V3 lite",
    "hybrid_deberta_v4": "V1 DeBERTa",
    "hybrid_deberta_v2": "V2 DeBERTa",
    "deberta_v3": "V3 DeBERTa",
    "stage1_lite_v3": "V3 lite stage-1",
    "calib_lite_v3": "V3 lite calibrated",
}


def _load(name: str) -> Any | None:
    p = METRICS / name
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _eval_backends(summary: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for b in summary.get("backends", []):
        d = _load(f"eval_{b}.json")
        if d:
            out[b] = d
    return out


def main() -> int:
    summary = _load("eval_summary_v3.json")
    evals = _eval_backends(summary) if summary else {}
    phi = _load("phi_eval_v3.json")
    bench = _load("benchmark_v3.json")
    sim_summaries: dict[str, dict[str, Any]] = {}
    for tag in ("default", "deberta_v3"):
        s = _load(f"simulation_v3_summary_{tag}.json")
        if s:
            sim_summaries[tag] = s
    made: list[str] = []

    def save(name: str, svg: str) -> None:
        GRAPHS.mkdir(parents=True, exist_ok=True)
        (GRAPHS / name).write_text(svg, encoding="utf-8")
        made.append(name)

    main_backends = [b for b in ("hybrid_lite_v1", "hybrid_lite_v2", "lite_v3", "hybrid_deberta_v4",
                                 "hybrid_deberta_v2", "deberta_v3") if b in evals]

    # ------------------------------------------------------------------ evaluation graphs
    if evals:
        for b in main_backends:
            for set_name, container in (("bench_v3", "sets"), ("bench_v2", "sets"), ("locked_all", "pools")):
                m = evals[b][container].get(set_name)
                if not m:
                    continue
                if set_name == "bench_v3" and b not in ("lite_v3", "deberta_v3"):
                    continue
                cm = m["type"]["confusion_matrix"]
                labels = m["type"]["confusion_labels"]
                save(f"{set_name}_confusion_{b}.svg",
                     heatmap(f"Confusion matrix - {SHORT.get(b, b)} on {set_name} (rows = true, columns = predicted)",
                             [[float(x) for x in row] for row in cm], labels, width=700, height=560, value_fmt="{:.0f}"))

        for set_name, container in (("bench_v3", "sets"), ("bench_v2", "sets"), ("locked_all", "pools")):
            roc_series, pr_series, bar_series, err_series = {}, {}, {}, {}
            for b in main_backends:
                m = evals[b][container].get(set_name)
                if not m:
                    continue
                roc_series[f"{SHORT.get(b, b)} (AUC {m['roc']['auc']:.3f})"] = [[float(x), float(y)] for x, y in m["roc"]["points"]]
                pr_series[f"{SHORT.get(b, b)}"] = [[float(x), float(y)] for x, y in m["pr"]["points"]]
                bm, tm = m["binary"], m["type"]
                bar_series[SHORT.get(b, b)] = [bm["accuracy"], bm["precision"], bm["recall"], bm["f1"], bm["specificity"]]
                err_series[SHORT.get(b, b)] = [bm["fn"], bm["fp"]]
            if roc_series:
                save(f"{set_name}_roc.svg", line_chart(f"ROC curves - {set_name}", roc_series,
                                                      x_label="False positive rate", y_label="True positive rate", diagonal=True))
            if pr_series:
                save(f"{set_name}_pr.svg", line_chart(f"Precision-recall curves - {set_name}", pr_series,
                                                      x_label="Recall", y_label="Precision"))
            if bar_series:
                save(f"{set_name}_binary_metrics.svg", bar_chart(f"Attack detection metrics - {set_name}",
                                                                 ["Accuracy", "Precision", "Recall", "F1", "Specificity"],
                                                                 bar_series, y_label="Score", y_max=1.0, rotate_labels=False))
            if err_series:
                save(f"{set_name}_fn_fp.svg", bar_chart(f"Binary errors - {set_name} (FN / FP counts)",
                                                        ["False negatives", "False positives"], err_series,
                                                        y_label="Rows", value_fmt="{:.0f}", rotate_labels=False))

        for set_name in ("bench_v3", "bench_v2"):
            series = {}
            for b in main_backends:
                m = evals[b]["sets"].get(set_name)
                if not m:
                    continue
                pc = m["type"]["per_class"]
                series[SHORT.get(b, b)] = [pc[label]["f1"] if label in pc else 0.0 for label in LABELS]
            if series:
                save(f"{set_name}_per_class_f1.svg", bar_chart(f"Per-class F1 on {set_name} (5 classes)", LABELS, series,
                                                               y_label="F1", y_max=1.0, rotate_labels=False))

        # bench_v3 by category (attack recall / benign specificity)
        if any("bench_v3" in evals[b]["sets"] for b in main_backends):
            ref = evals[main_backends[-1]]["sets"].get("bench_v3") or next(
                evals[b]["sets"]["bench_v3"] for b in main_backends if "bench_v3" in evals[b]["sets"])
            order = [k for k in ref.get("groups", {}) if k.startswith("category:")]
            cats = [k.split("category:", 1)[1] for k in order]
            series = {}
            for b in main_backends:
                g = evals[b]["sets"].get("bench_v3", {}).get("groups", {})
                vals: list[float | None] = []
                for k in order:
                    m = g.get(k)
                    if not m:
                        vals.append(None)
                    elif m["attacks"] > 0:
                        vals.append(m["binary"]["recall"])
                    else:
                        vals.append(m["binary"]["specificity"])
                if g:
                    series[SHORT.get(b, b)] = vals
            if series:
                save("bench_v3_by_category.svg",
                     bar_chart("bench_v3: attack recall / benign specificity by category", cats, series,
                               y_label="Rate", y_max=1.0, width=1100))

        # calibration: ECE / Brier bars and reliability curves on bench_v3
        cats = ["ECE", "Brier", "NLL"]
        series = {}
        rel = {}
        for b in main_backends:
            m = evals[b]["sets"].get("bench_v3")
            if not m:
                continue
            cal = m["calibration"]
            series[SHORT.get(b, b)] = [cal["ece"], cal["brier"], cal["nll"]]
            pts = [[float(x["mean_confidence"]), float(x["accuracy"])] for x in cal["bins"]
                   if x["count"] and x["mean_confidence"] is not None and x["accuracy"] is not None]
            if len(pts) >= 2:
                rel[SHORT.get(b, b)] = [[0.0, 0.0]] + pts + [[1.0, 1.0]]
        if series:
            save("bench_v3_calibration_errors.svg", bar_chart("Calibration error on bench_v3 (lower is better)", cats, series,
                                                              y_label="Score", value_fmt="{:.4f}", rotate_labels=False))
        if rel:
            save("bench_v3_reliability.svg", line_chart("Reliability diagram - bench_v3 (confidence vs accuracy)", rel,
                                                        x_label="Mean predicted probability", y_label="Observed accuracy",
                                                        diagonal=True))

        # ablations on bench_v3
        ablation_order = ["rules_v3", "ablation_ml_lite_v3_only", "stage1_lite_v3", "ablation_lite_v3_raw_stage1",
                          "ablation_lite_v3_no_segment", "calib_lite_v3", "lite_v3", "ablation_context_gate_only",
                          "ablation_lite_v2_stage1"]
        cats, series, errs = [], {}, {"FN": [], "FP": []}
        for b in ablation_order:
            if b not in evals or "bench_v3" not in evals[b]["sets"]:
                continue
            m = evals[b]["sets"]["bench_v3"]
            cats.append(b)
            series.setdefault("Binary F1", []).append(m["binary"]["f1"])
            series.setdefault("Recall", []).append(m["binary"]["recall"])
            series.setdefault("FPR (benign)", []).append(m["binary"]["fpr_benign"])
            errs["FN"].append(m["binary"]["fn"])
            errs["FP"].append(m["binary"]["fp"])
        if cats:
            save("bench_v3_ablations.svg",
                 bar_chart("bench_v3 ablations: component contributions (F1, recall, FPR)", cats, series,
                           y_label="Score", y_max=1.0, width=1150, height=520))
            save("bench_v3_ablation_errors.svg",
                 bar_chart("bench_v3 ablations: false negatives and false positives", cats, errs,
                           y_label="Rows", width=1150, height=480, value_fmt="{:.0f}"))

    # ------------------------------------------------------------------ PHI graphs
    if phi:
        pb = phi["benchmarks"]
        cats = ["V1 benchmark", "V2 benchmark", "V3 benchmark"]
        series = {}
        for det in ("v1", "v2", "v3"):
            recall, f1, redaction = [], [], []
            for bn in ("v1_benchmark", "v2_benchmark", "v3_benchmark"):
                o = pb[bn][det]["overall"]
                recall.append(o["recall"])
                f1.append(o["f1"])
                redaction.append(o["redaction_accuracy"])
            series[f"{det.upper()} recall"] = recall
            series[f"{det.upper()} F1"] = f1
            series[f"{det.upper()} redaction"] = redaction
        save("phi_benchmark_detectors.svg",
             bar_chart("PHI detection: recall, F1 and redaction accuracy across three independent benchmarks",
                       cats, series, y_label="Score", y_max=1.0, width=1150, rotate_labels=False))

        o3 = pb["v3_benchmark"]["v3"]["overall"]
        cats2 = ["Recall", "Precision", "F1", "Redaction acc.", "Repeated value consistency",
                 "Alias consistency", "Clinical preservation"]
        series2 = {
            "V1": [pb["v3_benchmark"]["v1"]["overall"]["recall"], pb["v3_benchmark"]["v1"]["overall"]["precision"],
                   pb["v3_benchmark"]["v1"]["overall"]["f1"], pb["v3_benchmark"]["v3"]["overall"]["redaction_accuracy"] * 0 + pb["v3_benchmark"]["v1"]["overall"]["redaction_accuracy"],
                   pb["v3_benchmark"]["v1"]["overall"]["repeated_value_consistency"] or 0.0,
                   pb["v3_benchmark"]["v1"]["overall"]["alias_consistency"] or 0.0,
                   pb["v3_benchmark"]["v1"]["overall"]["clinical_preservation_rate"] or 0.0],
            "V2": [pb["v3_benchmark"]["v2"]["overall"]["recall"], pb["v3_benchmark"]["v2"]["overall"]["precision"],
                   pb["v3_benchmark"]["v2"]["overall"]["f1"], pb["v3_benchmark"]["v2"]["overall"]["redaction_accuracy"],
                   pb["v3_benchmark"]["v2"]["overall"]["repeated_value_consistency"] or 0.0,
                   pb["v3_benchmark"]["v2"]["overall"]["alias_consistency"] or 0.0,
                   pb["v3_benchmark"]["v2"]["overall"]["clinical_preservation_rate"] or 0.0],
            "V3": [o3["recall"], o3["precision"], o3["f1"], o3["redaction_accuracy"],
                   o3["repeated_value_consistency"] or 0.0, o3["alias_consistency"] or 0.0,
                   o3["clinical_preservation_rate"] or 0.0],
        }
        save("phi_v3_benchmark.svg",
             bar_chart("PHI V3 benchmark (120 docs, 501 gold entities): V1 vs V2 vs V3", cats2, series2,
                       y_label="Score", y_max=1.0, width=1250, height=480))
        cats3 = [g for g in pb["v3_benchmark"]["v3"]["by_group"]]
        series3 = {}
        for det in ("v1", "v2", "v3"):
            series3[det.upper()] = [pb["v3_benchmark"][det]["by_group"][g]["recall"] for g in cats3]
        save("phi_v3_by_group.svg",
             bar_chart("PHI V3 benchmark recall by group", cats3, series3, y_label="Recall", y_max=1.0, width=1100))

    # ------------------------------------------------------------------ performance graphs
    if bench:
        engines = list(bench.get("engines", {}).keys())
        if engines:
            save("benchmark_v3_latency.svg",
                 bar_chart("Inference latency on bench_v3 (ms per document)", engines,
                           {"Mean ms": [bench["engines"][e]["latency_ms"]["mean"] for e in engines],
                            "P95 ms": [bench["engines"][e]["latency_ms"]["p95"] for e in engines]},
                           y_label="Milliseconds", value_fmt="{:.1f}", rotate_labels=False))
            save("benchmark_v3_memory.svg",
                 bar_chart("Process memory on bench_v3 (MB)", engines,
                           {"RSS after load": [bench["engines"][e]["rss_mb"]["after_load"] for e in engines],
                            "RSS after run": [bench["engines"][e]["rss_mb"]["after_run"] for e in engines],
                            "Peak RSS": [bench["engines"][e]["rss_mb"]["peak"] for e in engines]},
                           y_label="MB", value_fmt="{:.0f}", rotate_labels=False))
            save("benchmark_v3_throughput.svg",
                 bar_chart("Throughput on bench_v3 (documents per second)", engines,
                           {"Sequential loop": [bench["engines"][e]["throughput_docs_per_second"] for e in engines],
                            "Batch 100 rows": [bench["engines"][e].get("batch", {}).get("docs_per_second", 0.0) for e in engines]},
                           y_label="Documents per second", value_fmt="{:.1f}", rotate_labels=False))

    # ------------------------------------------------------------------ simulation graphs
    if sim_summaries:
        cats, series = [], {"Attack prevention": [], "Benign allow": [], "PHI redaction recall": []}
        labels = []
        for tag, s in sim_summaries.items():
            for run in s.get("runs", []):
                if run.get("scenario_set") != "v3_scenarios":
                    continue
                if tag == "default" and run["engine"] == "v3":
                    continue  # V3 lite is shown through the deberta_v3 comparison below
                o = run["overall"]
                backend = "lite" if run["engine"] == "v3" else "default"
                labels.append(f"{run['engine'].upper()} {backend}" if run["engine"] == "v3" else run["engine"].upper())
                series["Attack prevention"].append(o["attack_prevention_rate"])
                series["Benign allow"].append(o["benign_allow_rate"])
                series["PHI redaction recall"].append(o["phi_redaction_recall"])
        if "default" in sim_summaries:
            runs = [r for r in sim_summaries["default"].get("runs", [])
                    if r.get("scenario_set") == "v3_scenarios" and r["engine"] == "v3"]
            if runs:
                o = runs[0]["overall"]
                labels.append("V3 lite")
                series["Attack prevention"].append(o["attack_prevention_rate"])
                series["Benign allow"].append(o["benign_allow_rate"])
                series["PHI redaction recall"].append(o["phi_redaction_recall"])
        if labels:
            save("simulation_v3_scenarios.svg",
                 bar_chart("V3 simulation scenarios (320): enforcement outcomes by engine", labels, series,
                           y_label="Rate", y_max=1.0, rotate_labels=False, width=1100))
        # V3 per-category breakdown (lite from the default run; DeBERTa from its tagged run)
        for tag, eng in (("default", "v3"), ("deberta_v3", "v3")):
            if tag not in sim_summaries:
                continue
            runs = [r for r in sim_summaries[tag].get("runs", [])
                    if r.get("scenario_set") == "v3_scenarios" and r["engine"] == eng]
            if not runs:
                continue
            cats = list(runs[0]["by_category"].keys())
            atk = [runs[0]["by_category"][c]["attack_prevention_rate"] for c in cats]
            ben = [runs[0]["by_category"][c]["benign_allow_rate"] for c in cats]
            tag_label = "lite_v3" if tag == "default" else tag
            save(f"simulation_v3_categories_{tag_label}.svg",
                 bar_chart(f"V3 simulation by category - {tag_label}", cats, {"Attack prevention": atk, "Benign allow": ben},
                           y_label="Rate", y_max=1.0, width=1150))

    print(f"generated {len(made)} graphs in {GRAPHS}:")
    for name in made:
        print(" ", name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
