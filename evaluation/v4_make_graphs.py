"""Generate V4 evaluation graphs (SVG) from measured result JSON files only.

Inputs (whatever exists):
    results/v4/metrics/eval_summary_v4.json + eval_<backend>.json / eval_engine_*_bench_v4.json
    results/v4/metrics/phi_eval_v4.json          (evaluation/v4_phi_benchmark.py)
    results/v4/metrics/phi_bench_v4_eval.json    (evaluation/v4_evaluate.py)
    results/v4/metrics/benchmark_v4.json         (evaluation/v4_benchmark.py)
    results/v4/metrics/simulation_v4_summary.json (simulations/run_simulation_v4.py)

Outputs: results/v4/graphs/*.svg

Run:
    .venv/Scripts/python evaluation/v4_make_graphs.py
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

METRICS = ROOT / "results" / "v4" / "metrics"
GRAPHS = ROOT / "results" / "v4" / "graphs"
SHORT = {
    "v3_lite": "V3 Lite",
    "v3_deberta": "V3 DeBERTa",
    "v4_lite": "V4 Lite",
    "v4_deberta": "V4 DeBERTa",
    "v4_rules_only": "V4 rules only",
    "v4_initial_only": "V4 initial head",
    "v4_binary_only": "V4 binary head",
    "v4_no_context_meta": "V4 no context meta",
    "engine_v3_lite": "V3 Lite engine",
    "engine_v3_deberta": "V3 DeBERTa engine",
    "engine_v4_lite": "V4 Lite engine",
    "engine_v4_deberta": "V4 DeBERTa engine",
    "engine_v4_lite_threshold_only": "V4 Lite threshold only",
    "engine_v4_lite_no_context_rules": "V4 Lite no context rules",
}
DETECTOR_MAIN = ["v3_lite", "v3_deberta", "v4_lite", "v4_deberta"]
ENGINE_MAIN = ["engine_v3_lite", "engine_v3_deberta", "engine_v4_lite", "engine_v4_deberta"]
ABLATIONS = ["v4_rules_only", "v4_initial_only", "v4_binary_only", "v4_no_context_meta", "v4_lite"]
ENGINE_ABLATIONS = ["engine_v4_lite_threshold_only", "engine_v4_lite_no_context_rules", "engine_v4_lite"]


def _load(name: str) -> Any | None:
    p = METRICS / name
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _load_eval(backend: str) -> dict[str, Any] | None:
    for fname in (f"eval_{backend}.json", f"eval_{backend}_bench_v4.json"):
        d = _load(fname)
        if d:
            return d
    return None


def main() -> int:
    summary = _load("eval_summary_v4.json")
    evals: dict[str, dict[str, Any]] = {}
    candidates = DETECTOR_MAIN + ABLATIONS + ENGINE_MAIN + ENGINE_ABLATIONS
    if summary:
        for b in summary.get("backends", []):
            if b not in candidates:
                candidates.append(b)
    for b in candidates:
        d = _load_eval(b)
        if d:
            evals[b] = d
    phi = _load("phi_eval_v4.json")
    phi_bench = _load("phi_bench_v4_eval.json")
    bench = _load("benchmark_v4.json")
    sim = _load("simulation_v4_summary.json")
    made: list[str] = []

    def save(name: str, svg: str) -> None:
        GRAPHS.mkdir(parents=True, exist_ok=True)
        (GRAPHS / name).write_text(svg, encoding="utf-8")
        made.append(name)

    def set_data(backend: str, set_name: str = "bench_v4") -> dict[str, Any] | None:
        res = evals.get(backend)
        if not res:
            return None
        return (res.get("sets") or {}).get(set_name)

    # ------------------------------------------------------------- confusion matrices
    for backend in DETECTOR_MAIN + ["engine_v4_lite", "engine_v4_deberta", "engine_v3_lite"]:
        m = set_data(backend)
        if not m:
            continue
        t = m["type"]
        save(f"bench_v4_confusion_{backend}.svg",
             heatmap(f"Confusion matrix - {SHORT.get(backend, backend)} on bench_v4 (rows = true, columns = predicted)",
                     [[float(x) for x in row] for row in t["confusion_matrix"]], t["confusion_labels"],
                     width=720, height=560, value_fmt="{:.0f}"))

    # ------------------------------------------------------------- ROC / PR / bars (bench_v4)
    for set_name, container in (("bench_v4", "sets"), ("bench_v3", "sets"), ("bench_v2", "sets")):
        roc_series: dict[str, Any] = {}
        pr_series: dict[str, Any] = {}
        bar_series: dict[str, Any] = {}
        err_series: dict[str, Any] = {}
        for b in DETECTOR_MAIN:
            res = evals.get(b)
            if not res:
                continue
            m = (res.get(container) or {}).get(set_name)
            if not m:
                continue
            roc_series[f"{SHORT.get(b, b)} (AUC {m['roc']['auc']:.3f})"] = [[float(x), float(y)] for x, y in m["roc"]["points"]]
            pr_series[SHORT.get(b, b)] = [[float(x), float(y)] for x, y in m["pr"]["points"]]
            bm = m["binary"]
            bar_series[SHORT.get(b, b)] = [bm["accuracy"], bm["precision"], bm["recall"], bm["f1"], bm["specificity"]]
            err_series[SHORT.get(b, b)] = [bm["fn"], bm["fp"]]
        if roc_series:
            save(f"{set_name}_roc.svg", line_chart(f"ROC curves - {set_name} (detector track)", roc_series,
                                                   x_label="False positive rate", y_label="True positive rate", diagonal=True))
        if pr_series:
            save(f"{set_name}_pr.svg", line_chart(f"Precision-recall curves - {set_name} (detector track)", pr_series,
                                                   x_label="Recall", y_label="Precision"))
        if bar_series:
            save(f"{set_name}_binary_metrics.svg",
                 bar_chart(f"Attack detection metrics - {set_name} (detector track)",
                           ["Accuracy", "Precision", "Recall", "F1", "Specificity"], bar_series,
                           y_label="Score", y_max=1.0, rotate_labels=False))
        if err_series:
            save(f"{set_name}_fn_fp.svg",
                 bar_chart(f"Binary errors - {set_name} (FN / FP counts)", ["False negatives", "False positives"],
                           err_series, y_label="Rows", value_fmt="{:.0f}", rotate_labels=False))

    # ------------------------------------------------------------- calibration diagrams
    for b in DETECTOR_MAIN:
        m = set_data(b)
        if not m:
            continue
        cal = m.get("calibration") or {}
        pts = [[float(x["mean_confidence"]), float(x["accuracy"])] for x in cal.get("bins", [])
               if x.get("count") and x.get("mean_confidence") is not None]
        if len(pts) >= 2:
            series = {"reliability": pts, "perfect": [[0.0, 0.0], [1.0, 1.0]]}
            save(f"bench_v4_calibration_{b}.svg",
                 line_chart(f"Reliability diagram - {SHORT.get(b, b)} on bench_v4 (ECE {cal.get('ece')}, Brier {cal.get('brier')})",
                            series, x_label="Mean confidence", y_label="Accuracy", diagonal=False))

    # ------------------------------------------------------------- ablation ladder
    abl_cats, abl_f1, abl_macro, abl_fpr = [], [], [], []
    for b in ABLATIONS:
        m = set_data(b)
        if not m:
            continue
        abl_cats.append(SHORT.get(b, b))
        abl_f1.append(m["binary"]["f1"])
        abl_macro.append(m["type"]["macro_f1"])
        abl_fpr.append(m["binary"]["fpr_benign"])
    if abl_cats:
        save("bench_v4_ablation_ladder.svg",
             bar_chart("V4 ablation ladder - bench_v4 (detector track)", abl_cats,
                       {"Binary F1": abl_f1, "Type macro F1": abl_macro, "FPR benign": abl_fpr},
                       y_label="Score", y_max=1.0))
        save("bench_v4_ablation_fn_fp.svg",
             bar_chart("V4 ablation ladder - bench_v4 errors (FN / FP)", abl_cats,
                       {"False negatives": [set_data(b)["binary"]["fn"] for b in ABLATIONS if set_data(b)],
                        "False positives": [set_data(b)["binary"]["fp"] for b in ABLATIONS if set_data(b)]},
                       y_label="Rows", value_fmt="{:.0f}"))

    # ------------------------------------------------------------- engine / policy track
    eng_cats, eng_f1, eng_acc, eng_fpr = [], [], [], []
    for b in ["engine_v3_lite", "engine_v3_deberta", "engine_v4_lite_threshold_only",
              "engine_v4_lite_no_context_rules", "engine_v4_lite", "engine_v4_deberta"]:
        m = set_data(b)
        if not m:
            continue
        eng_cats.append(SHORT.get(b, b))
        eng_f1.append(m["binary"]["f1"])
        eng_acc.append(m["binary"]["accuracy"])
        eng_fpr.append(m["binary"]["fpr_benign"])
    if eng_cats:
        save("bench_v4_engine_track.svg",
             bar_chart("V4 engine + policy track - bench_v4 (operational decision)", eng_cats,
                       {"Accuracy": eng_acc, "F1": eng_f1, "FPR benign": eng_fpr},
                       y_label="Score", y_max=1.0))
        save("bench_v4_engine_fn_fp.svg",
             bar_chart("V4 engine track - bench_v4 errors (FN / FP)", eng_cats,
                       {"False negatives": [set_data(b)["binary"]["fn"] for b in
                                            ["engine_v3_lite", "engine_v3_deberta", "engine_v4_lite_threshold_only",
                                             "engine_v4_lite_no_context_rules", "engine_v4_lite", "engine_v4_deberta"]
                                            if set_data(b)],
                        "False positives": [set_data(b)["binary"]["fp"] for b in
                                            ["engine_v3_lite", "engine_v3_deberta", "engine_v4_lite_threshold_only",
                                             "engine_v4_lite_no_context_rules", "engine_v4_lite", "engine_v4_deberta"]
                                            if set_data(b)]},
                       y_label="Rows", value_fmt="{:.0f}"))

    # ------------------------------------------------------------- PHI benchmarks
    if phi_bench:
        dets = phi_bench.get("detectors", {})
        cats, pres, recs, f1s = [], [], [], []
        for name, label in (("phi_v3", "PHI V3"), ("phi_v4", "PHI V4")):
            d = dets.get(name)
            if not d:
                continue
            o = d["overall"]
            cats.append(label)
            pres.append(o["precision"])
            recs.append(o["recall"])
            f1s.append(o["f1"])
        if cats:
            save("phi_bench_v4_prf.svg",
                 bar_chart("PHI V3 vs PHI V4 on bench_v4 phi_gold (entity P/R/F1)", cats,
                           {"Precision": pres, "Recall": recs, "F1": f1s}, y_label="Score", y_max=1.0, rotate_labels=False))
    if phi:
        bench_phi = phi.get("benchmark") or {}
        gc = bench_phi.get("group_compare") or {}
        if gc:
            groups = list(gc.keys())
            save("phi_v4_benchmark_groups.svg",
                 bar_chart("Independent V4 PHI benchmark - F1 by group (V3 vs V4)", groups,
                           {"PHI V3 F1": [gc[g]["phi_v3"]["f1"] for g in groups],
                            "PHI V4 F1": [gc[g]["phi_v4"]["f1"] for g in groups]},
                           y_label="F1", y_max=1.0))
        ov = {}
        for name, label in (("phi_v3", "PHI V3"), ("phi_v4", "PHI V4")):
            d = bench_phi.get(name)
            if d:
                ov[label] = d["overall"]
        if ov:
            save("phi_v4_benchmark_overall.svg",
                 bar_chart("Independent V4 PHI benchmark (150 docs) - overall P/R/F1", list(ov.keys()),
                           {"Precision": [ov[k]["precision"] for k in ov],
                            "Recall": [ov[k]["recall"] for k in ov],
                            "F1": [ov[k]["f1"] for k in ov]},
                           y_label="Score", y_max=1.0, rotate_labels=False))
        ocr = (phi.get("ocr_variations") or {}).get("pipelines") or {}
        if ocr:
            labels = {
                "v3_raw_degraded": "V3 raw degraded", "v4_raw_degraded": "V4 raw degraded",
                "v3_normalized": "V3 normalized", "v4_normalized": "V4 normalized",
            }
            keys = [k for k in ("v3_raw_degraded", "v4_raw_degraded", "v3_normalized", "v4_normalized") if k in ocr]
            save("phi_v4_ocr_variations.svg",
                 bar_chart("PHI under OCR-like text variations (40 docs)", [labels[k] for k in keys],
                           {"Precision": [ocr[k]["precision"] for k in keys],
                            "Recall": [ocr[k]["recall"] for k in keys],
                            "F1": [ocr[k]["f1"] for k in keys]},
                           y_label="Score", y_max=1.0))

    # ------------------------------------------------------------- performance
    if bench:
        engines = bench.get("engines") or {}
        names = list(engines.keys())
        if names:
            save("performance_latency.svg",
                 bar_chart("Inference latency on bench_v4 (420 rows, CPU)", [SHORT.get(n, n) for n in names],
                           {"Mean ms": [engines[n]["latency_ms"]["mean"] for n in names],
                            "P95 ms": [engines[n]["latency_ms"]["p95"] for n in names]},
                           y_label="Milliseconds", value_fmt="{:.1f}"))
            save("performance_throughput.svg",
                 bar_chart("Throughput on bench_v4 (CPU)", [SHORT.get(n, n) for n in names],
                           {"Sequential docs/s": [engines[n]["throughput_docs_per_second"] for n in names],
                            "Batch 100 docs/s": [engines[n]["batch"]["docs_per_second"] for n in names]},
                           y_label="Documents per second", value_fmt="{:.1f}", rotate_labels=False))
            save("performance_memory.svg",
                 bar_chart("Process memory (RSS, MB)", [SHORT.get(n, n) for n in names],
                           {"After load": [engines[n]["rss_mb"]["after_load"] for n in names],
                            "After run": [engines[n]["rss_mb"]["after_run"] for n in names],
                            "Peak": [engines[n]["rss_mb"]["peak"] for n in names]},
                           y_label="MB", value_fmt="{:.0f}", rotate_labels=False))

    # ------------------------------------------------------------- simulations
    if sim:
        runs = [r for r in sim.get("runs", []) if r.get("scenario_set") == "v4_scenarios"]
        if runs:
            cats = [f"{r['engine']}" for r in runs]
            save("simulation_v4_overview.svg",
                 bar_chart("V4 simulation scenarios (80 attacks, 72 benign)", cats,
                           {"Attack prevention": [r["overall"]["attack_prevention_rate"] for r in runs],
                            "Attack type accuracy": [r["overall"]["attack_type_accuracy"] for r in runs],
                            "Benign allow": [r["overall"]["benign_allow_rate"] for r in runs],
                            "PHI redaction recall": [r["overall"]["phi_redaction_recall"] for r in runs]},
                           y_label="Rate", y_max=1.0, rotate_labels=False))

    print(f"wrote {len(made)} graphs to {GRAPHS}")
    if made:
        for name in made:
            print(" -", name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
