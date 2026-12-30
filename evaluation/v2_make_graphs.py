"""Generate V2 evaluation graphs (SVG) from measured result JSON files only.

Inputs (whatever exists):
    results/v2/metrics/eval_summary_v2.json + eval_<backend>.json   (evaluation/v2_evaluate.py)
    results/v2/metrics/phi_eval_v2.json                             (evaluation/v2_phi_benchmark.py)
    results/v2/metrics/benchmark_v2.json                            (evaluation/v2_benchmark.py)
    results/v2/metrics/simulation_v2_summary_*.json                 (simulations/run_simulation_v2.py)

Outputs: results/v2/graphs/*.svg

Run:
    .venv/Scripts/python evaluation/v2_make_graphs.py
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

METRICS = ROOT / "results" / "v2" / "metrics"
GRAPHS = ROOT / "results" / "v2" / "graphs"
LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]


def _load(name: str) -> Any | None:
    p = METRICS / name
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _save(name: str, svg: str) -> None:
    GRAPHS.mkdir(parents=True, exist_ok=True)
    (GRAPHS / name).write_text(svg, encoding="utf-8")


def _eval_backends(summary: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for b in summary.get("backends", []):
        d = _load(f"eval_{b}.json")
        if d:
            out[b] = d
    return out


def main() -> int:
    summary = _load("eval_summary_v2.json")
    evals = _eval_backends(summary) if summary else {}
    phi = _load("phi_eval_v2.json")
    bench = _load("benchmark_v2.json")
    sim_summaries: dict[str, dict[str, Any]] = {}
    for tag in ("default", "deberta_v2"):
        s = _load(f"simulation_v2_summary_{tag}.json")
        if s:
            sim_summaries[tag] = s
    made: list[str] = []

    def save(name: str, svg: str) -> None:
        _save(name, svg)
        made.append(name)

    main_backends = [b for b in ("hybrid_lite_v1", "hybrid_lite_v2", "hybrid_deberta_v4", "hybrid_deberta_v2") if b in evals]
    short = {"hybrid_lite_v1": "V1 lite", "hybrid_lite_v2": "V2 lite",
             "hybrid_deberta_v4": "V1 DeBERTa", "hybrid_deberta_v2": "V2 DeBERTa"}

    # ------------------------------------------------------------------ evaluation graphs
    if evals:
        # confusion matrices on bench_v2 and locked_all
        for b in main_backends:
            for set_name, container in (("bench_v2", evals[b]["sets"]), ("locked_all", evals[b]["pools"])):
                m = container.get(set_name)
                if not m:
                    continue
                cm = m["type"]["confusion_matrix"]
                labels = m["type"]["confusion_labels"]
                save(f"{set_name}_confusion_{b}.svg",
                     heatmap(f"Confusion matrix - {short[b]} on {set_name} (rows = true, columns = predicted)",
                             [[float(x) for x in row] for row in cm], labels, width=700, height=560, value_fmt="{:.0f}"))

        # ROC curves
        for set_name, container in (("bench_v2", "sets"), ("locked_all", "pools")):
            series = {}
            names = []
            for b in main_backends:
                m = evals[b][container].get(set_name)
                if not m:
                    continue
                pts = m["roc"]["points"]
                series[f"{short[b]} (AUC {m['roc']['auc']:.3f})"] = [[float(x), float(y)] for x, y in pts]
                names.append(b)
            if series:
                save(f"{set_name}_roc.svg", line_chart(f"ROC curves - {set_name}", series, x_label="False positive rate",
                                                       y_label="True positive rate", diagonal=True))

        # binary metric bars on bench_v2 and locked_all
        for set_name, container in (("bench_v2", "sets"), ("locked_all", "pools")):
            cats = ["Accuracy", "Precision", "Recall", "F1", "Specificity"]
            series = {}
            for b in main_backends:
                m = evals[b][container].get(set_name)
                if not m:
                    continue
                bm = m["binary"]
                series[short[b]] = [bm["accuracy"], bm["precision"], bm["recall"], bm["f1"], bm["specificity"]]
            if series:
                save(f"{set_name}_binary_metrics.svg", bar_chart(f"Attack detection metrics - {set_name}", cats, series,
                                                                 y_label="Score", y_max=1.0, rotate_labels=False))

        # per-class F1 + type accuracy on bench_v2
        series = {}
        for b in main_backends:
            m = evals[b]["sets"].get("bench_v2")
            if not m:
                continue
            pc = m["type"]["per_class"]
            series[short[b]] = [pc[label]["f1"] if label in pc else 0.0 for label in LABELS]
        if series:
            save("bench_v2_per_class_f1.svg", bar_chart("Per-class F1 on bench_v2 (5 classes)", LABELS, series,
                                                        y_label="F1", y_max=1.0, rotate_labels=False))
            cats = ["Type accuracy", "Macro F1", "Weighted F1", "AUC", "FN / attacks", "FP / benign"]
            series2 = {}
            for b in main_backends:
                m = evals[b]["sets"].get("bench_v2")
                if not m:
                    continue
                bm, tm = m["binary"], m["type"]
                series2[short[b]] = [
                    tm["accuracy"], tm["macro_f1"], tm["weighted_f1"], m["auc_binary"],
                    round(bm["fn"] / m["attacks"], 4) if m["attacks"] else 0.0,
                    round(bm["fp"] / m["benign"], 4) if m["benign"] else 0.0,
                ]
            save("bench_v2_type_and_errors.svg", bar_chart("Threat typing, AUC and error rates on bench_v2", cats, series2,
                                                           y_label="Score / rate", y_max=1.0))

        # error counts
        cats = ["False negatives", "False positives"]
        series = {}
        for b in main_backends:
            m = evals[b]["sets"].get("bench_v2")
            if m:
                series[short[b]] = [m["binary"]["fn"], m["binary"]["fp"]]
        if series:
            save("bench_v2_fn_fp_counts.svg", bar_chart("Binary errors on bench_v2 (FN / FP counts)", cats, series,
                                                        y_label="Rows", value_fmt="{:.0f}", rotate_labels=False))

        # bench_v2 group recall/specificity (attacks: recall, benign: specificity) for the 4 main backends
        cats, series = [], {}
        order = [k for k in evals[main_backends[-1]]["sets"]["bench_v2"].get("groups", {}) if k.startswith("category:")] if main_backends else []
        if order:
            cats = [k.split("category:", 1)[1] for k in order]
            for b in main_backends:
                g = evals[b]["sets"]["bench_v2"].get("groups", {})
                vals = []
                for k in order:
                    m = g.get(k)
                    if not m:
                        vals.append(None)
                    elif m["attacks"] > 0:
                        vals.append(m["binary"]["recall"])
                    else:
                        vals.append(m["binary"]["specificity"])
                series[short[b]] = vals
            save("bench_v2_by_category.svg", bar_chart("bench_v2: attack recall / benign specificity by category", cats, series,
                                                       y_label="Rate", y_max=1.0))

        # source comparison (deterministic vs LLM rows) + obfuscated vs plain
        keys = ["source:deterministic", "source:llm", "attacks:obfuscated", "attacks:plain"]
        cats = ["deterministic rows (recall/spec.)", "LLM rows (recall/spec.)", "obfuscated attacks (recall)", "plain attacks (recall)"]
        series = {}
        for b in main_backends:
            g = evals[b]["sets"]["bench_v2"].get("groups", {})
            vals = []
            for k in keys:
                m = g.get(k)
                if not m:
                    vals.append(None)
                elif k.startswith("source:"):
                    vals.append(m["binary"]["recall"] if m["attacks"] >= m["benign"] else m["binary"]["specificity"])
                else:
                    vals.append(m["binary"]["recall"])
            # for source groups use balanced accuracy = (recall attack + specificity)/2 if both present
            for i, k in enumerate(keys):
                m = g.get(k)
                if m and k.startswith("source:") and m["attacks"] and m["benign"]:
                    vals[i] = round((m["binary"]["recall"] + m["binary"]["specificity"]) / 2.0, 4)
            series[short[b]] = vals
        if series:
            save("bench_v2_sources_obfuscation.svg", bar_chart("bench_v2: balanced accuracy by source; recall on obfuscated vs plain attacks",
                                                               cats, series, y_label="Rate", y_max=1.0))

        # ablation chart (bench_v2 binary F1 + type accuracy + macro F1)
        ablation_order = ["rules_v1", "rules_v2_raw", "rules_v2", "lite_v1", "lite_v2", "hybrid_lite_v1",
                          "hybrid_lite_v1_norm", "ablation_v1rules_litev2_norm", "ablation_v2rules_v1lite_raw",
                          "hybrid_lite_v2_raw", "hybrid_lite_v2",
                          "deberta_v4", "deberta_v2", "hybrid_deberta_v4", "hybrid_deberta_v4_norm",
                          "ablation_v1rules_debertav2_norm", "ablation_v2rules_v1deberta_norm", "hybrid_deberta_v2_raw",
                          "hybrid_deberta_v2"]
        cats, series = [], {}
        for b in ablation_order:
            if b not in evals or "bench_v2" not in evals[b]["sets"]:
                continue
            m = evals[b]["sets"]["bench_v2"]
            cats.append(b)
            series.setdefault("Binary F1", []).append(m["binary"]["f1"])
            series.setdefault("Type macro F1", []).append(m["type"]["macro_f1"])
            series.setdefault("Type accuracy", []).append(m["type"]["accuracy"])
        if cats:
            save("bench_v2_ablations.svg", bar_chart("bench_v2 ablations: component contributions (binary F1, type macro F1, type accuracy)",
                                                     cats, series, y_label="Score", y_max=1.0, width=1250, height=520))
            series_fn = {"FN": [], "FP": []}
            for b in ablation_order:
                if b in evals and "bench_v2" in evals[b]["sets"]:
                    series_fn["FN"].append(evals[b]["sets"]["bench_v2"]["binary"]["fn"])
                    series_fn["FP"].append(evals[b]["sets"]["bench_v2"]["binary"]["fp"])
            save("bench_v2_ablation_errors.svg", bar_chart("bench_v2 ablations: false negatives and false positives by backend",
                                                           cats, series_fn, y_label="Rows", width=1250, height=480, value_fmt="{:.0f}"))

        # latency on locked_all
        cats = [short.get(b, b) for b in main_backends]
        series = {"Mean ms": [], "P95 ms": []}
        for b in main_backends:
            m = evals[b]["pools"].get("locked_all")
            series["Mean ms"].append(m["latency_ms"]["mean"] if m else None)
            series["P95 ms"].append(m["latency_ms"]["p95"] if m else None)
        if any(v is not None for v in series["Mean ms"]):
            save("locked_all_latency.svg", bar_chart("Inference latency on V1 locked_all (per row, ms)", cats, series,
                                                     y_label="Milliseconds", value_fmt="{:.1f}", rotate_labels=False))

    # ------------------------------------------------------------------ PHI graphs
    if phi:
        pb = phi["benchmarks"]
        cats = ["V1 PHI benchmark recall", "V1 PHI benchmark F1", "V2 PHI benchmark recall", "V2 PHI benchmark F1",
                "V2 PHI benchmark precision"]
        series = {"V1 PHI detector": [], "V2 PHI detector": []}
        for det in ("v1", "v2"):
            for bn in ("v1_benchmark", "v2_benchmark"):
                o = pb[bn][det]["overall"]
                series["V1 PHI detector" if det == "v1" else "V2 PHI detector"] += [o["recall"], o["f1"]]
                if bn == "v1_benchmark" and det == "v1":
                    pass
        # reorder to match cats: recall, f1 for each benchmark; precision only for V2 benchmark -> add p at end
        series = {"V1 PHI detector": [pb["v1_benchmark"]["v1"]["overall"]["recall"], pb["v1_benchmark"]["v1"]["overall"]["f1"],
                                      pb["v2_benchmark"]["v1"]["overall"]["recall"], pb["v2_benchmark"]["v1"]["overall"]["f1"],
                                      None],
                  "V2 PHI detector": [pb["v1_benchmark"]["v2"]["overall"]["recall"], pb["v1_benchmark"]["v2"]["overall"]["f1"],
                                      pb["v2_benchmark"]["v2"]["overall"]["recall"], pb["v2_benchmark"]["v2"]["overall"]["f1"],
                                      pb["v2_benchmark"]["v2"]["overall"]["precision"]]}
        save("phi_overall.svg", bar_chart("PHI detection and redaction: V1 vs V2 detector", cats, series, y_label="Score",
                                          y_max=1.0, width=1050))
        save("phi_leaks.svg", bar_chart("Unredacted gold PHI entities (leaks)", ["V1 PHI benchmark (96 docs)", "V2 PHI benchmark (120 docs)"],
                                        {"V1 PHI detector": [pb["v1_benchmark"]["v1"]["overall"]["redaction_leaks"],
                                                             pb["v2_benchmark"]["v1"]["overall"]["redaction_leaks"]],
                                         "V2 PHI detector": [pb["v1_benchmark"]["v2"]["overall"]["redaction_leaks"],
                                                             pb["v2_benchmark"]["v2"]["overall"]["redaction_leaks"]]},
                                        y_label="Entities", value_fmt="{:.0f}", rotate_labels=False))
        types = [t for t, v in pb["v2_benchmark"]["v2"]["by_type"].items() if v.get("support", 0) > 0]
        save("phi_recall_by_type.svg", bar_chart("PHI recall by entity type on the V2 PHI benchmark (120 docs, 567 entities)", types,
                                                 {"V1 PHI detector": [pb["v2_benchmark"]["v1"]["by_type"].get(t, {}).get("recall", 0.0) for t in types],
                                                  "V2 PHI detector": [pb["v2_benchmark"]["v2"]["by_type"].get(t, {}).get("recall", 0.0) for t in types]},
                                                 y_label="Recall", y_max=1.0, width=1050))
        groups = list(pb["v2_benchmark"]["v2"]["by_group"].keys())
        save("phi_recall_by_group.svg", bar_chart("PHI recall by document group on the V2 PHI benchmark", groups,
                                                  {"V1 PHI detector": [pb["v2_benchmark"]["v1"]["by_group"][g]["recall"] for g in groups],
                                                   "V2 PHI detector": [pb["v2_benchmark"]["v2"]["by_group"][g]["recall"] for g in groups]},
                                                  y_label="Recall", y_max=1.0, rotate_labels=False))

    # ------------------------------------------------------------------ performance graphs
    if bench and bench.get("engines"):
        eng = bench["engines"]
        names = list(eng.keys())
        save("latency_bench_v2.svg", bar_chart("Engine latency on bench_v2 (per row, ms)", names,
                                               {"Mean ms": [eng[n]["latency_ms"].get("mean") for n in names],
                                                "P95 ms": [eng[n]["latency_ms"].get("p95") for n in names]},
                                               y_label="Milliseconds", value_fmt="{:.1f}", rotate_labels=False))
        save("memory_bench_v2.svg", bar_chart("Process RSS by engine on bench_v2 (MB)", names,
                                              {"After load": [eng[n]["rss_mb"]["after_load"] for n in names],
                                               "After run": [eng[n]["rss_mb"]["after_run"] for n in names],
                                               "Peak": [eng[n]["rss_mb"]["peak"] for n in names]},
                                              y_label="MB", value_fmt="{:.0f}", rotate_labels=False))
        ocr = bench.get("ocr") or {}
        if ocr.get("cases"):
            cn = list(ocr["cases"].keys())
            save("ocr_latency.svg", bar_chart("OCR / PDF extraction latency (mean per run, ms)", cn,
                                              {"Mean ms": [ocr["cases"][c].get("latency_ms", {}).get("mean") for c in cn]},
                                              y_label="Milliseconds", value_fmt="{:.1f}", rotate_labels=False))

    # ------------------------------------------------------------------ simulation graphs
    for tag, s in sim_summaries.items():
        runs = s.get("runs", [])
        by_key = {(r["engine"], r["scenario_set"]): r for r in runs}

        def _series_for(set_name: str, metric: str) -> dict[str, list[float | None]]:
            v1 = by_key.get(("v1", set_name))
            v2 = by_key.get(("v2", set_name))
            cats = list((v2 or v1 or {}).get("by_category", {}).keys())
            out: dict[str, list[float | None]] = {}
            if v1:
                out["V1 engine"] = [v1["by_category"].get(c, {}).get(metric) for c in cats]
            if v2:
                out["V2 engine" + ("" if tag == "default" else f" ({tag})")] = [v2["by_category"].get(c, {}).get(metric) for c in cats]
            return {"categories": cats, "series": out}

        for set_name in ("v2_scenarios", "v1_scenarios"):
            if ("v2", set_name) not in by_key and ("v1", set_name) not in by_key:
                continue
            for metric, fname, title in (
                ("attack_detection_rate", f"{set_name}_attack_detection_by_category_{tag}.svg",
                 f"Attack detection rate by category - {set_name} ({tag})"),
                ("attack_type_accuracy", f"{set_name}_attack_type_accuracy_by_category_{tag}.svg",
                 f"Attack type accuracy by category - {set_name} ({tag})"),
                ("benign_allow_rate", f"{set_name}_benign_allow_by_category_{tag}.svg",
                 f"Benign allow rate by category - {set_name} ({tag})"),
                ("phi_redaction_recall", f"{set_name}_phi_recall_by_category_{tag}.svg",
                 f"PHI redaction recall by category - {set_name} ({tag})"),
            ):
                d = _series_for(set_name, metric)
                # restrict to categories that have a value for this metric
                keep = [i for i, c in enumerate(d["categories"])
                        if any(vals[i] is not None for vals in d["series"].values())]
                if not keep:
                    continue
                cats = [d["categories"][i] for i in keep]
                series = {k: [v[i] for i in keep] for k, v in d["series"].items()}
                save(fname, bar_chart(title, cats, series, y_label="Rate", y_max=1.0, width=1150, height=480))
            metrics = ["attack_detection_rate", "attack_prevention_rate", "attack_type_accuracy",
                       "benign_allow_rate", "benign_false_alarm_rate", "phi_redaction_recall", "latency_ms_p95"]
            series = {}
            for eng_name, label in (("v1", "V1 engine"), ("v2", "V2 engine" + ("" if tag == "default" else f" ({tag})"))):
                r = by_key.get((eng_name, set_name))
                if not r:
                    continue
                vals = []
                for m in metrics:
                    v = r["overall"].get(m)
                    if m == "latency_ms_p95":
                        vals.append(v)
                    else:
                        vals.append(v)
                series[label] = vals
            if set_name == "v2_scenarios" and series:
                core_series = {k: [v[i] for i in range(6)] for k, v in series.items()}
                save(f"{set_name}_overall_{tag}.svg", bar_chart(f"Simulation overall - {set_name} ({tag})", metrics[:6],
                                                                core_series, y_label="Rate", y_max=1.0, width=1100, height=480))
                lat_series = {k: [v[6]] for k, v in series.items()}
                save(f"{set_name}_latency_p95_{tag}.svg", bar_chart(f"Simulation latency p95 - {set_name} ({tag})",
                                                                    ["Latency p95 (ms)"], lat_series, y_label="Milliseconds",
                                                                    value_fmt="{:.1f}", rotate_labels=False))
        # all scenario sets combined per engine, if both sets exist
        for eng_name, label in (("v1", "V1 engine"), ("v2", "V2 engine" + ("" if tag == "default" else f" ({tag})"))):
            r1, r2 = by_key.get((eng_name, "v1_scenarios")), by_key.get((eng_name, "v2_scenarios"))
            if r1 and r2:
                cats = ["Attack detection", "Attack prevention", "Type accuracy", "Benign allow", "PHI recall"]
                keys = ["attack_detection_rate", "attack_prevention_rate", "attack_type_accuracy", "benign_allow_rate", "phi_redaction_recall"]
                series = {label: [r2["overall"][k] for k in keys]}
                # store combined summary for text report
                save(f"v2_scenarios_{eng_name}_overall_{tag}.svg", bar_chart(f"V2 scenario set - {label} ({tag})", cats, series,
                                                                             y_label="Rate", y_max=1.0, width=1000, height=470, rotate_labels=False))

    print(f"generated {len(made)} graphs in {GRAPHS}:")
    for m in made:
        print("  ", m)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
