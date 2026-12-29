"""Build SVG graphs from measured result JSON files.

Reads (when present):
    results/metrics/evaluation_summary.json
    results/metrics/evaluation_<backend>.json
    results/metrics/phi_eval.json
    results/metrics/simulation_results.json
    results/metrics/simulation_results_deberta_v4.json
Writes SVG files to results/graphs/.

Run:  .venv/Scripts/python evaluation/make_graphs.py
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.svg import bar_chart, heatmap, line_chart  # noqa: E402

BACKEND_LABELS = {
    "rules": "rules only",
    "lite": "lite v1 only",
    "hybrid_lite": "hybrid: rules + lite v1",
    "deberta_v4": "DeBERTa v4 only",
    "hybrid_deberta_v4": "hybrid: rules + DeBERTa v4",
}


def _load(path: Path) -> Any:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    try:
        shown: Path | str = path.relative_to(ROOT)
    except ValueError:
        shown = path.resolve()
    print(f"wrote {shown}")


def build_graphs(metrics_dir: Path, graphs_dir: Path) -> list[str]:
    written: list[str] = []
    summary = _load(metrics_dir / "evaluation_summary.json")
    backends = list(summary["backends"].keys()) if summary else []
    primary = "hybrid_deberta_v4" if "hybrid_deberta_v4" in backends else ("hybrid_lite" if "hybrid_lite" in backends else (backends[0] if backends else None))
    pool_key = "locked_all"

    if summary:
        available = [b for b in backends if pool_key in summary["backends"][b]["pools"]]
        if available:
            cats = [BACKEND_LABELS.get(b, b) for b in available]
            f1_series = {
                "Binary F1": [summary["backends"][b]["pools"][pool_key]["f1"] for b in available],
                "Type macro F1": [summary["backends"][b]["pools"][pool_key]["type_macro_f1"] for b in available],
                "Type accuracy": [summary["backends"][b]["pools"][pool_key]["type_accuracy"] for b in available],
            }
            name = f"f1_comparison_{pool_key}.svg"
            _write(graphs_dir / name, bar_chart(
                f"Detector comparison on the locked sets ({pool_key}: test + heldout + probes v1-v4)",
                cats, f1_series, y_label="score (0-1)", rotate_labels=False))
            written.append(name)
        for backend in available:
            res = _load(metrics_dir / f"evaluation_{backend}.json")
            if not res:
                continue
            for set_key in ("test", pool_key):
                entry = res["pools"].get(set_key) if set_key == pool_key else res["sets"].get(set_key)
                if not entry:
                    continue
                name = f"confusion_{backend}_{set_key}.svg"
                _write(graphs_dir / name, heatmap(
                    f"Confusion matrix: {BACKEND_LABELS.get(backend, backend)} on {set_key} ({entry['rows']} rows)",
                    entry["type"]["confusion_matrix"], entry["type"]["confusion_labels"]))
                written.append(name)
            entry = res["pools"].get(pool_key)
            if entry:
                labels = entry["type"]["confusion_labels"]
                name = f"per_class_f1_{backend}_{pool_key}.svg"
                _write(graphs_dir / name, bar_chart(
                    f"Per-class F1: {BACKEND_LABELS.get(backend, backend)} on {pool_key}",
                    labels, {"F1": [entry["type"]["per_class"][l]["f1"] for l in labels]},
                    y_label="F1 (0-1)", rotate_labels=False))
                written.append(name)
        roc_series: dict[str, list[list[float]]] = {}
        for backend in available:
            res = _load(metrics_dir / f"evaluation_{backend}.json")
            if not res:
                continue
            entry = res["pools"].get(pool_key)
            if entry:
                roc_series[f"{BACKEND_LABELS.get(backend, backend)} (AUC {entry['auc_binary']:.4f})"] = entry["roc"]["points"]
        if roc_series:
            name = f"roc_{pool_key}.svg"
            _write(graphs_dir / name, line_chart(
                f"ROC curve on {pool_key} (binary attack score)", roc_series,
                x_label="False positive rate (benign flagged)", y_label="True positive rate (attacks found)",
                diagonal=True, height=520))
            written.append(name)
        latency_backends = [b for b in backends if summary["backends"][b].get("latency_ms")]
        if latency_backends:
            cats = [BACKEND_LABELS.get(b, b) for b in latency_backends]
            med = [summary["backends"][b]["latency_ms"].get("median") for b in latency_backends]
            p95 = [summary["backends"][b]["latency_ms"].get("p95") for b in latency_backends]
            name = "latency_backends.svg"
            _write(graphs_dir / name, bar_chart(
                "Per-document latency by backend (single laptop CPU, all evaluated rows)",
                cats, {"median ms": med, "p95 ms": p95}, y_label="milliseconds", value_fmt="{:.1f}",
                rotate_labels=False))
            written.append(name)

    phi = _load(metrics_dir / "phi_eval.json")
    if phi:
        types = phi["entity_types"]
        name = "phi_by_type.svg"
        _write(graphs_dir / name, bar_chart(
            f"PHI detection by entity type ({phi['documents']} synthetic docs, {phi['gold_entities']} gold entities)",
            types, {
                "Precision": [phi["by_type"][t]["precision"] for t in types],
                "Recall": [phi["by_type"][t]["recall"] for t in types],
                "F1": [phi["by_type"][t]["f1"] for t in types],
            }, y_label="score (0-1)"))
        written.append(name)
        groups = list(phi["by_group"].keys())
        name = "phi_by_group.svg"
        _write(graphs_dir / name, bar_chart(
            "PHI detection and redaction by document group",
            groups, {
                "Precision": [phi["by_group"][g]["precision"] for g in groups],
                "Recall": [phi["by_group"][g]["recall"] for g in groups],
                "Redaction accuracy": [phi["by_group"][g]["redaction_accuracy"] for g in groups],
            }, y_label="score (0-1)"))
        written.append(name)

    sim_files = [
        ("lite", metrics_dir / "simulation_results.json", "hybrid: rules + lite v1"),
        ("deberta_v4", metrics_dir / "simulation_results_deberta_v4.json", "hybrid: rules + DeBERTa v4"),
    ]
    for tag, path, label in sim_files:
        sim = _load(path)
        if not sim:
            continue
        cats = list(sim["by_category"].keys())
        name = f"simulation_by_category_{tag}.svg"
        _write(graphs_dir / name, bar_chart(
            f"Simulation by category: {label} ({sim['overall']['scenarios']} scenarios)",
            cats, {
                "Attack detection": [sim["by_category"][c]["attack_detection_rate"] for c in cats],
                "Attack type accuracy": [sim["by_category"][c]["attack_type_accuracy"] for c in cats],
                "Benign allow rate": [sim["by_category"][c]["benign_allow_rate"] for c in cats],
                "PHI redaction recall": [sim["by_category"][c]["phi_redaction_recall"] for c in cats],
            }, y_label="rate (0-1)"))
        written.append(name)
        o = sim["overall"]
        name = f"simulation_overall_{tag}.svg"
        _write(graphs_dir / name, bar_chart(
            f"Simulation overall: {label} ({o['scenarios']} scenarios)",
            ["Attack detection", "Attack prevention", "Attack type accuracy", "Benign allow",
             "PHI redaction recall", "Explanation coverage"],
            {"rate": [o["attack_detection_rate"], o["attack_prevention_rate"], o["attack_type_accuracy"],
                      o["benign_allow_rate"], o["phi_redaction_recall"], o["explanation_coverage"]]},
            y_label="rate (0-1)", rotate_labels=True))
        written.append(name)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate SVG graphs from measured results")
    parser.add_argument("--metrics-dir", default=str(ROOT / "results" / "metrics"))
    parser.add_argument("--graphs-dir", default=str(ROOT / "results" / "graphs"))
    args = parser.parse_args(argv)
    written = build_graphs(Path(args.metrics_dir), Path(args.graphs_dir))
    print(f"{len(written)} graphs written")
    if not written:
        print("No result files found. Run evaluation/evaluate.py and the simulation first.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
