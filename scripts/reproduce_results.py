"""Reproduce the measured MedGuard results (PHI benchmark, dataset evaluation, simulation, graphs).

Usage:
    .venv/Scripts/python scripts/reproduce_results.py

With the DeBERTa v4 weights present (models/medguard-v4/model.safetensors, 715 MB, not
stored in git; see documentation/REPRODUCIBILITY.md) this reruns all five evaluation
backends and overwrites results/metrics, results/reports and results/graphs.

Without those weights the script runs the lite-only backends and writes everything to
results/lite_only_run/ instead, so the committed full results stay intact. The DeBERTa v4
simulation is run separately:
    .venv/Scripts/python simulations/run_simulation.py --backend deberta:models/medguard-v4 \
        --out-json results/metrics/simulation_results_deberta_v4.json \
        --out-md results/reports/SIMULATION_REPORT_deberta_v4.md
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation import evaluate, make_graphs, phi_benchmark  # noqa: E402
from simulations import engine as sim_engine  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reproduce MedGuard benchmark, evaluation, simulation and graphs")
    parser.add_argument(
        "--lite-only-out",
        default=str(ROOT / "results" / "lite_only_run"),
        help="output folder used when the DeBERTa v4 weights are absent (default: results/lite_only_run)",
    )
    args = parser.parse_args(argv)

    has_deberta = (ROOT / "models" / "medguard-v4" / "model.safetensors").exists()
    if has_deberta:
        metrics_dir = ROOT / "results" / "metrics"
        reports_dir = ROOT / "results" / "reports"
        graphs_dir = ROOT / "results" / "graphs"
        print("DeBERTa v4 weights found: running all backends and writing into results/.")
    else:
        out_root = Path(args.lite_only_out)
        metrics_dir = out_root / "metrics"
        reports_dir = out_root / "reports"
        graphs_dir = out_root / "graphs"
        print("DeBERTa v4 weights not found: lite-only run, writing into", out_root)
        print("(the committed full results in results/ are not overwritten)")

    print("== 1/4 PHI benchmark ==")
    phi_benchmark.main(["--out", str(metrics_dir / "phi_eval.json")])
    print("\n== 2/4 Dataset evaluation ==")
    evaluate.main(["--out-dir", str(metrics_dir)])
    print("\n== 3/4 Simulation (default engine: rules + lite v1) ==")
    sim_engine.main([
        "--out-json", str(metrics_dir / "simulation_results.json"),
        "--out-md", str(reports_dir / "SIMULATION_REPORT.md"),
    ])
    print("\n== 4/4 Graphs ==")
    make_graphs.main(["--metrics-dir", str(metrics_dir), "--graphs-dir", str(graphs_dir)])
    print("\nDone. Output folder:", metrics_dir.parent)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
