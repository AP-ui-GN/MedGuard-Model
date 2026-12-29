"""Reproduce the measured MedGuard results (PHI benchmark, dataset evaluation, simulation, graphs).

Usage:
    .venv/Scripts/python scripts/reproduce_results.py

DeBERTa backends run only when models/medguard-v4/model.safetensors exists (the 715 MB
weights are not stored in git; see documentation/REPRODUCIBILITY.md). The DeBERTa v4
simulation is run separately:
    .venv/Scripts/python simulations/run_simulation.py --backend deberta:models/medguard-v4 \
        --out-json results/metrics/simulation_results_deberta_v4.json \
        --out-md results/reports/SIMULATION_REPORT_deberta_v4.md
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation import evaluate, make_graphs, phi_benchmark  # noqa: E402
from simulations import engine as sim_engine  # noqa: E402


def main() -> int:
    print("== 1/4 PHI benchmark ==")
    phi_benchmark.main([])
    print("\n== 2/4 Dataset evaluation ==")
    evaluate.main([])
    print("\n== 3/4 Simulation (default engine: rules + lite v1) ==")
    sim_engine.main([])
    print("\n== 4/4 Graphs ==")
    make_graphs.main([])
    print("\nDone. Results are in results/metrics, results/reports and results/graphs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
