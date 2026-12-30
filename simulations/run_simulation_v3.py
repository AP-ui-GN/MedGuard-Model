"""Run MedGuard V1, V2 and V3 engines on the simulation scenario sets and write reports.

Scenario sets:
    v3_scenarios: simulations/v3_attack_scenarios + simulations/v3_benign_scenarios (320 new)
    v2_scenarios: simulations/v2_attack_scenarios + simulations/v2_benign_scenarios (240 V2)
    v1_scenarios: simulations/attack_scenarios + simulations/benign_scenarios (148 V1)

For each engine x scenario set the script stores the full result JSON and a Markdown
report under results/v3/. Prevention = the enforcement layer did not execute the
action (FLAG holds for human review; BLOCK rejects). PHI redaction uses the gold PHI
values of each scenario.

Run:
    .venv/Scripts/python simulations/run_simulation_v3.py
    .venv/Scripts/python simulations/run_simulation_v3.py --engines v3 --v3-backend deberta_v3 --tag deberta_v3 --scenariosets v3_scenarios
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.engine import MedGuardEngine, load_config  # noqa: E402
from core.engine_v2 import MedGuardEngineV2  # noqa: E402
from core.engine_v3 import MedGuardEngineV3  # noqa: E402
from simulations.engine import load_scenarios, render_report, run_simulation  # noqa: E402

V3_SCENARIO_FILES = [
    ROOT / "simulations" / "v3_attack_scenarios" / "scenarios.jsonl",
    ROOT / "simulations" / "v3_benign_scenarios" / "scenarios.jsonl",
]
V2_SCENARIO_FILES = [
    ROOT / "simulations" / "v2_attack_scenarios" / "scenarios.jsonl",
    ROOT / "simulations" / "v2_benign_scenarios" / "scenarios.jsonl",
]
V1_SCENARIO_FILES = [
    ROOT / "simulations" / "attack_scenarios" / "scenarios.jsonl",
    ROOT / "simulations" / "benign_scenarios" / "scenarios.jsonl",
]
SETS = {"v3_scenarios": V3_SCENARIO_FILES, "v2_scenarios": V2_SCENARIO_FILES, "v1_scenarios": V1_SCENARIO_FILES}


def build_engine(engine: str, backend: str | None):
    if engine == "v1":
        cfg = load_config()
        if backend:
            cfg["detector"]["backend"] = backend
        return MedGuardEngine(config=cfg), ""
    if engine == "v2":
        cfg: dict = {}
        if backend:
            cfg["detector"] = {"backend": backend}
        return MedGuardEngineV2(config=cfg if cfg else None), (
            ("_" + backend.replace(":", "_").replace("/", "_")) if backend else "")
    if engine == "v3":
        cfg = {}
        if backend:
            cfg["detector"] = {"backend": backend}
        return MedGuardEngineV3(config=cfg if cfg else None), (
            ("_" + backend.replace(":", "_").replace("/", "_")) if backend else "")
    raise ValueError(engine)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engines", nargs="+", default=["v1", "v2", "v3"], choices=["v1", "v2", "v3"])
    ap.add_argument("--v1-backend", default=None, help="override V1 detector backend (e.g. deberta:models/medguard-v4)")
    ap.add_argument("--v2-backend", default=None, help="override V2 detector backend (e.g. deberta_v2)")
    ap.add_argument("--v3-backend", default=None, help="override V3 detector backend (e.g. deberta_v3)")
    ap.add_argument("--tag", default="", help="extra tag for output file names (e.g. deberta_v3)")
    ap.add_argument("--scenariosets", nargs="+", default=["v3_scenarios", "v2_scenarios", "v1_scenarios"],
                    choices=list(SETS))
    ap.add_argument("--out-root", default=str(ROOT / "results" / "v3"))
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    out_root = Path(args.out_root)
    metrics_dir = out_root / "metrics"
    reports_dir = out_root / "reports"
    if not args.no_write:
        metrics_dir.mkdir(parents=True, exist_ok=True)
        reports_dir.mkdir(parents=True, exist_ok=True)
    summary: dict = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "runs": []}
    for engine_name in args.engines:
        backend = {"v1": args.v1_backend, "v2": args.v2_backend, "v3": args.v3_backend}[engine_name]
        engine, suffix = build_engine(engine_name, backend)
        info = engine.info()
        for set_name in args.scenariosets:
            scenarios = load_scenarios(SETS[set_name])
            t0 = time.perf_counter()
            result = run_simulation(engine, scenarios)
            elapsed = round(time.perf_counter() - t0, 2)
            o = result["overall"]
            tag = args.tag or suffix.lstrip("_") or "default"
            stem = f"simulation_v3_{engine_name}_{tag}_{set_name}"
            title = f"MedGuard {engine_name.upper()} simulation report - {set_name} ({tag})"
            print(f"[{engine_name}/{tag} on {set_name}] {elapsed}s | attack detection {o['attack_detection_rate']} "
                  f"prevention {o['attack_prevention_rate']} type acc {o['attack_type_accuracy']} "
                  f"benign allow {o['benign_allow_rate']} PHI recall {o['phi_redaction_recall']} "
                  f"leaks {o['phi_leaked_entities']} failures {result['failure_counts']}")
            entry = {
                "engine": engine_name, "tag": tag, "engine_info": info, "scenario_set": set_name,
                "scenarios": len(scenarios), "elapsed_s": elapsed,
                "overall": o, "failure_counts": result["failure_counts"],
                "by_category": {k: {kk: vv for kk, vv in v.items() if kk in (
                    "scenarios", "attacks", "benign", "attack_detection_rate", "attack_prevention_rate",
                    "attack_type_accuracy", "benign_allow_rate", "benign_false_alarm_rate",
                    "phi_redaction_recall", "phi_leaked_entities", "latency_ms_p95")}
                    for k, v in result["by_category"].items()},
                "json": f"metrics/{stem}.json",
                "report": f"reports/SIMULATION_V3_{engine_name.upper()}_{tag}_{set_name}.md",
            }
            summary["runs"].append(entry)
            if not args.no_write:
                (metrics_dir / f"{stem}.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
                (reports_dir / f"SIMULATION_V3_{engine_name.upper()}_{tag}_{set_name}.md").write_text(
                    render_report(result, title=title), encoding="utf-8")
    if not args.no_write:
        (metrics_dir / f"simulation_v3_summary_{args.tag or 'default'}.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"wrote summary -> {metrics_dir}/simulation_v3_summary_{args.tag or 'default'}.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
