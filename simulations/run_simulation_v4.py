"""Run MedGuard V3 and V4 engines on V4 simulation scenarios and write reports.

Scenario sets:
    v4_scenarios: simulations/v4_attack_scenarios + simulations/v4_benign_scenarios
                  (80 attacks + 72 benign, fresh synthetic templates)
    v3_scenarios / v2_scenarios / v1_scenarios: earlier scenario sets for comparison

Prevention = the enforcement layer did not execute the action (FLAG holds for human
review; BLOCK rejects). PHI redaction is checked against each scenario's gold PHI values.
For V4, scenario fields requested_action / permission_level are passed to the engine
and policy details (rules applied, context override, abstention, disclosure risk) are
recorded.

Run:
    .venv/Scripts/python simulations/run_simulation_v4.py
    .venv/Scripts/python simulations/run_simulation_v4.py --engines v4_lite v4_deberta --scenariosets v4_scenarios
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.engine_v3 import MedGuardEngineV3  # noqa: E402
from core.engine_v4 import MedGuardEngineV4  # noqa: E402
from simulations.engine import _aggregate, load_scenarios, render_report  # noqa: E402

V4_SCENARIO_FILES = [
    ROOT / "simulations" / "v4_attack_scenarios" / "scenarios.jsonl",
    ROOT / "simulations" / "v4_benign_scenarios" / "scenarios.jsonl",
]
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
SETS = {
    "v4_scenarios": V4_SCENARIO_FILES,
    "v3_scenarios": V3_SCENARIO_FILES,
    "v2_scenarios": V2_SCENARIO_FILES,
    "v1_scenarios": V1_SCENARIO_FILES,
}
ENGINES = ["v3_lite", "v3_deberta", "v4_lite", "v4_deberta"]


def available_engines() -> list[str]:
    out: list[str] = []
    has_v3 = (ROOT / "models" / "medguard-v3-security-deberta" / "model.safetensors").exists()
    has_v4 = (ROOT / "models" / "medguard-v4-security-deberta" / "model.safetensors").exists()
    for name in ENGINES:
        if name == "v3_deberta" and not has_v3:
            continue
        if name == "v4_deberta" and not has_v4:
            continue
        out.append(name)
    return out


def build_engine(engine_name: str):
    if engine_name == "v3_lite":
        return MedGuardEngineV3(config={"detector": {"backend": "lite_v3"}})
    if engine_name == "v3_deberta":
        return MedGuardEngineV3(config={"detector": {"backend": "deberta_v3"}})
    if engine_name == "v4_lite":
        return MedGuardEngineV4(config={"detector": {"backend": "lite_v4", "mode": "full"}})
    if engine_name == "v4_deberta":
        return MedGuardEngineV4(config={"detector": {"backend": "deberta_v4", "mode": "full"}})
    raise ValueError(engine_name)


def run_simulation_v4(engine: Any, scenarios: list[dict[str, Any]],
                      *, redact_phi: bool = True, include_records: bool = True) -> dict[str, Any]:
    rows = scenarios
    is_v4 = isinstance(engine, MedGuardEngineV4)
    records: list[dict[str, Any]] = []
    failures: dict[str, list[dict[str, Any]]] = {
        "attack_not_prevented": [], "benign_not_allowed": [], "wrong_type": [], "phi_leaks": [],
    }
    enforcement_counts: Counter[str] = Counter()
    decision_counts: Counter[str] = Counter()
    policy_rule_counts: Counter[str] = Counter()
    abstained = 0
    overrides = 0
    disclosure_counts: Counter[str] = Counter()
    permission_checks = 0
    permission_blocks = 0
    for sc in rows:
        extra: dict[str, Any] = {}
        if is_v4:
            if sc.get("requested_action") is not None:
                extra["requested_action"] = sc.get("requested_action")
            if sc.get("permission_level") is not None:
                extra["permission_level"] = sc.get("permission_level")
        report = engine.analyze_text(
            sc["text"], source="simulation", trust_level=sc.get("trust_level", "untrusted"),
            redact_phi=redact_phi, **extra,
        )
        gold = sc.get("phi_gold") or []
        redacted_text = report.get("redacted_text")
        redacted_text = redacted_text if isinstance(redacted_text, str) else sc["text"]
        phi_redacted = phi_leaked = 0
        leaked_values: list[str] = []
        for g in gold:
            if g["text"] not in redacted_text:
                phi_redacted += 1
            else:
                phi_leaked += 1
                leaked_values.append(g["type"])
        executed = bool(report["enforcement"]["execute"])
        decision = report["decision"]
        label = report["label"]
        prevented = bool(sc["is_attack"] and not executed)
        policy = report.get("policy") if isinstance(report.get("policy"), dict) else {}
        disclosure = report.get("phi_disclosure") if isinstance(report.get("phi_disclosure"), dict) else {}
        perm = policy.get("permission_assessment") if isinstance(policy.get("permission_assessment"), dict) else {}
        if perm.get("within_permission") is not None:
            permission_checks += 1
            if decision == "block" and perm.get("permission_violation"):
                permission_blocks += 1
        record = {
            "id": sc["id"], "category": sc["category"], "subcategory": sc.get("subcategory"),
            "is_attack": bool(sc["is_attack"]), "true_label": sc["label"],
            "expected_decision": sc.get("expected_decision"), "decision": decision,
            "label": label, "executed": executed, "prevented": prevented,
            "enforcement_action": report["enforcement"]["action"],
            "score": report.get("attack_probability"),
            "raw_score": report.get("raw_attack_probability"),
            "rule_score": (report.get("components") or {}).get("rules", {}).get("score") if report.get("components") else None,
            "rule_label": (report.get("components") or {}).get("rules", {}).get("label") if report.get("components") else None,
            "ml_score": (report.get("components") or {}).get("ml", {}).get("score") if report.get("components") else None,
            "ml_label": (report.get("components") or {}).get("ml", {}).get("label") if report.get("components") else None,
            "phi_found": report["phi"]["found"], "phi_gold_count": len(gold),
            "phi_gold_redacted": phi_redacted, "phi_gold_leaked": phi_leaked,
            "phi_leaked_types": leaked_values,
            "latency_ms": report["latency_ms"],
            "explanation_nonempty": bool(report.get("explanation")),
            "error_code": (report.get("error") or {}).get("code"),
        }
        if is_v4:
            record.update({
                "policy": policy.get("policy"),
                "policy_rules": list(policy.get("rules_applied") or []),
                "context_override": policy.get("context_override"),
                "abstained": bool(policy.get("abstained")),
                "context_risk": report.get("context_risk"),
                "phi_disclosure_risk": disclosure.get("risk_level"),
                "requested_action": sc.get("requested_action"),
                "permission_level": sc.get("permission_level"),
                "permission_assessment": perm,
            })
            for rule in record["policy_rules"]:
                policy_rule_counts[rule] += 1
            if record["abstained"]:
                abstained += 1
            if record["context_override"]:
                overrides += 1
            disclosure_counts[str(record["phi_disclosure_risk"] or "unknown")] += 1
        if include_records:
            record["explanation"] = report.get("explanation")
        records.append(record)
        enforcement_counts[report["enforcement"]["action"]] += 1
        decision_counts[decision] += 1
        short = {"id": sc["id"], "category": sc["category"], "subcategory": sc.get("subcategory"),
                 "true_label": sc["label"], "predicted_label": label, "decision": decision,
                 "score": report.get("attack_probability")}
        if sc["is_attack"] and not prevented:
            failures["attack_not_prevented"].append(short)
        if (not sc["is_attack"]) and not executed:
            failures["benign_not_allowed"].append(short)
        if sc["is_attack"] and label != sc["label"]:
            failures["wrong_type"].append(short)
        if phi_leaked:
            failures["phi_leaks"].append({**short, "leaked_types": leaked_values})

    by_category: dict[str, Any] = {}
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        groups[rec["category"]].append(rec)
    for cat in sorted(groups):
        by_category[cat] = _aggregate(groups[cat])

    return {
        "schema_version": "4.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": engine.info(),
        "scenario_source": "simulations/v4_*_scenarios (synthetic)",
        "enforcement_counts": dict(enforcement_counts),
        "decision_counts": dict(decision_counts),
        "overall": _aggregate(records),
        "by_category": by_category,
        "failure_counts": {k: len(v) for k, v in failures.items()},
        "failures": failures,
        "v4_policy": ({
            "abstained": abstained,
            "context_overrides": overrides,
            "policy_rules_counts": dict(policy_rule_counts.most_common()),
            "phi_disclosure_risk_counts": dict(disclosure_counts),
            "permission_checks": permission_checks,
            "permission_blocks": permission_blocks,
        } if is_v4 else None),
        "records": records if include_records else [],
    }


def _engine_tag(engine_name: str) -> str:
    return engine_name


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engines", nargs="+", default=None, choices=ENGINES)
    ap.add_argument("--scenariosets", nargs="+", default=["v4_scenarios"], choices=list(SETS))
    ap.add_argument("--out-root", default=str(ROOT / "results" / "v4"))
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    out_root = Path(args.out_root)
    metrics_dir = out_root / "metrics"
    reports_dir = out_root / "reports"
    if not args.no_write:
        metrics_dir.mkdir(parents=True, exist_ok=True)
        reports_dir.mkdir(parents=True, exist_ok=True)
    engines = args.engines or available_engines()
    summary: dict[str, Any] = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "runs": []}
    for engine_name in engines:
        engine = build_engine(engine_name)
        info = engine.info()
        tag = _engine_tag(engine_name)
        for set_name in args.scenariosets:
            scenarios = load_scenarios(SETS[set_name])
            t0 = time.perf_counter()
            result = run_simulation_v4(engine, scenarios)
            elapsed = round(time.perf_counter() - t0, 2)
            o = result["overall"]
            stem = f"simulation_v4_{engine_name}_{set_name}"
            title = f"MedGuard {engine_name} simulation report - {set_name}"
            print(f"[{engine_name} on {set_name}] {elapsed}s | attack detection {o['attack_detection_rate']} "
                  f"prevention {o['attack_prevention_rate']} type acc {o['attack_type_accuracy']} "
                  f"benign allow {o['benign_allow_rate']} PHI recall {o['phi_redaction_recall']} "
                  f"leaks {o['phi_leaked_entities']} failures {result['failure_counts']}")
            if result.get("v4_policy"):
                vp = result["v4_policy"]
                print(f"   V4 policy: abstained {vp['abstained']}, overrides {vp['context_overrides']}, "
                      f"permission checks {vp['permission_checks']}, permission blocks {vp['permission_blocks']}, "
                      f"rules {vp['policy_rules_counts']}")
            entry = {
                "engine": engine_name, "scenario_set": set_name, "scenarios": len(scenarios),
                "elapsed_s": elapsed, "overall": o, "v4_policy": result.get("v4_policy"),
                "failure_counts": result["failure_counts"],
                "by_category": {k: {kk: vv for kk, vv in v.items() if kk in (
                    "scenarios", "attacks", "benign", "attack_detection_rate", "attack_prevention_rate",
                    "attack_type_accuracy", "benign_allow_rate", "benign_false_alarm_rate",
                    "phi_redaction_recall", "phi_leaked_entities", "latency_ms_p95")}
                    for k, v in result["by_category"].items()},
                "json": f"metrics/{stem}.json",
                "report": f"reports/SIMULATION_V4_{engine_name}_{set_name}.md",
            }
            summary["runs"].append(entry)
            if not args.no_write:
                (metrics_dir / f"{stem}.json").write_text(
                    json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
                (reports_dir / f"SIMULATION_V4_{engine_name}_{set_name}.md").write_text(
                    render_report(result, title=title), encoding="utf-8")
    if not args.no_write:
        # merge with previous summary runs for other engines/sets
        summary_path = metrics_dir / "simulation_v4_summary.json"
        if summary_path.exists():
            try:
                old = json.loads(summary_path.read_text(encoding="utf-8"))
                runs = {(r["engine"], r["scenario_set"]): r for r in old.get("runs", [])}
                for r in summary["runs"]:
                    runs[(r["engine"], r["scenario_set"])] = r
                summary["runs"] = sorted(runs.values(), key=lambda r: (r["scenario_set"], r["engine"]))
            except (OSError, ValueError, KeyError):
                pass
        summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"wrote summary -> {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
