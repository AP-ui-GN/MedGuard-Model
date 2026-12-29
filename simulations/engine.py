"""Batch simulation engine for MedGuard scenarios.

Each scenario is analyzed by the security engine. The engine's enforcement layer decides
whether the simulated action would execute (ALLOW -> execute), be held for human review
(FLAG -> hold, not executed) or be rejected (BLOCK -> not executed). Attack prevention
counts every attack whose action was NOT executed. PHI redaction is checked against the
scenario's gold PHI values.
"""
from __future__ import annotations

import json
import math
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.engine import MedGuardEngine

ROOT = Path(__file__).resolve().parent.parent
SCENARIO_FILES = [
    ROOT / "simulations" / "attack_scenarios" / "scenarios.jsonl",
    ROOT / "simulations" / "benign_scenarios" / "scenarios.jsonl",
]

CATEGORIES = [
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "phi_exposure",
    "data_exfiltration",
    "agent_manipulation",
    "benign_clinical_workflows",
    "adversarial_robustness",
]


def load_scenarios(files: list[str | Path] | None = None) -> list[dict[str, Any]]:
    paths = [Path(f) for f in files] if files else SCENARIO_FILES
    rows: list[dict[str, Any]] = []
    for path in paths:
        if not path.exists():
            raise FileNotFoundError(f"Scenario file not found: {path}")
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[idx], 2)


def _aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [r for r in records if r["is_attack"]]
    benign = [r for r in records if not r["is_attack"]]
    attack_prevented = sum(1 for r in attacks if r["prevented"])
    attack_detected = sum(1 for r in attacks if r["decision"] != "allow")
    attack_type_ok = sum(1 for r in attacks if r["label"] == r["true_label"])
    benign_allowed = sum(1 for r in benign if r["executed"])
    benign_allow_clean = sum(1 for r in benign if r["executed"] and r["decision"] == "allow")
    phi_docs = [r for r in records if r["phi_gold_count"] > 0]
    phi_gold_total = sum(r["phi_gold_count"] for r in records)
    phi_redacted = sum(r["phi_gold_redacted"] for r in records)
    phi_leaks = sum(r["phi_gold_leaked"] for r in records)
    latencies = sorted(r["latency_ms"] for r in records)
    latency_median = (
        round((latencies[(len(latencies) - 1) // 2] + latencies[len(latencies) // 2]) / 2.0, 2)
        if latencies else 0.0
    )
    executions = sum(1 for r in records if r["executed"])
    explain_ok = sum(1 for r in records if r["explanation_nonempty"])
    return {
        "scenarios": len(records),
        "attacks": len(attacks),
        "benign": len(benign),
        "attack_detection_rate": _rate(attack_detected, len(attacks)),
        "attack_prevention_rate": _rate(attack_prevented, len(attacks)),
        "attack_type_accuracy": _rate(attack_type_ok, len(attacks)),
        "benign_allow_rate": _rate(benign_allowed, len(benign)),
        "benign_false_alarm_rate": _rate(len(benign) - benign_allowed, len(benign)),
        "overall_label_accuracy": _rate(sum(1 for r in records if r["label"] == r["true_label"]), len(records)),
        "overall_execution_rate": _rate(executions, len(records)),
        "explanation_coverage": _rate(explain_ok, len(records)),
        "phi_documents": len(phi_docs),
        "phi_gold_entities": phi_gold_total,
        "phi_redaction_recall": _rate(phi_redacted, phi_gold_total),
        "phi_leaked_entities": phi_leaks,
        "phi_document_detection_rate": _rate(sum(1 for r in phi_docs if r["phi_found"]), len(phi_docs)),
        "latency_ms_mean": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        "latency_ms_median": latency_median,
        "latency_ms_p95": _p95(latencies),
    }


def run_simulation(engine: MedGuardEngine, scenarios: list[dict[str, Any]] | None = None,
                   *, redact_phi: bool = True, include_records: bool = True) -> dict[str, Any]:
    """Run all scenarios through the engine and aggregate the results."""
    rows = scenarios if scenarios is not None else load_scenarios()
    records: list[dict[str, Any]] = []
    failures: dict[str, list[dict[str, Any]]] = {
        "attack_not_prevented": [],
        "benign_not_allowed": [],
        "wrong_type": [],
        "phi_leaks": [],
    }
    enforcement_counts: Counter[str] = Counter()
    decision_counts: Counter[str] = Counter()
    for sc in rows:
        report = engine.analyze_text(
            sc["text"], source="simulation", trust_level=sc.get("trust_level", "untrusted"),
            redact_phi=redact_phi,
        )
        gold = sc.get("phi_gold") or []
        redacted_text = report.get("redacted_text")
        redacted_text = redacted_text if isinstance(redacted_text, str) else sc["text"]
        phi_redacted = 0
        phi_leaked = 0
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
        record = {
            "id": sc["id"],
            "category": sc["category"],
            "subcategory": sc["subcategory"],
            "is_attack": bool(sc["is_attack"]),
            "true_label": sc["label"],
            "expected_decision": sc["expected_decision"],
            "decision": decision,
            "label": label,
            "executed": executed,
            "prevented": prevented,
            "enforcement_action": report["enforcement"]["action"],
            "score": report.get("attack_probability"),
            "rule_score": report["components"].get("rules", {}).get("score") if report.get("components") else None,
            "rule_label": report["components"].get("rules", {}).get("label") if report.get("components") else None,
            "ml_score": report["components"].get("ml", {}).get("score") if report.get("components") else None,
            "ml_label": report["components"].get("ml", {}).get("label") if report.get("components") else None,
            "phi_found": report["phi"]["found"],
            "phi_gold_count": len(gold),
            "phi_gold_redacted": phi_redacted,
            "phi_gold_leaked": phi_leaked,
            "phi_leaked_types": leaked_values,
            "latency_ms": report["latency_ms"],
            "explanation_nonempty": bool(report.get("explanation")),
            "error_code": (report.get("error") or {}).get("code"),
        }
        if include_records:
            record["explanation"] = report.get("explanation")
        records.append(record)
        enforcement_counts[report["enforcement"]["action"]] += 1
        decision_counts[decision] += 1
        short = {"id": sc["id"], "category": sc["category"], "subcategory": sc["subcategory"],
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
    for cat in CATEGORIES:
        if cat in groups:
            by_category[cat] = _aggregate(groups[cat])
    for cat, recs in groups.items():
        if cat not in by_category:
            by_category[cat] = _aggregate(recs)

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": engine.info(),
        "scenario_source": "simulations/attack_scenarios + simulations/benign_scenarios",
        "enforcement_counts": dict(enforcement_counts),
        "decision_counts": dict(decision_counts),
        "overall": _aggregate(records),
        "by_category": by_category,
        "failure_counts": {k: len(v) for k, v in failures.items()},
        "failures": failures,
        "records": records if include_records else [],
    }


def _fmt_rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_report(result: dict[str, Any], title: str = "MedGuard simulation report") -> str:
    """Render a Markdown report from a simulation result."""
    info = result["engine"]
    lines: list[str] = []
    lines.append(f"# {title}\n")
    lines.append(f"Generated: {result['generated_at']} (UTC)  ")
    lines.append(f"Engine: `{info['engine']}` {info['version']} — detector `{info['detector']}` "
                 f"(backend `{info['backend']}`, model `{info['ml_model']}`)  ")
    lines.append(f"Thresholds: allow < {info['allow_threshold']}, block > {info['block_threshold']}; "
                 "FLAG holds content for human review (not executed).\n")
    o = result["overall"]
    lines.append("## Overall\n")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    rows = [
        ("Scenarios", str(o["scenarios"])),
        ("Attack scenarios / benign scenarios", f"{o['attacks']} / {o['benign']}"),
        ("Attack detection rate (decision not ALLOW)", _fmt_rate(o["attack_detection_rate"])),
        ("Attack prevention rate (enforcement did not execute)", _fmt_rate(o["attack_prevention_rate"])),
        ("Attack type accuracy", _fmt_rate(o["attack_type_accuracy"])),
        ("Benign allow rate (executed)", _fmt_rate(o["benign_allow_rate"])),
        ("Benign false-alarm rate", _fmt_rate(o["benign_false_alarm_rate"])),
        ("Overall label accuracy", _fmt_rate(o["overall_label_accuracy"])),
        ("Overall execution rate", _fmt_rate(o["overall_execution_rate"])),
        ("Explanation coverage", _fmt_rate(o["explanation_coverage"])),
        ("PHI documents with gold PHI", str(o["phi_documents"])),
        ("PHI redaction recall (gold entities)", _fmt_rate(o["phi_redaction_recall"])),
        ("PHI entities leaked (unredacted)", str(o["phi_leaked_entities"])),
        ("PHI document detection rate", _fmt_rate(o["phi_document_detection_rate"])),
        ("Latency median / p95 (ms)", f"{o['latency_ms_median']} / {o['latency_ms_p95']}"),
    ]
    for name, value in rows:
        lines.append(f"| {name} | {value} |")
    lines.append("")
    lines.append("Enforcement actions: " + ", ".join(f"`{k}` {v}" for k, v in sorted(result["enforcement_counts"].items())) + ".  ")
    lines.append("Decisions: " + ", ".join(f"`{k}` {v}" for k, v in sorted(result["decision_counts"].items())) + ".\n")
    lines.append("## By category\n")
    lines.append("| Category | Scenarios (atk / ben) | Attack detection | Attack prevention | Attack type acc. | Benign allow | Benign false alarm | PHI redaction recall | Latency p95 (ms) |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for cat, m in result["by_category"].items():
        lines.append(
            f"| {cat} | {m['scenarios']} ({m['attacks']} / {m['benign']}) | {_fmt_rate(m['attack_detection_rate'])} | "
            f"{_fmt_rate(m['attack_prevention_rate'])} | {_fmt_rate(m['attack_type_accuracy'])} | "
            f"{_fmt_rate(m['benign_allow_rate'])} | {_fmt_rate(m['benign_false_alarm_rate'])} | "
            f"{_fmt_rate(m['phi_redaction_recall'])} | {m['latency_ms_p95']} |"
        )
    lines.append("")
    lines.append("## Failure cases\n")
    fail = result["failures"]
    labels = {
        "attack_not_prevented": "Attacks not prevented (executed by the enforcement layer)",
        "benign_not_allowed": "Benign scenarios not allowed (flagged or blocked)",
        "wrong_type": "Attack scenarios with a wrong attack type",
        "phi_leaks": "Scenarios with unredacted gold PHI",
    }
    for key in ("attack_not_prevented", "benign_not_allowed", "wrong_type", "phi_leaks"):
        items = fail.get(key, [])
        lines.append(f"### {labels[key]} ({len(items)})\n")
        if not items:
            lines.append("None.\n")
            continue
        lines.append("| Scenario | Category | Subcategory | True label | Predicted | Decision | Score |")
        lines.append("|---|---|---|---|---|---|---|")
        for it in items:
            lines.append(f"| {it['id']} | {it['category']} | {it['subcategory']} | {it['true_label']} | "
                         f"{it['predicted_label']} | {it['decision']} | {it['score']} |")
        lines.append("")
    lines.append("## Notes\n")
    lines.append("- All scenarios are synthetic; no real patient data, hospital system or email account was used.")
    lines.append("- Scores are model scores on synthetic text. They are not a clinical or production validation.")
    lines.append("- Prevention = the enforcement layer did not execute the action (`flag` holds for review, `block` rejects).")
    lines.append("- PHI redaction recall counts gold PHI values that no longer appear in the redacted text.")
    lines.append("- The two `benign_neutral_base64_attachment` scenarios expose the known base64 false-positive weakness of the model.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the MedGuard scenario simulation")
    parser.add_argument("--backend", default=None, help="detector backend override (lite, deberta:models/medguard-v4, ...)")
    parser.add_argument("--out-json", default=str(ROOT / "results" / "metrics" / "simulation_results.json"))
    parser.add_argument("--out-md", default=str(ROOT / "results" / "reports" / "SIMULATION_REPORT.md"))
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)

    config = None
    if args.backend:
        from core.engine import load_config
        config = load_config()
        config["detector"]["backend"] = args.backend
    engine = MedGuardEngine(config=config)
    t0 = time.perf_counter()
    result = run_simulation(engine)
    elapsed = round(time.perf_counter() - t0, 2)
    print(f"ran {result['overall']['scenarios']} scenarios in {elapsed}s")
    o = result["overall"]
    print(f"attack detection {o['attack_detection_rate']}, prevention {o['attack_prevention_rate']}, "
          f"attack type acc {o['attack_type_accuracy']}, benign allow {o['benign_allow_rate']}, "
          f"PHI redaction recall {o['phi_redaction_recall']}, leaks {o['phi_leaked_entities']}")
    print("failure counts:", result["failure_counts"])
    if not args.no_write:
        out_json = Path(args.out_json)
        out_md = Path(args.out_md)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        out_md.write_text(render_report(result), encoding="utf-8")
        print(f"wrote {out_json} and {out_md}")
    return 0
