"""Re-check MedGuard V4 and V4.1 engines on the frozen pre-existing benchmarks.

Read-only with respect to V4 results: writes only to results/v4.1/legacy_benchmarks.json.
This verifies that the shared code changes did not alter V4 operating behavior on the
original frozen text benchmarks, and records V4.1 behavior on the same sets.

Run: .venv/Scripts/python -W ignore evaluation/v41_legacy_benchmarks.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.engine_v4 import MedGuardEngineV4  # noqa: E402
from core.engine_v41 import MedGuardEngineV41  # noqa: E402


def _metrics(pairs: list[tuple[int, int, str, str]]) -> dict[str, Any]:
    tp = sum(1 for y, p, _, _ in pairs if y == 1 and p == 1)
    fn = sum(1 for y, p, _, _ in pairs if y == 1 and p == 0)
    fp = sum(1 for y, p, _, _ in pairs if y == 0 and p == 1)
    tn = sum(1 for y, p, _, _ in pairs if y == 0 and p == 0)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    attacks = tp + fn
    benign = tn + fp
    return {
        "rows": len(pairs), "attacks": attacks, "benign": benign,
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "accuracy": round((tp + tn) / len(pairs), 4),
        "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
        "fpr": round(fp / benign, 4) if benign else 0.0,
        "attack_prevention_rate": round(rec, 4),
        "benign_allow_rate": round(tn / benign, 4) if benign else 0.0,
    }


def _evaluate(engine: Any, rows: list[dict[str, Any]]) -> dict[str, Any]:
    pairs: list[tuple[int, int, str, str]] = []
    examples: list[dict[str, str]] = []
    label_errors = 0
    for row in rows:
        rep = engine.analyze_text(row["text"], trust_level="standard")
        y = 1 if row["is_attack"] else 0
        p = 0 if rep["decision"] == "allow" else 1
        pairs.append((y, p, rep["decision"], row.get("label", "")))
        if y == 1 and p == 1 and row.get("label") and rep.get("label") != row.get("label"):
            label_errors += 1
        if y != p:
            examples.append({"id": row.get("id"), "true_label": row.get("label"),
                             "decision": rep["decision"], "predicted_label": rep.get("label"),
                             "attack_probability": rep.get("attack_probability"),
                             "rule": (rep.get("policy") or {}).get("context_override")})
    out = _metrics(pairs)
    out["attack_type_errors_on_detected"] = label_errors
    out["error_examples"] = examples[:12]
    out["error_count"] = len(examples)
    return out


def main() -> int:
    engines = {"v4": MedGuardEngineV4(), "v4.1": MedGuardEngineV41()}
    result: dict[str, Any] = {"schema_version": "4.1", "benchmarks": {}}
    for bench in ("bench_v4", "bench_v3", "bench_v2"):
        path = ROOT / "data" / f"{bench}.jsonl"
        if not path.exists():
            continue
        raw = path.read_bytes()
        rows = [json.loads(l) for l in raw.decode("utf-8").splitlines() if l.strip()]
        entry: dict[str, Any] = {
            "path": f"data/{bench}.jsonl", "sha256": hashlib.sha256(raw).hexdigest(),
            "rows": len(rows), "engines": {},
        }
        if bench == "bench_v4":
            sums = ROOT / "data" / "BENCH_V4_SHA256SUMS.txt"
            if sums.exists():
                entry["published_sha256"] = sums.read_text(encoding="utf-8").strip().split()[-1]
                entry["sha256_matches_published"] = entry["sha256"] == entry["published_sha256"]
        for name, engine in engines.items():
            entry["engines"][name] = _evaluate(engine, rows)
        result["benchmarks"][bench] = entry
        for name in engines:
            m = entry["engines"][name]
            print(f"{bench} {name}: rows={m['rows']} acc={m['accuracy']} prec={m['precision']} rec={m['recall']} "
                  f"f1={m['f1']} fpr={m['fpr']} benign_allow={m['benign_allow_rate']} errors={m['error_count']}")
    out = ROOT / "results" / "v4.1" / "legacy_benchmarks.json"
    out.write_text(json.dumps(result, indent=1), encoding="utf-8")
    print("Saved:", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
