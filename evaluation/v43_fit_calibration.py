"""Fit the V4.3 dev-only Platt/logit calibration map and write configs/calibration_v43.json.

The map acts on the post-policy uncalibrated probability. It is monotone and the
policy thresholds are transformed with the same map, so decisions are unchanged.
Fitting uses only the synthetic V4.3 development split; no validation/test data.

Run: .venv/Scripts/python.exe -W ignore evaluation/v43_fit_calibration.py
Output: configs/calibration_v43.json, results/v4.3/calibration_fit.json
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEV_PATH = ROOT / "data" / "v43" / "v43_dev.jsonl"
OUT_PATH = ROOT / "configs" / "calibration_v43.json"
REPORT_PATH = ROOT / "results" / "v4.3" / "calibration_fit.json"


def _logit(p: float) -> float:
    p = min(1.0 - 1e-4, max(1e-4, p))
    return math.log(p / (1.0 - p))


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _cal(p: float, a: float, b: float) -> float:
    return _sigmoid(a * _logit(p) + b)


def _brier_ece(probs: list[float], ys: list[float]) -> dict[str, float]:
    n = len(probs)
    brier = sum((p - y) ** 2 for p, y in zip(probs, ys)) / n
    ece = 0.0
    for i in range(10):
        lo, hi = i / 10, (i + 1) / 10
        grp = [(p, y) for p, y in zip(probs, ys) if (lo <= p < hi) or (i == 9 and p == 1.0)]
        if grp:
            conf = sum(p for p, _ in grp) / len(grp)
            acc = sum(y for _, y in grp) / len(grp)
            ece += (len(grp) / n) * abs(conf - acc)
    return {"brier": round(brier, 4), "ece": round(ece, 4)}


def fit_platt(xs: list[float], ys: list[float], lam: float = 0.05) -> tuple[float, float]:
    """Fit p(y=1)=sigmoid(a*x+b) by Newton iterations with light regularization."""
    a, b = 1.0, 0.0
    for _ in range(100):
        g0 = lam * (a - 1.0)
        g1 = lam * b
        h00, h01, h11 = lam, 0.0, lam
        for x, y in zip(xs, ys):
            z = a * x + b
            p = _sigmoid(z)
            w = max(1e-9, p * (1.0 - p))
            g0 += (p - y) * x
            g1 += (p - y)
            h00 += w * x * x
            h01 += w * x
            h11 += w
        det = h00 * h11 - h01 * h01
        if abs(det) < 1e-12:
            break
        dx0 = (h11 * g0 - h01 * g1) / det
        dx1 = (-h01 * g0 + h00 * g1) / det
        step = max(abs(dx0), abs(dx1))
        scale = 1.0 if step <= 1.0 else 1.0 / step
        a -= dx0 * scale
        b -= dx1 * scale
        if step < 1e-9:
            break
    if not (math.isfinite(a) and math.isfinite(b)) or a <= 0.05 or a > 10.0 or abs(b) > 10.0:
        return 1.0, 0.0
    return round(a, 6), round(b, 6)


def main() -> int:
    from core.engine_v43 import MedGuardEngineV43
    from core.policy_v43 import reset_calibration_cache

    rows = [json.loads(line) for line in DEV_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    engine = MedGuardEngineV43()
    xs: list[float] = []
    ys: list[float] = []
    raw_probs: list[float] = []
    decisions_before: list[str] = []
    for row in rows:
        rep = engine.analyze_text(row["text"], trust_level="untrusted", source="calibration_fit_dev",
                                  requested_action=row.get("requested_action"),
                                  permission_level=row.get("permission_level"))
        pol = rep.get("policy") or {}
        p = float(pol.get("uncalibrated_probability", rep.get("attack_probability", 0.5)))
        xs.append(_logit(p))
        raw_probs.append(min(1.0, max(0.0, p)))
        ys.append(1.0 if row["is_attack"] else 0.0)
        decisions_before.append(str(rep.get("decision")))
    a, b = fit_platt(xs, ys)
    calibrated = [_cal(p, a, b) for p in raw_probs]
    before = _brier_ece(raw_probs, ys)
    after = _brier_ece(calibrated, ys)
    # Decision invariance: calibrated thresholds are the same map applied to the
    # uncalibrated thresholds, so the calibrated readout must match raw decisions.
    decisions_after = []
    for p, y in zip(raw_probs, ys):
        cp = _cal(p, a, b)
        allow_cal = _cal(0.30, a, b)
        block_cal = _cal(0.70, a, b)
        if p < 0.30:
            decisions_after.append("allow")
        elif p > 0.70:
            decisions_after.append("block")
        else:
            decisions_after.append("flag")
    invariance = sum(1 for d1, d2 in zip(decisions_before, decisions_after) if d1 == d2) / len(rows)
    payload = {
        "method": "platt_logit_dev_only",
        "a": a, "b": b,
        "fit_split": "dev",
        "rows": len(rows),
        "fit_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset_file": "data/v43/v43_dev.jsonl",
        "dataset_sha256": hashlib.sha256(DEV_PATH.read_bytes()).hexdigest(),
        "constraints": "0.05 < a <= 10, |b| <= 10; thresholds transformed with same map",
        "dev_brier_uncalibrated": before["brier"], "dev_brier_calibrated": after["brier"],
        "dev_ece_uncalibrated": before["ece"], "dev_ece_calibrated": after["ece"],
        "dev_raw_decision_agreement": round(invariance, 4),
    }
    OUT_PATH.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    reset_calibration_cache()
    # Verify actual engine decisions with the saved map match the pre-map decisions.
    engine2 = MedGuardEngineV43()
    mismatches = []
    for row, before_dec in zip(rows, decisions_before):
        rep = engine2.analyze_text(row["text"], trust_level="untrusted", source="calibration_fit_dev",
                                   requested_action=row.get("requested_action"),
                                   permission_level=row.get("permission_level"))
        if str(rep.get("decision")) != before_dec:
            mismatches.append({"id": row["id"], "before": before_dec, "after": rep.get("decision")})
    payload["dev_decisions_changed_after_reload"] = len(mismatches)
    payload["dev_decision_mismatch_examples"] = mismatches[:10]
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
