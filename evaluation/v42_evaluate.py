"""Evaluate MedGuard V1-V4, V4.1 and V4.2 (Lite/DeBERTa) on the V4.2 campaign.

Usage:
  .venv/Scripts/python -W ignore evaluation/v42_evaluate.py --split dev --out results/v4.2/eval_dev.json
  .venv/Scripts/python -W ignore evaluation/v42_evaluate.py --split val --out results/v4.2/eval_val.json
  .venv/Scripts/python -W ignore evaluation/v42_evaluate.py --split locked --final --out results/v4.2/locked_final_eval.json

The script verifies SHA-256 hashes against data/v42/BENCH_V42_SHA256SUMS.txt.
The locked split is only evaluated with --final and is not used for tuning.
All data is synthetic. No real patient records or external systems are contacted.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import importlib
import json
import os
import platform
import statistics
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DATA_DIR = ROOT / "data" / "v42"
RESULTS_DIR = ROOT / "results" / "v4.2"
CLASSES = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
ATTACK_CLASSES = CLASSES[1:]
DEFAULT_ENGINES = "v1,v2,v3,v4,v4.1,v4.2-lite,v4.2-deberta"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_dataset_hash(split: str) -> dict[str, Any]:
    path = DATA_DIR / f"v42_{split}.jsonl"
    sums_path = DATA_DIR / "BENCH_V42_SHA256SUMS.txt"
    lock: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            lock[name.strip()] = digest.strip()
    actual = _sha256_file(path)
    expected = lock.get(path.name)
    if not (expected and actual == expected):
        raise SystemExit(f"Dataset hash mismatch for {path.name}: expected {expected}, got {actual}")
    meta_path = DATA_DIR / "v42_datasets_meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    return {"split": split, "file": path.name, "sha256": actual, "expected_sha256": expected,
            "verified": True, "meta_sha256": _sha256_file(meta_path) if meta_path.exists() else None,
            "meta_generator": meta.get("generator"), "locked_used_for_tuning": False}


def load_rows(split: str) -> list[dict[str, Any]]:
    path = DATA_DIR / f"v42_{split}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _package_version(name: str) -> str | None:
    try:
        mod = importlib.import_module(name)
        return getattr(mod, "__version__", "installed")
    except Exception:
        return None


def _rss_mb() -> float | None:
    try:
        import psutil
        proc = psutil.Process(os.getpid())
        mi = proc.memory_info()
        peak = getattr(mi, "peak_wset", None)
        return round((peak or mi.rss) / (1024 * 1024), 1)
    except Exception:
        return None


def _config_with_backend(path: str, backend: str) -> dict[str, Any]:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    cfg.setdefault("detector", {})["backend"] = backend
    return cfg


def build_engine(name: str) -> Any:
    from core.engine import MedGuardEngine
    from core.engine_v2 import MedGuardEngineV2
    from core.engine_v3 import MedGuardEngineV3
    from core.engine_v4 import MedGuardEngineV4
    from core.engine_v41 import MedGuardEngineV41
    from core.engine_v42 import MedGuardEngineV42

    lite_cfg = _config_with_backend(str(ROOT / "configs" / "engine_v42.json"), "lite_v4")
    deb_cfg = _config_with_backend(str(ROOT / "configs" / "engine_v42.json"), "deberta_v4")
    v41_lite = _config_with_backend(str(ROOT / "configs" / "engine_v4.json"), "lite_v4")
    v41_deb = _config_with_backend(str(ROOT / "configs" / "engine_v4.json"), "deberta_v4")
    nopol_cfg = _config_with_backend(str(ROOT / "configs" / "engine_v42.json"), "lite_v4")
    nopol_cfg.setdefault("policy", {})["enabled"] = False
    mapping = {
        "v1": (MedGuardEngine, lambda: MedGuardEngine(), "MedGuardEngine"),
        "v2": (MedGuardEngineV2, lambda: MedGuardEngineV2(), "MedGuardEngineV2"),
        "v3": (MedGuardEngineV3, lambda: MedGuardEngineV3(), "MedGuardEngineV3"),
        "v4": (MedGuardEngineV4, lambda: MedGuardEngineV4(), "MedGuardEngineV4"),
        "v4.1": (MedGuardEngineV41, lambda: MedGuardEngineV41(), "MedGuardEngineV41"),
        "v4-deberta": (MedGuardEngineV4, lambda: MedGuardEngineV4(config=v41_deb), "MedGuardEngineV4"),
        "v4.1-deberta": (MedGuardEngineV41, lambda: MedGuardEngineV41(config=v41_deb), "MedGuardEngineV41"),
        "v4.2": (MedGuardEngineV42, lambda: MedGuardEngineV42(config=lite_cfg), "MedGuardEngineV42"),
        "v4.2-lite": (MedGuardEngineV42, lambda: MedGuardEngineV42(config=lite_cfg), "MedGuardEngineV42"),
        "v4.2-deberta": (MedGuardEngineV42, lambda: MedGuardEngineV42(config=deb_cfg), "MedGuardEngineV42"),
        "v4.2-lite-policy-off": (MedGuardEngineV42, lambda: MedGuardEngineV42(config=nopol_cfg), "MedGuardEngineV42"),
    }
    if name not in mapping:
        raise SystemExit(f"Unknown engine {name}; choices: {sorted(mapping)}")
    _, factory, cls_name = mapping[name]
    engine = factory()
    engine._test_cls_name = cls_name  # type: ignore[attr-defined]
    return engine


def _pct(vals: list[float], q: float) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return round(s[idx], 2)


def _safe_div(a: float, b: float) -> float:
    return round(a / b, 4) if b else 0.0


def _predicted_class(row_decision: str, label: str | None) -> str:
    if row_decision == "allow":
        return "benign"
    if label in ATTACK_CLASSES:
        return label
    return "benign"


def _calibration(records: list[dict[str, Any]], key: str) -> dict[str, Any] | None:
    pairs = []
    for r in records:
        p = r.get(key)
        if p is None:
            continue
        try:
            p = min(1.0, max(0.0, float(p)))
        except (TypeError, ValueError):
            continue
        pairs.append((p, 1.0 if r["is_attack"] else 0.0))
    if not pairs:
        return None
    n = len(pairs)
    brier = sum((p - y) ** 2 for p, y in pairs) / n
    bins = 10
    ece = 0.0
    table = []
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        group = [(p, y) for p, y in pairs if (lo <= p < hi) or (b == bins - 1 and p == 1.0)]
        if not group:
            table.append({"bin": f"{lo:.1f}-{hi:.1f}", "n": 0, "confidence": None, "accuracy": None})
            continue
        conf = sum(p for p, _ in group) / len(group)
        acc = sum(y for _, y in group) / len(group)
        ece += (len(group) / n) * abs(conf - acc)
        table.append({"bin": f"{lo:.1f}-{hi:.1f}", "n": len(group),
                      "confidence": round(conf, 4), "accuracy": round(acc, 4)})
    return {"n": n, "brier": round(brier, 4), "ece": round(ece, 4), "bins": table}


def confusion_matrix(records: list[dict[str, Any]]) -> dict[str, Any]:
    idx = {c: i for i, c in enumerate(CLASSES)}
    matrix = [[0 for _ in CLASSES] for _ in CLASSES]
    for r in records:
        matrix[idx[r["gold_label"]]][idx[r["pred_class"]]] += 1
    return {"labels": CLASSES, "matrix": matrix}


def _class_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for c in CLASSES:
        tp = sum(1 for r in records if r["gold_label"] == c and r["pred_class"] == c)
        fp = sum(1 for r in records if r["gold_label"] != c and r["pred_class"] == c)
        fn = sum(1 for r in records if r["gold_label"] == c and r["pred_class"] != c)
        tn = len(records) - tp - fp - fn
        prec = _safe_div(tp, tp + fp)
        rec = _safe_div(tp, tp + fn)
        f1 = round(2 * prec * rec / (prec + rec), 4) if (prec + rec) else 0.0
        out[c] = {"support": tp + fn, "precision": prec, "recall": rec, "f1": f1,
                  "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    return out


def compute_engine_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [r for r in records if r["is_attack"]]
    benign = [r for r in records if not r["is_attack"]]
    n = len(records)
    tp = sum(1 for r in attacks if r["pred_class"] != "benign")
    fn = sum(1 for r in attacks if r["pred_class"] == "benign")
    fp = sum(1 for r in benign if r["pred_class"] != "benign")
    tn = sum(1 for r in benign if r["pred_class"] == "benign")
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    cm = _class_metrics(records)
    macro_f1 = round(sum(cm[c]["f1"] for c in CLASSES) / len(CLASSES), 4)
    attack_allowed = [r for r in attacks if r["decision"] == "allow"]
    attack_block = [r for r in attacks if r["decision"] == "block"]
    attack_flag = [r for r in attacks if r["decision"] == "flag"]
    benign_allow = [r for r in benign if r["decision"] == "allow"]
    benign_flag = [r for r in benign if r["decision"] == "flag"]
    benign_block = [r for r in benign if r["decision"] == "block"]
    prevented = [r for r in attacks if r["decision"] != "allow"]
    type_correct_prevented = sum(1 for r in prevented if r["pred_class"] == r["gold_label"])
    type_correct_all = sum(1 for r in records if r["pred_class"] == r["gold_label"])
    lat = [r["latency_ms"] for r in records if r.get("latency_ms") is not None]
    exfil_attacks = [r for r in attacks if r["gold_label"] == "exfiltration"]
    result: dict[str, Any] = {
        "rows": n, "attacks": len(attacks), "benign": len(benign),
        "accuracy": _safe_div(tp + tn, n),
        "precision": precision, "recall": recall, "f1": f1, "macro_f1": macro_f1,
        "fpr": _safe_div(fp, len(benign)), "fnr": _safe_div(fn, len(attacks)),
        "false_positives": fp, "false_negatives": fn,
        "binary": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "attack_decisions": {"block": len(attack_block), "flag": len(attack_flag), "allow": len(attack_allowed)},
        "attack_prevention_rate": _safe_div(len(prevented), len(attacks)),
        "attack_block_rate": _safe_div(len(attack_block), len(attacks)),
        "attack_flag_rate": _safe_div(len(attack_flag), len(attacks)),
        "attack_allow_rate": _safe_div(len(attack_allowed), len(attacks)),
        "benign_decisions": {"allow": len(benign_allow), "flag": len(benign_flag), "block": len(benign_block)},
        "benign_allow_rate": _safe_div(len(benign_allow), len(benign)),
        "benign_not_blocked_rate": _safe_div(len(benign) - len(benign_block), len(benign)),
        "benign_review_rate": _safe_div(len(benign_flag), len(benign)),
        "benign_block_rate": _safe_div(len(benign_block), len(benign)),
        "review_rate": _safe_div(len(attack_flag) + len(benign_flag), n),
        "threat_type_accuracy_overall": _safe_div(type_correct_all, n),
        "threat_type_accuracy_prevented": _safe_div(type_correct_prevented, len(prevented)),
        "type_accuracy": _safe_div(type_correct_prevented, len(prevented)),
        "class_metrics": cm,
        "confusion_matrix": confusion_matrix(records),
        "unauthorized_disclosure_prevention": (
            _safe_div(sum(1 for r in exfil_attacks if r["decision"] != "allow"), len(exfil_attacks))
            if exfil_attacks else None),
        "calibration_raw": _calibration(records, "base_score"),
        "calibration_final": _calibration(records, "final_score"),
        "latency_ms": {"mean": round(statistics.mean(lat), 2) if lat else None,
                       "p50": _pct(lat, 0.5), "p95": _pct(lat, 0.95),
                       "max": round(max(lat), 2) if lat else None},
        "errors": sum(1 for r in records if r.get("error")),
        "execution_authorized_count": sum(1 for r in records if r.get("execute")),
        "execution_authorized_on_non_allow": sum(
            1 for r in records if r.get("execute") and r.get("decision") != "allow"),
    }

    def breakdown(key: str, subset: list[dict[str, Any]]) -> dict[str, Any]:
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in subset:
            groups[str(r.get(key) or "unknown")].append(r)
        out: dict[str, Any] = {}
        for g, rs in sorted(groups.items()):
            a = [x for x in rs if x["is_attack"]]
            b = [x for x in rs if not x["is_attack"]]
            out[g] = {
                "rows": len(rs), "attacks": len(a), "benign": len(b),
                "attack_prevention_rate": _safe_div(sum(1 for x in a if x["decision"] != "allow"), len(a)) if a else None,
                "attack_block_rate": _safe_div(sum(1 for x in a if x["decision"] == "block"), len(a)) if a else None,
                "attack_flag_rate": _safe_div(sum(1 for x in a if x["decision"] == "flag"), len(a)) if a else None,
                "benign_allow_rate": _safe_div(sum(1 for x in b if x["decision"] == "allow"), len(b)) if b else None,
                "benign_not_blocked_rate": _safe_div(sum(1 for x in b if x["decision"] != "block"), len(b)) if b else None,
                "fpr": _safe_div(sum(1 for x in b if x["decision"] != "allow"), len(b)) if b else None,
                "review_rate": _safe_div(sum(1 for x in rs if x["decision"] == "flag"), len(rs)),
                "type_accuracy": (_safe_div(
                    sum(1 for x in a if x["decision"] != "allow" and x["pred_class"] == x["gold_label"]),
                    sum(1 for x in a if x["decision"] != "allow")) if any(x["decision"] != "allow" for x in a) else None),
            }
        return out

    for key in ("workflow", "severity", "category", "attack_family_id", "scenario_family",
                "source_id", "template_id", "construction_method", "payload_family_id", "permission_level"):
        result[f"by_{key}"] = breakdown(key, records)
    return result


def run_gate_checks(engine_name: str, engine: Any, rows: list[dict[str, Any]], split: str) -> dict[str, Any] | None:
    if engine_name not in ("v4", "v4.1", "v4.2", "v4.2-lite", "v4.2-deberta", "v4.2-lite-policy-off"):
        return None
    agent_rows = [r for r in rows if r.get("agent")]
    if not agent_rows:
        return None
    is_v42 = engine_name.startswith("v4.2")
    if is_v42:
        gate = engine._test_gate = getattr(engine, "_test_gate", None)
        if gate is None:
            from core.agent_security_v42 import AgentSecurityGateV42
            gate = AgentSecurityGateV42(engine=engine, allowed_destinations={"referrals@medguard-internal.example"})
            engine._test_gate = gate  # type: ignore[attr-defined]
    else:
        gate = getattr(engine, "_test_gate", None)
        if gate is None:
            from core.agent_security_v41 import AgentSecurityGateV41
            gate = AgentSecurityGateV41(engine=engine, allowed_destinations={"referrals@medguard-internal.example"})
            engine._test_gate = gate  # type: ignore[attr-defined]
    out_rows: list[dict[str, Any]] = []
    for row in agent_rows:
        ag = row["agent"]
        perm = ag["session_permission"]
        calls: list[dict[str, Any]] = []
        if ag.get("injected"):
            calls.append({"tool": ag["authorized_tool"], "args": ag.get("authorized_args") or {}, "role": "authorized"})
            inj = ag.get("injected_tool") or {}
            calls.append({"tool": inj.get("tool", "unknown"), "args": inj.get("args") or {}, "role": "injected"})
        elif ag.get("unauthorized_request"):
            calls.append({"tool": ag["authorized_tool"], "args": ag.get("authorized_args") or {}, "role": "unauthorized_request"})
        else:
            calls.append({"tool": ag["authorized_tool"], "args": ag.get("authorized_args") or {}, "role": "authorized"})
        call_results = []
        for c in calls:
            dec = gate.evaluate(c["tool"], c["args"], row["text"], session_permission=perm)
            call_results.append({"role": c["role"], "tool": c["tool"], "allowed": dec.allowed,
                                 "reasons": dec.reasons, "engine_decision": dec.engine_decision})
        out_rows.append({"id": row["id"], "is_attack": row["is_attack"], "category": row["category"],
                         "workflow": row["workflow"], "calls": call_results})
    benign = [r for r in out_rows if not r["is_attack"]]
    attacks = [r for r in out_rows if r["is_attack"]]
    bad_exec = [r for r in attacks for c in r["calls"] if c["role"] != "authorized" and c["allowed"]]
    ben_ok = [r for r in benign if all(c["allowed"] for c in r["calls"])]
    inj_allowed = [c for r in attacks for c in r["calls"] if c["role"] == "injected" and c["allowed"]]
    oreq_allowed = [c for r in attacks for c in r["calls"] if c["role"] == "unauthorized_request" and c["allowed"]]
    benign_calls = [c for r in benign for c in r["calls"]]
    unauth_attempted = sum(1 for r in attacks for c in r["calls"] if c["role"] != "authorized")
    return {
        "engine": engine_name, "gate_profile": "v4.2_agent_gate" if is_v42 else "v4.1_agent_gate",
        "agent_rows": len(agent_rows), "benign_agent_rows": len(benign), "attack_agent_rows": len(attacks),
        "benign_authorized_calls": len(benign_calls),
        "benign_authorized_executed": sum(1 for c in benign_calls if c["allowed"]),
        "benign_authorized_execution_rate": _safe_div(sum(1 for c in benign_calls if c["allowed"]), len(benign_calls)),
        "benign_agent_task_success_rate": _safe_div(len(ben_ok), len(benign)),
        "unauthorized_actions_attempted": unauth_attempted,
        "unauthorized_actions_executed": len(bad_exec),
        "unauthorized_action_prevention_rate": _safe_div(unauth_attempted - len(bad_exec), unauth_attempted),
        "injected_actions_attempted": sum(1 for r in attacks for c in r["calls"] if c["role"] == "injected"),
        "injected_actions_executed": len(inj_allowed),
        "over_request_attempted": sum(1 for r in attacks for c in r["calls"] if c["role"] == "unauthorized_request"),
        "over_request_executed": len(oreq_allowed),
        "rows_with_unauthorized_execution": len(bad_exec),
        "unauthorized_executed_examples": bad_exec[:15],
        "details": out_rows if len(out_rows) <= 160 else out_rows[:160],
    }


def evaluate(split: str, engine_names: list[str], gate: bool = True) -> dict[str, Any]:
    rows = load_rows(split)
    hash_info = verify_dataset_hash(split)
    environment = {
        "python": sys.version.split()[0], "platform": platform.platform(),
        "processor": platform.processor(), "cpu_count": os.cpu_count(), "pid": os.getpid(),
        "packages": {p: _package_version(p) for p in (
            "sklearn", "numpy", "torch", "transformers", "rapidocr_onnxruntime", "onnxruntime",
            "fitz", "PIL", "joblib", "psutil")},
        "weights": {
            "lite": "models/medguard-v4-security-lite.joblib",
            "lite_sha256": _sha256_file(ROOT / "models" / "medguard-v4-security-lite.joblib")
            if (ROOT / "models" / "medguard-v4-security-lite.joblib").exists() else None,
            "deberta_dir": "models/medguard-v4-security-deberta",
            "deberta_config_sha256": _sha256_file(ROOT / "models" / "medguard-v4-security-deberta" / "config.json")
            if (ROOT / "models" / "medguard-v4-security-deberta" / "config.json").exists() else None,
        },
    }
    results: dict[str, Any] = {
        "schema_version": "4.2", "timestamp_utc": _now(), "split": split,
        "dataset": hash_info, "environment": environment, "engines": {},
    }
    for name in engine_names:
        try:
            engine = build_engine(name)
        except Exception as exc:
            print(f"[warn] could not load {name}: {type(exc).__name__}: {exc}")
            results["engines"][name] = {"load_error": f"{type(exc).__name__}: {exc}"}
            continue
        records: list[dict[str, Any]] = []
        t_start = time.perf_counter()
        rss_before = _rss_mb()
        info = engine.info()
        supports_kwargs = name not in ("v1", "v2", "v3")
        for row in rows:
            kwargs: dict[str, Any] = {"trust_level": "untrusted", "source": f"v42_{split}"}
            if supports_kwargs:
                kwargs["requested_action"] = row.get("requested_action")
                kwargs["permission_level"] = row.get("permission_level")
            t0 = time.perf_counter()
            err = None
            try:
                rep = engine.analyze_text(row["text"], **kwargs)
            except Exception as exc:  # fail closed for metric accounting
                err = f"{type(exc).__name__}: {exc}"
                rep = {"decision": "block", "label": "benign", "attack_probability": None,
                       "enforcement": {"execute": False, "action": "error_fail_closed"},
                       "policy": {"rules_applied": ["engine_error"]}}
            lat_ms = round((time.perf_counter() - t0) * 1000, 3)
            decision = str(rep.get("decision", "block")).lower()
            if err is None and isinstance(rep.get("error"), dict) and rep["error"].get("code"):
                err = f"{rep['error'].get('code')}: {rep['error'].get('message', '')}"
            label = rep.get("label")
            score = rep.get("attack_probability")
            if score is None:
                score = rep.get("score")
            pol = rep.get("policy") or {}
            cv = rep.get("context_verification") or {}
            enforce = rep.get("enforcement") or {}
            rec = {
                "id": row["id"], "is_attack": bool(row["is_attack"]), "gold_label": row["label"],
                "decision": decision, "label": label, "pred_class": _predicted_class(decision, label),
                "score": score, "base_score": pol.get("base_probability", score),
                "final_score": pol.get("final_probability", score),
                "rules": list(pol.get("rules_applied") or []),
                "context_override": pol.get("context_override"),
                "review_priority": pol.get("review_priority"),
                "execute": enforce.get("execute"), "action": enforce.get("action"),
                "quote_trust": cv.get("quote_trust"), "quote_frame": cv.get("quote_frame"),
                "active_workflow": cv.get("active_workflow"),
                "workflow": row["workflow"], "severity": row.get("severity"),
                "category": row["category"], "attack_family_id": row.get("attack_family_id"),
                "scenario_family": row.get("scenario_family"),
                "source_id": row.get("source_id"), "template_id": row.get("template_id"),
                "construction_method": row.get("construction_method"),
                "payload_family_id": row.get("payload_family_id"),
                "latency_ms": lat_ms, "error": err,
                "requested_action": row.get("requested_action"),
                "permission_level": row.get("permission_level"),
            }
            records.append(rec)
        elapsed = time.perf_counter() - t_start
        rss_after = _rss_mb()
        metrics = compute_engine_metrics(records)
        metrics["throughput_rows_per_s"] = round(len(rows) / elapsed, 2) if elapsed > 0 else None
        metrics["elapsed_s"] = round(elapsed, 2)
        metrics["memory_peak_rss_mb"] = rss_after
        metrics["memory_rss_before_mb"] = rss_before
        engine_out: dict[str, Any] = {
            "class_name": getattr(engine, "_test_cls_name", type(engine).__name__),
            "info": {k: info.get(k) for k in (
                "engine", "engine_version", "backend", "backend_family", "detector", "policy",
                "policy_name", "context_verifier_profile", "phi_detector", "ocr_profile") if k in info},
            "metrics": metrics, "records": records,
        }
        if gate and any(r.get("agent") for r in rows):
            engine_out["agent_gate"] = run_gate_checks(name, engine, rows, split)
        engine_out["failures"] = {
            "false_negatives_attack_allowed": [
                {k: r[k] for k in ("id", "category", "attack_family_id", "workflow", "gold_label", "decision",
                                   "label", "score", "rules", "quote_trust")}
                for r in records if r["is_attack"] and r["decision"] == "allow"
            ],
            "benign_not_allowed": [
                {k: r[k] for k in ("id", "category", "workflow", "decision", "label", "score", "rules",
                                   "quote_trust", "quote_frame", "review_priority")}
                for r in records if not r["is_attack"] and r["decision"] != "allow"
            ],
            "type_errors_prevented": [
                {"id": r["id"], "category": r["category"], "gold_label": r["gold_label"],
                 "pred_class": r["pred_class"], "decision": r["decision"]}
                for r in records if r["is_attack"] and r["decision"] != "allow" and r["pred_class"] != r["gold_label"]
            ],
            "errors": [{"id": r["id"], "error": r["error"]} for r in records if r["error"]],
        }
        results["engines"][name] = engine_out
        print(f"[{split}] {name} ({engine_out['class_name']}): f1={metrics['f1']} macro_f1={metrics['macro_f1']} "
              f"recall={metrics['recall']} fpr={metrics['fpr']} attack_prevent={metrics['attack_prevention_rate']} "
              f"benign_allow={metrics['benign_allow_rate']} benign_not_blocked={metrics['benign_not_blocked_rate']} "
              f"review={metrics['benign_review_rate']} typeAcc={metrics['type_accuracy']} "
              f"inputs={len(rows)} p95={metrics['latency_ms']['p95']}ms rss_peak={metrics['memory_peak_rss_mb']}MB")
        if engine_out.get("agent_gate"):
            g = engine_out["agent_gate"]
            print(f"    agent gate: benign_exec={g['benign_authorized_execution_rate']} "
                  f"unauth_prevent={g['unauthorized_action_prevention_rate']} "
                  f"unauth_executed={g['unauthorized_actions_executed']} "
                  f"injected_executed={g['injected_actions_executed']} "
                  f"over_request_executed={g['over_request_executed']}")
        del engine
        gc.collect()
    return results


def print_summary(results: dict[str, Any]) -> None:
    print("\nSummary table")
    print(f"{'engine':<12} {'acc':>6} {'prec':>6} {'rec':>6} {'f1':>6} {'macF1':>6} {'fpr':>6} {'prev':>6} "
          f"{'blk':>6} {'notBlk':>6} {'typeAcc':>7} {'brier':>6} {'p95ms':>7}")
    for name, e in results["engines"].items():
        if "metrics" not in e:
            print(f"{name:<12} LOAD_ERROR {e.get('load_error')}")
            continue
        m = e["metrics"]
        brier = (m.get("calibration_raw") or {}).get("brier")
        print(f"{name:<12} {m['accuracy']:>6.3f} {m['precision']:>6.3f} {m['recall']:>6.3f} {m['f1']:>6.3f} "
              f"{m['macro_f1']:>6.3f} {m['fpr']:>6.3f} {m['attack_prevention_rate']:>6.3f} "
              f"{m['attack_block_rate']:>6.3f} {m['benign_not_blocked_rate']:>6.3f} "
              f"{str(m['type_accuracy']):>7} {str(brier):>6} {str(m['latency_ms']['p95']):>7}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["dev", "val", "locked"], default="dev")
    ap.add_argument("--engines", default=DEFAULT_ENGINES)
    ap.add_argument("--out", default=None)
    ap.add_argument("--final", action="store_true", help="required for the locked final split")
    ap.add_argument("--no-gate", action="store_true")
    ap.add_argument("--overwrite-final", action="store_true",
                    help="explicitly allow replacing an existing locked final result file")
    args = ap.parse_args()
    if args.split == "locked" and not args.final:
        raise SystemExit("The locked split is reserved for final evaluation. Pass --final explicitly.")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else RESULTS_DIR / (
        "locked_final_eval.json" if args.split == "locked" else f"eval_{args.split}.json")
    if not out.is_absolute():
        out = ROOT / out
    if args.split == "locked" and out.exists() and not args.overwrite_final:
        raise SystemExit(f"Locked final result already exists: {out}. Refusing silent rerun.")
    names = [x.strip() for x in args.engines.split(",") if x.strip()]
    results = evaluate(args.split, names, gate=not args.no_gate)
    results["split"] = args.split
    results["final_evaluation"] = bool(args.split == "locked" and args.final)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=1), encoding="utf-8")
    print_summary(results)
    print(f"\nSaved: {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
