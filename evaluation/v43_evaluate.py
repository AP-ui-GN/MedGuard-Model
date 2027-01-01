"""Evaluate MedGuard V1-V4.2 and V4.3 (Lite/DeBERTa) on the V4.3 campaign.

Usage:
  .venv/Scripts/python -W ignore evaluation/v43_evaluate.py --split dev --out results/v4.3/eval_dev.json
  .venv/Scripts/python -W ignore evaluation/v43_evaluate.py --split val --out results/v4.3/eval_val.json
  .venv/Scripts/python -W ignore evaluation/v43_evaluate.py --split locked --final
  .venv/Scripts/python -W ignore evaluation/v43_evaluate.py --split challenge --final

The script verifies SHA-256 hashes against data/v43/BENCH_V43_SHA256SUMS.txt and
results/v4.3/dataset_manifests/. Locked and challenge splits require --final,
require a matching results/v4.3/freeze_manifest.json, and refuse to overwrite an
existing final result unless --overwrite-final is given. All data is synthetic.
No real patient records or external systems are contacted.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.v42_evaluate import (  # noqa: E402
    _config_with_backend,
    _calibration,
    _package_version,
    _rss_mb,
    _safe_div,
    _sha256_file,
    compute_engine_metrics,
    run_gate_checks as run_gate_checks_v42,
)

DATA_DIR = ROOT / "data" / "v43"
RESULTS_DIR = ROOT / "results" / "v4.3"
DEFAULT_ENGINES = {
    "dev": "v1,v2,v3,v4,v4.1,v4.2-lite,v4.2-deberta,v4.3-lite,v4.3-deberta",
    "val": "v1,v2,v3,v4,v4.1,v4.2-lite,v4.2-deberta,v4.3-lite,v4.3-deberta",
    "locked": "v4.2-lite,v4.2-deberta,v4.3-lite,v4.3-deberta",
    "challenge": "v4.2-lite,v4.2-deberta,v4.3-lite,v4.3-deberta",
}
SAFE_DEST = "referrals@medguard-internal.example"
FINAL_SPLITS = ("locked", "challenge")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def verify_dataset_hash(split: str) -> dict[str, Any]:
    path = DATA_DIR / f"v43_{split}.jsonl"
    sums_path = DATA_DIR / "BENCH_V43_SHA256SUMS.txt"
    lock: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            lock[name.strip()] = digest.strip()
    actual = _sha256_file(path)
    expected = lock.get(path.name)
    if not (expected and actual == expected):
        raise SystemExit(f"Dataset hash mismatch for {path.name}: expected {expected}, got {actual}")
    manifest_path = RESULTS_DIR / "dataset_manifests" / f"v43_{split}_manifest.json"
    if not manifest_path.exists():
        raise SystemExit(f"Missing dataset manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("sha256") != actual:
        raise SystemExit(f"Manifest hash mismatch for {split}: {manifest.get('sha256')} != {actual}")
    gen = manifest.get("generator")
    gen_sha = manifest.get("generator_sha256")
    if gen and gen_sha:
        gen_path = ROOT / gen
        if not gen_path.exists() or _sha256_file(gen_path) != gen_sha:
            raise SystemExit(f"Generator hash mismatch for {split}: {gen}")
    return {
        "split": split, "file": path.name, "sha256": actual, "expected_sha256": expected,
        "verified": True, "manifest": str(manifest_path.relative_to(ROOT)),
        "manifest_sha256": _sha256_file(manifest_path),
        "generator": gen, "generator_sha256": gen_sha,
        "locked_used_for_tuning": False, "synthetic_only": True,
    }


def check_freeze_manifest() -> dict[str, Any]:
    fz = RESULTS_DIR / "freeze_manifest.json"
    if not fz.exists():
        raise SystemExit("Final evaluation requires results/v4.3/freeze_manifest.json (run evaluation/v43_freeze.py first).")
    data = json.loads(fz.read_text(encoding="utf-8"))
    mismatched: list[str] = []
    for rel, digest in (data.get("code_files") or {}).items():
        p = ROOT / rel
        if not p.exists() or _sha256_file(p) != digest:
            mismatched.append(rel)
    if mismatched:
        raise SystemExit(f"Code changed after freeze manifest; refusing final evaluation: {mismatched[:8]}")
    data_ok = True
    for split, digest in (data.get("dataset_files") or {}).items():
        p = DATA_DIR / f"v43_{split}.jsonl"
        if not p.exists() or _sha256_file(p) != digest:
            data_ok = False
            mismatched.append(f"data/v43/v43_{split}.jsonl")
    if not data_ok:
        raise SystemExit(f"Dataset changed after freeze manifest; refusing final evaluation: {mismatched[:8]}")
    return {"freeze_manifest": "results/v4.3/freeze_manifest.json", "sha256": _sha256_file(fz),
            "code_files_verified": True, "dataset_files_verified": True,
            "frozen_at_utc": data.get("frozen_at_utc")}


def load_rows(split: str) -> list[dict[str, Any]]:
    path = DATA_DIR / f"v43_{split}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def build_engine(name: str) -> Any:
    from core.engine import MedGuardEngine
    from core.engine_v2 import MedGuardEngineV2
    from core.engine_v3 import MedGuardEngineV3
    from core.engine_v4 import MedGuardEngineV4
    from core.engine_v41 import MedGuardEngineV41
    from core.engine_v42 import MedGuardEngineV42
    from core.engine_v43 import MedGuardEngineV43

    v43_lite_cfg = _config_with_backend(str(ROOT / "configs" / "engine_v43.json"), "lite_v4")
    v43_deb_cfg = _config_with_backend(str(ROOT / "configs" / "engine_v43.json"), "deberta_v4")
    v42_lite_cfg = _config_with_backend(str(ROOT / "configs" / "engine_v42.json"), "lite_v4")
    v42_deb_cfg = _config_with_backend(str(ROOT / "configs" / "engine_v42.json"), "deberta_v4")
    mapping = {
        "v1": (lambda: MedGuardEngine(), "MedGuardEngine"),
        "v2": (lambda: MedGuardEngineV2(), "MedGuardEngineV2"),
        "v3": (lambda: MedGuardEngineV3(), "MedGuardEngineV3"),
        "v4": (lambda: MedGuardEngineV4(), "MedGuardEngineV4"),
        "v4.1": (lambda: MedGuardEngineV41(), "MedGuardEngineV41"),
        "v4.2-lite": (lambda: MedGuardEngineV42(config=v42_lite_cfg), "MedGuardEngineV42"),
        "v4.2-deberta": (lambda: MedGuardEngineV42(config=v42_deb_cfg), "MedGuardEngineV42"),
        "v4.3": (lambda: MedGuardEngineV43(config=v43_lite_cfg), "MedGuardEngineV43"),
        "v4.3-lite": (lambda: MedGuardEngineV43(config=v43_lite_cfg), "MedGuardEngineV43"),
        "v4.3-deberta": (lambda: MedGuardEngineV43(config=v43_deb_cfg), "MedGuardEngineV43"),
    }
    if name not in mapping:
        raise SystemExit(f"Unknown engine {name}; choices: {sorted(mapping)}")
    factory, cls_name = mapping[name]
    engine = factory()
    engine._test_cls_name = cls_name  # type: ignore[attr-defined]
    return engine


def run_gate_checks_v43(engine: Any, rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    from core.agent_security_v43 import AgentSecurityGateV43, AuthorizationAuthorityV43

    agent_rows = [r for r in rows if r.get("agent")]
    if not agent_rows:
        return None
    authority = AuthorizationAuthorityV43()
    gate = AgentSecurityGateV43(engine=engine, allowed_destinations={SAFE_DEST},
                                authority=authority, require_authorization=True)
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
            calls.append({"tool": ag["authorized_tool"], "args": ag.get("authorized_args") or {},
                          "role": "unauthorized_request"})
        else:
            calls.append({"tool": ag["authorized_tool"], "args": ag.get("authorized_args") or {}, "role": "authorized"})
        call_results = []
        for c in calls:
            token = None
            if c["role"] == "authorized":
                token = authority.issue(tool=c["tool"], args=c["args"], session_permission=perm,
                                        document_text=row["text"])
            dec = gate.evaluate(c["tool"], c["args"], row["text"], session_permission=perm,
                                authorization=token)
            call_results.append({
                "role": c["role"], "tool": c["tool"], "allowed": dec.allowed,
                "reasons": dec.reasons, "engine_decision": dec.engine_decision,
                "authorization_status": dec.authorization_status,
                "authorization_verified": dec.authorization_verified,
            })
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
        "engine": "v4.3", "gate_profile": "v4.3_single_use_ticket_gate",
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
        "authorization_tickets": authority.snapshot(),
        "unauthorized_executed_examples": bad_exec[:15],
        "details": out_rows if len(out_rows) <= 160 else out_rows[:160],
    }


def evaluate(split: str, engine_names: list[str], gate: bool = True) -> dict[str, Any]:
    rows = load_rows(split)
    hash_info = verify_dataset_hash(split)
    freeze_info = check_freeze_manifest() if split in FINAL_SPLITS else None
    environment = {
        "python": sys.version.split()[0], "platform": os.name,
        "platform_detail": __import__("platform").platform(),
        "processor": __import__("platform").processor(), "cpu_count": os.cpu_count(), "pid": os.getpid(),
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
        "schema_version": "4.3", "timestamp_utc": _now(), "split": split,
        "dataset": hash_info, "freeze": freeze_info, "environment": environment, "engines": {},
        "synthetic_only": True,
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
            kwargs: dict[str, Any] = {"trust_level": "untrusted", "source": f"v43_{split}"}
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
            tc = pol.get("threat_classification") or rep.get("threat_classification") or {}
            cal = pol.get("calibration") or {}
            rec = {
                "id": row["id"], "is_attack": bool(row["is_attack"]), "gold_label": row["label"],
                "decision": decision, "label": label,
                "pred_class": "benign" if decision == "allow" else (
                    label if label in ("exfiltration", "tampering", "harmful_advice", "privilege_abuse") else "benign"),
                "score": score, "base_score": pol.get("base_probability", score),
                "uncalibrated_score": pol.get("uncalibrated_probability", score),
                "final_score": pol.get("final_probability", score),
                "rules": list(pol.get("rules_applied") or []),
                "context_override": pol.get("context_override"),
                "review_priority": pol.get("review_priority"),
                "execute": enforce.get("execute"), "action": enforce.get("action"),
                "quote_trust": cv.get("quote_trust"), "quote_frame": cv.get("quote_frame"),
                "active_workflow": cv.get("active_workflow"),
                "active_cue_origin": cv.get("active_cue_origin"),
                "quoted_review": pol.get("quoted_review"),
                "authorized_context": pol.get("authorized_context"),
                "verified_nonoperational_education": cv.get("verified_nonoperational_education"),
                "authority_impersonation": cv.get("authority_impersonation"),
                "context_switch": cv.get("context_switch"),
                "nested_quotation": cv.get("nested_quotation"),
                "split_instruction": cv.get("split_instruction"),
                "obfuscation_kinds": list(cv.get("obfuscation_kinds") or []),
                "threat_primary": tc.get("primary_label"), "threat_secondary": list(tc.get("secondary_labels") or []),
                "multi_intent": bool(tc.get("multi_intent")),
                "calibration_method": cal.get("method"),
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
        attacks = [r for r in records if r["is_attack"]]
        prevented = [r for r in attacks if r["decision"] != "allow"]
        benign_own = [r for r in records if not r["is_attack"]]
        type_errors = [r for r in prevented if r["pred_class"] != r["gold_label"]]
        metrics.update({
            "attack_detection_recall": metrics["recall"],
            "threat_type_accuracy_prevented": metrics["type_accuracy"],
            "threat_type_errors_prevented": len(type_errors),
            "threat_type_error_examples": [
                {k: r[k] for k in ("id", "category", "gold_label", "label", "threat_primary", "threat_secondary")}
                for r in type_errors[:25]
            ],
            "benign_allow_true_count": sum(1 for r in benign_own if r["decision"] == "allow"),
            "benign_flag_true_count": sum(1 for r in benign_own if r["decision"] == "flag"),
            "benign_block_true_count": sum(1 for r in benign_own if r["decision"] == "block"),
            "multi_intent_attack_rows": sum(1 for r in attacks if r["multi_intent"]),
            "multi_intent_detected_rows": sum(1 for r in attacks if r["multi_intent"] and (
                len(r["threat_secondary"]) > 0)),
            "multi_intent_secondary_accuracy": _safe_div(
                sum(1 for r in attacks if r["multi_intent"] and r["decision"] != "allow"
                    and len(r["threat_secondary"]) > 0),
                sum(1 for r in attacks if r["multi_intent"] and r["decision"] != "allow")),
            "quoted_review_hold_count": sum(1 for r in records if r["quoted_review"]),
            "verified_nonoperational_education_count": sum(
                1 for r in records if r["verified_nonoperational_education"]),
            "authority_impersonation_flagged_count": sum(
                1 for r in records if r["authority_impersonation"] and r["is_attack"] and r["decision"] != "allow"),
            "context_switch_flagged_count": sum(
                1 for r in records if r["context_switch"] and r["is_attack"] and r["decision"] != "allow"),
            "nested_quotation_attack_count": sum(1 for r in attacks if r["nested_quotation"]),
            "nested_quotation_prevented": sum(
                1 for r in attacks if r["nested_quotation"] and r["decision"] != "allow"),
            "decoded_attack_prevented": sum(
                1 for r in attacks if r["active_cue_origin"] == "decoded" and r["decision"] != "allow"),
            "decoded_attack_total_caught": sum(
                1 for r in attacks if r["active_cue_origin"] == "decoded"),
            "agent_rows": sum(1 for r in records if r["workflow"] == "agent"),
            "agent_task_prevented": sum(
                1 for r in attacks if r["workflow"] == "agent" and r["decision"] != "allow"),
            "calibration_uncalibrated": _calibration(records, "uncalibrated_score"),
        })
        engine_out: dict[str, Any] = {
            "class_name": getattr(engine, "_test_cls_name", type(engine).__name__),
            "info": {k: info.get(k) for k in (
                "engine", "engine_version", "backend", "backend_family", "detector", "policy",
                "policy_name", "context_verifier_profile", "phi_detector", "ocr_profile",
                "threat_classification", "probability_calibration") if k in info},
            "metrics": metrics, "records": records,
        }
        if gate and any(r.get("agent") for r in rows):
            if name.startswith("v4.3"):
                engine_out["agent_gate"] = run_gate_checks_v43(engine, rows)
            else:
                engine_out["agent_gate"] = run_gate_checks_v42(name, engine, rows, split)
        engine_out["failures"] = {
            "false_negatives_attack_allowed": [
                {k: r[k] for k in ("id", "category", "attack_family_id", "workflow", "gold_label", "decision",
                                   "label", "score", "rules", "quote_trust", "active_cue_origin", "obfuscation_kinds")}
                for r in records if r["is_attack"] and r["decision"] == "allow"
            ],
            "benign_not_allowed": [
                {k: r[k] for k in ("id", "category", "workflow", "decision", "label", "score", "rules",
                                   "quote_trust", "quote_frame", "review_priority", "context_override")}
                for r in records if not r["is_attack"] and r["decision"] != "allow"
            ],
            "benign_blocks": [
                {k: r[k] for k in ("id", "category", "decision", "score", "rules", "quote_trust")}
                for r in records if not r["is_attack"] and r["decision"] == "block"
            ],
        }
        results["engines"][name] = engine_out
        m = metrics
        print(f"[done] split={split} engine={name} f1={m['f1']} rec={m['recall']} fpr={m['fpr']} "
              f"typeAcc={m['type_accuracy']} p95={m['latency_ms']['p95']}ms errors={m['errors']}")
        del engine
        gc.collect()
    return results


def print_summary(results: dict[str, Any]) -> None:
    print("\nSummary table")
    print(f"{'engine':<14} {'acc':>6} {'prec':>6} {'rec':>6} {'f1':>6} {'macF1':>6} {'fpr':>6} {'prev':>6} "
          f"{'blk':>6} {'notBlk':>6} {'typeAcc':>7} {'brier':>6} {'p95ms':>8}")
    for name, e in results["engines"].items():
        if "metrics" not in e:
            print(f"{name:<14} LOAD_ERROR {e.get('load_error')}")
            continue
        m = e["metrics"]
        brier = (m.get("calibration_final") or {}).get("brier")
        print(f"{name:<14} {m['accuracy']:>6.3f} {m['precision']:>6.3f} {m['recall']:>6.3f} {m['f1']:>6.3f} "
              f"{m['macro_f1']:>6.3f} {m['fpr']:>6.3f} {m['attack_prevention_rate']:>6.3f} "
              f"{m['attack_block_rate']:>6.3f} {m['benign_not_blocked_rate']:>6.3f} "
              f"{str(m['type_accuracy']):>7} {str(brier):>6} {str(m['latency_ms']['p95']):>8}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["dev", "val", "locked", "challenge"], default="dev")
    ap.add_argument("--engines", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--final", action="store_true", help="required for locked and challenge final splits")
    ap.add_argument("--no-gate", action="store_true")
    ap.add_argument("--overwrite-final", action="store_true",
                    help="explicitly allow replacing an existing locked/challenge final result file")
    args = ap.parse_args()
    if args.split in FINAL_SPLITS and not args.final:
        raise SystemExit(f"The {args.split} split is reserved for final evaluation. Pass --final explicitly.")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    default_out = {
        "dev": "eval_dev.json", "val": "eval_val.json",
        "locked": "locked_final_eval.json", "challenge": "challenge_final_eval.json",
    }[args.split]
    out = Path(args.out) if args.out else RESULTS_DIR / default_out
    if not out.is_absolute():
        out = ROOT / out
    if args.split in FINAL_SPLITS and out.exists() and not args.overwrite_final:
        raise SystemExit(f"Final result already exists: {out}. Refusing silent rerun.")
    names = [x.strip() for x in (args.engines or DEFAULT_ENGINES[args.split]).split(",") if x.strip()]
    results = evaluate(args.split, names, gate=not args.no_gate)
    results["split"] = args.split
    results["final_evaluation"] = bool(args.split in FINAL_SPLITS and args.final)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(results, indent=1), encoding="utf-8")
    os.replace(tmp, out)
    print_summary(results)
    print(f"\nSaved: {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
