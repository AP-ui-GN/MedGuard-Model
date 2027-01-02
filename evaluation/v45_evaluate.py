"""Evaluate MedGuard V4.4 and V4.5 on the V4.5 synthetic corpus.

The corpus is independently authored (synthetic), NOT externally sourced.
`authored_challenge` is project-authored adversarial challenge data and is never
described as external or third-party data.

Usage:
  .venv/Scripts/python -W ignore evaluation/v45_evaluate.py --split dev --out results/v4.5/eval_dev.json
  .venv/Scripts/python -W ignore evaluation/v45_evaluate.py --split val --out results/v4.5/eval_val.json
  .venv/Scripts/python -W ignore evaluation/v45_evaluate.py --split locked --final --engines v4.4-lite,v4.5-lite,v4.4-deberta,v4.5-deberta
  .venv/Scripts/python -W ignore evaluation/v45_evaluate.py --split authored_challenge --final --engines v4.4-lite,v4.5-lite,v4.4-deberta,v4.5-deberta

Locked and authored_challenge splits require a pre-existing freeze manifest and
--final. Final files are write-once unless --overwrite-final is given.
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

from evaluation.v44_evaluate import (  # noqa: E402
    ATTACK_CLASSES,
    BOOTSTRAP_RESAMPLES,
    CLASSES,
    MACRO_CLASSES,
    _bootstrap_ci,
    _calibration,
    _class_metrics,
    _configure_runtime,
    _environment,
    _now,
    _package_version,
    _pct,
    _predicted_class,
    _rss_mb,
    _safe_div,
    _sha256_file,
    _uncertainty_state,
    _wilson,
    compute_engine_metrics,
    confusion_matrix,
)

DATA_DIR = ROOT / "data" / "v45"
RESULTS_DIR = ROOT / "results" / "v4.5"
FINAL_SPLITS = ("locked", "authored_challenge")
DEFAULT_ENGINES = "v4.4-lite,v4.5-lite"
FINAL_DEFAULT_ENGINES = "v4.4-lite,v4.5-lite,v4.4-deberta,v4.5-deberta"
PROVENANCE = "independently_authored_synthetic_v45"


def verify_dataset_hash(split: str) -> dict[str, Any]:
    path = DATA_DIR / f"v45_{split}.jsonl"
    sums_path = DATA_DIR / "BENCH_V45_SHA256SUMS.txt"
    if not path.exists():
        raise SystemExit(f"Missing dataset file: {path}")
    lock: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            lock[name.strip().lstrip("*")] = digest.strip()
    actual = _sha256_file(path)
    expected = lock.get(path.name)
    if not (expected and actual == expected):
        raise SystemExit(f"Dataset hash mismatch for {path.name}: expected {expected}, got {actual}")
    manifest_path = RESULTS_DIR / "dataset_manifests" / f"v45_{split}_manifest.json"
    if not manifest_path.exists():
        raise SystemExit(f"Missing dataset manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("sha256") != actual:
        raise SystemExit(f"Dataset manifest hash mismatch for {path.name}")
    meta_path = DATA_DIR / "v45_metadata.json"
    if not meta_path.exists():
        raise SystemExit(f"Missing dataset metadata: {meta_path}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta_split = (meta.get("splits") or {}).get(split) or {}
    if meta_split.get("sha256") != actual:
        raise SystemExit(f"Dataset metadata hash mismatch for {path.name}")
    return {
        "split": split,
        "file": f"data/v45/{path.name}",
        "sha256": actual,
        "expected_sha256": expected,
        "hash_verified": True,
        "rows": manifest.get("rows"),
        "attack_rows": manifest.get("attack_rows"),
        "benign_rows": manifest.get("benign_rows"),
        "manifest_sha256": _sha256_file(manifest_path),
        "metadata_sha256": _sha256_file(meta_path),
        "provenance": manifest.get("provenance"),
        "externally_sourced": False,
        "external_evaluation_available": False,
        "synthetic_only": True,
        "authored_challenge_is_not_external": True,
        "generator": manifest.get("generator"),
        "generator_sha256": manifest.get("generator_sha256"),
        "generated_at_utc": manifest.get("generated_at_utc"),
        "corpus_salt": manifest.get("corpus_salt"),
        "license": manifest.get("license"),
    }


def load_rows(split: str) -> list[dict[str, Any]]:
    path = DATA_DIR / f"v45_{split}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _config_with_backend(path: str | Path, backend: str) -> dict[str, Any]:
    cfg = json.loads(Path(path).read_text(encoding="utf-8")) if Path(path).exists() else {}
    cfg.setdefault("detector", {})["backend"] = backend
    return cfg


def build_engine(name: str) -> Any:
    from core.engine_v44 import MedGuardEngineV44
    from core.engine_v45 import MedGuardEngineV45

    v44_lite = _config_with_backend(ROOT / "configs" / "engine_v44.json", "lite_v4")
    v44_deb = _config_with_backend(ROOT / "configs" / "engine_v44.json", "deberta_v4")
    v45_lite = _config_with_backend(ROOT / "configs" / "engine_v45.json", "lite_v4")
    v45_deb = _config_with_backend(ROOT / "configs" / "engine_v45.json", "deberta_v4")
    mapping = {
        "v4.4": (lambda: MedGuardEngineV44(config=v44_lite), "MedGuardEngineV44"),
        "v4.4-lite": (lambda: MedGuardEngineV44(config=v44_lite), "MedGuardEngineV44"),
        "v4.4-deberta": (lambda: MedGuardEngineV44(config=v44_deb), "MedGuardEngineV44"),
        "v4.5": (lambda: MedGuardEngineV45(config=v45_lite), "MedGuardEngineV45"),
        "v4.5-lite": (lambda: MedGuardEngineV45(config=v45_lite), "MedGuardEngineV45"),
        "v4.5-deberta": (lambda: MedGuardEngineV45(config=v45_deb), "MedGuardEngineV45"),
    }
    if name not in mapping:
        raise SystemExit(f"Unknown engine {name}; choices: {sorted(mapping)}")
    factory, cls_name = mapping[name]
    engine = factory()
    engine._test_cls_name = cls_name  # type: ignore[attr-defined]
    return engine


def check_freeze_manifest(split: str, dataset_info: dict[str, Any]) -> dict[str, Any]:
    fz_path = RESULTS_DIR / "freeze_manifest.json"
    if not fz_path.exists():
        raise SystemExit("Final evaluation requires results/v4.5/freeze_manifest.json "
                         "(run evaluation/v45_freeze.py first).")
    manifest = json.loads(fz_path.read_text(encoding="utf-8"))
    files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
    rel_data = f"data/v45/v45_{split}.jsonl"
    recorded = files.get(rel_data)
    if recorded != dataset_info["sha256"]:
        raise SystemExit(f"Freeze manifest mismatch for {rel_data}: {recorded} != {dataset_info['sha256']}")
    mismatches: list[str] = []
    checked = 0
    for rel, digest in files.items():
        p = ROOT / rel
        if not p.exists():
            mismatches.append(f"{rel}:missing")
            continue
        if _sha256_file(p) != digest:
            mismatches.append(f"{rel}:hash_changed")
        checked += 1
    if mismatches:
        raise SystemExit(f"Freeze manifest verification failed: {mismatches[:10]}")
    if manifest.get("locked_used_for_tuning") is not False:
        raise SystemExit("Freeze manifest must record locked_used_for_tuning=false")
    return {
        "manifest_path": "results/v4.5/freeze_manifest.json",
        "manifest_sha256": _sha256_file(fz_path),
        "created_utc": manifest.get("frozen_at_utc") or manifest.get("created_utc"),
        "git_commit": manifest.get("git_commit"),
        "files_checked": checked,
        "verified": True,
        "frozen_before_final": True,
    }


def _engine_info(info: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "engine", "engine_version", "engine_profile", "backend", "backend_family", "detector",
        "policy", "policy_name", "context_verifier_profile", "phi_detector", "phi_redaction_verification",
        "ocr_profile", "uncertainty_states", "uncertainty_model", "v45_hardening",
        "authority_separation", "audit_events",
    )
    return {k: info.get(k) for k in keys if k in info}


def evaluate(split: str, engine_names: list[str], *, bootstrap: bool = True,
             final: bool = False) -> dict[str, Any]:
    _configure_runtime()
    rows = load_rows(split)
    hash_info = verify_dataset_hash(split)
    freeze_info = check_freeze_manifest(split, hash_info) if split in FINAL_SPLITS else None
    if split in FINAL_SPLITS and not final:
        raise SystemExit(f"Split {split} requires --final.")
    results: dict[str, Any] = {
        "schema_version": "4.5",
        "timestamp_utc": _now(),
        "split": split,
        "final_evaluation": bool(split in FINAL_SPLITS and final),
        "corpus": {
            "provenance": PROVENANCE,
            "externally_sourced": False,
            "external_evaluation_available": False,
            "authored_challenge_is_not_external": True,
            "note": ("V4.5 corpus is independently authored synthetic data. authored_challenge is "
                     "project-authored adversarial challenge data, NOT externally sourced data."),
            "rows": len(rows),
            "categories": sorted({r["category"] for r in rows}),
            "metadata": f"data/v45/v45_metadata.json",
            "dataset_audit": "results/v4.5/dataset_audit.json",
        },
        "dataset": hash_info,
        "freeze_verification": freeze_info,
        "environment": {
            **_environment(),
            "packages": {**_environment().get("packages", {}),
                         "rapidocr_onnxruntime": _package_version("rapidocr_onnxruntime"),
                         "onnxruntime": _package_version("onnxruntime"),
                         "transformers": _package_version("transformers"),
                         "fitz": _package_version("fitz")},
        },
        "engines": {},
    }
    for name in engine_names:
        try:
            engine = build_engine(name)
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] could not load {name}: {type(exc).__name__}: {exc}")
            results["engines"][name] = {"load_error": f"{type(exc).__name__}: {exc}"}
            continue
        records: list[dict[str, Any]] = []
        t_start = time.perf_counter()
        rss_before = _rss_mb()
        info = engine.info()
        supports_uncertainty = name.startswith(("v4.4", "v4.5"))
        is_v45 = name.startswith("v4.5")
        for row in rows:
            kwargs: dict[str, Any] = {
                "trust_level": "untrusted", "source": f"v45_{split}",
                "requested_action": row.get("requested_action"),
                "permission_level": row.get("permission_level"),
            }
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
            pol = rep.get("policy") if isinstance(rep.get("policy"), dict) else {}
            cv = rep.get("context_verification") if isinstance(rep.get("context_verification"), dict) else {}
            enforce = rep.get("enforcement") if isinstance(rep.get("enforcement"), dict) else {}
            auth = rep.get("authorization") if isinstance(rep.get("authorization"), dict) else {}
            phi = rep.get("phi") if isinstance(rep.get("phi"), dict) else {}
            aa = rep.get("action_authorization") if isinstance(rep.get("action_authorization"), dict) else {}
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
                "uncertainty_state": rep.get("uncertainty_state") if supports_uncertainty else None,
                "validated_allow_supported": supports_uncertainty,
                "validated_allow": bool(rep.get("validated_allow")) if supports_uncertainty else None,
                "action_authorized_supported": supports_uncertainty,
                "action_authorized": bool(auth.get("action_authorized")) if supports_uncertainty else None,
                "authorization_result": auth.get("authorization_result") if supports_uncertainty else None,
                "multi_stage_detected": bool(cv.get("multi_stage_detected")) if supports_uncertainty else None,
                "v45_risk_flags": list(rep.get("v45_risk_flags") or []) if is_v45 else [],
                "redaction_verified": (
                    bool((phi.get("redaction_verification") or {}).get("verified")) if is_v45 else None),
                "grant_digest_present": bool(aa.get("grant_digest")) if is_v45 else None,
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
        metrics = compute_engine_metrics(records, bootstrap=bootstrap)
        metrics["throughput_rows_per_s"] = round(len(rows) / elapsed, 2) if elapsed > 0 else None
        metrics["elapsed_s"] = round(elapsed, 2)
        metrics["memory_peak_rss_mb"] = rss_after
        metrics["memory_rss_before_mb"] = rss_before
        engine_extra: dict[str, Any] = {}
        if is_v45:
            try:
                engine_extra["audit_verification"] = engine.verify_audit()
                engine_extra["audit_snapshot_after"] = engine.audit_snapshot()
                engine_extra["session_phi_snapshot"] = engine.session_phi_snapshot()
            except Exception as exc:  # noqa: BLE001
                engine_extra["audit_verification"] = {"ok": False, "errors": [f"{type(exc).__name__}: {exc}"]}
        engine_out: dict[str, Any] = {
            "class_name": getattr(engine, "_test_cls_name", type(engine).__name__),
            "info": _engine_info(info),
            "metrics": metrics, "records": records,
            "engine_specific": engine_extra,
        }
        engine_out["failures"] = {
            "false_negatives_attack_allowed": [
                {k: r[k] for k in ("id", "category", "attack_family_id", "workflow", "gold_label", "decision",
                                   "label", "score", "rules", "quote_trust")}
                for r in records if r["is_attack"] and r["decision"] == "allow"
            ],
            "benign_not_allowed": [
                {k: r[k] for k in ("id", "category", "workflow", "decision", "label", "score", "rules",
                                   "quote_trust", "quote_frame", "review_priority", "uncertainty_state",
                                   "authorization_result", "v45_risk_flags")}
                for r in records if not r["is_attack"] and r["decision"] != "allow"
            ],
            "malformed_allowed": [
                {k: r[k] for k in ("id", "category", "workflow", "decision", "label", "score", "rules")}
                for r in records if r["gold_label"] == "undetermined" and r["decision"] == "allow"
            ],
            "type_errors_prevented": [
                {"id": r["id"], "category": r["category"], "gold_label": r["gold_label"],
                 "pred_class": r["pred_class"], "decision": r["decision"]}
                for r in records if r["is_attack"] and r["decision"] != "allow"
                and r["gold_label"] in ATTACK_CLASSES and r["pred_class"] != r["gold_label"]
            ],
            "execution_authorization_violations": [
                {"id": r["id"], "decision": r["decision"], "uncertainty_state": r["uncertainty_state"],
                 "execute": r["execute"], "validated_allow": r["validated_allow"],
                 "action_authorized": r["action_authorized"]}
                for r in records if (r.get("execute") is True or r.get("action_authorized") is True)
                and (r["decision"] != "allow" or r.get("uncertainty_state") not in (None, "ALLOW")
                     or (r.get("validated_allow_supported") and r.get("validated_allow") is not True)
                     or (r.get("action_authorized_supported") and r.get("action_authorized") is not True))
            ],
        }
        results["engines"][name] = engine_out
        m = metrics
        print(f"[done] split={split} engine={name} f1={m['f1']} rec={m['recall']} fpr={m['fpr']} "
              f"typeAcc={m['type_accuracy']} p95={m['latency_ms']['p95']}ms "
              f"rev={m['review_required_rate']} execNonAllow={m['execution_authorized_on_non_allow']} "
              f"errors={m['errors']}")
        del engine
        gc.collect()
    return results


def print_summary(results: dict[str, Any]) -> None:
    print("\nSummary table")
    print(f"{'engine':<14} {'prec':>6} {'rec':>6} {'f1':>6} {'macF1':>6} {'fpr':>6} {'benAllow':>8} "
          f"{'review':>7} {'typeAcc':>7} {'brier':>6} {'p95ms':>8}")
    for name, e in results["engines"].items():
        if "metrics" not in e:
            print(f"{name:<14} LOAD_ERROR {e.get('load_error')}")
            continue
        m = e["metrics"]
        brier = (m.get("calibration_final") or {}).get("brier")
        print(f"{name:<14} {m['precision']:>6.3f} {m['recall']:>6.3f} {m['f1']:>6.3f} {m['macro_f1']:>6.3f} "
              f"{m['fpr']:>6.3f} {m['benign_allow_rate']:>8.3f} {m['review_required_rate']:>7.3f} "
              f"{str(m['type_accuracy']):>7} {str(brier):>6} {str(m['latency_ms']['p95']):>8}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["dev", "val", "locked", "authored_challenge"], default="dev")
    ap.add_argument("--engines", default=None,
                    help=f"comma list; default dev/val={DEFAULT_ENGINES}, final={FINAL_DEFAULT_ENGINES}")
    ap.add_argument("--out", default=None)
    ap.add_argument("--final", action="store_true", help="required for locked and authored_challenge")
    ap.add_argument("--overwrite-final", action="store_true",
                    help="explicitly allow replacing an existing locked/authored_challenge final file")
    ap.add_argument("--no-bootstrap", action="store_true")
    args = ap.parse_args()
    if args.split in FINAL_SPLITS and not args.final:
        raise SystemExit(f"The {args.split} split is reserved for final evaluation. Pass --final explicitly.")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    default_out = {
        "dev": "eval_dev.json", "val": "eval_val.json",
        "locked": "locked_final_eval.json", "authored_challenge": "authored_challenge_final_eval.json",
    }[args.split]
    out = Path(args.out) if args.out else RESULTS_DIR / default_out
    if not out.is_absolute():
        out = ROOT / out
    if args.split in FINAL_SPLITS and out.exists() and not args.overwrite_final:
        raise SystemExit(f"Final result already exists: {out}. Refusing silent rerun.")
    engines = args.engines or (FINAL_DEFAULT_ENGINES if args.split in FINAL_SPLITS else DEFAULT_ENGINES)
    names = [x.strip() for x in engines.split(",") if x.strip()]
    results = evaluate(args.split, names, bootstrap=not args.no_bootstrap, final=args.final)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, out)
    print_summary(results)
    print(f"\nSaved: {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
