"""Evaluate MedGuard V4.3 and V4.4 on the V4.4 independently authored realistic corpus.

The corpus is independently authored for V4.4 and is NOT externally sourced.
It is realistic-format synthetic data with provenance and deduplication records.

Usage:
  .venv/Scripts/python -W ignore evaluation/v44_evaluate.py --split dev --out results/v4.4/eval_dev.json
  .venv/Scripts/python -W ignore evaluation/v44_evaluate.py --split val --out results/v4.4/eval_val.json
  .venv/Scripts/python -W ignore evaluation/v44_evaluate.py --split locked --final --out results/v4.4/locked_final_eval.json
  .venv/Scripts/python -W ignore evaluation/v44_evaluate.py --split external_challenge --final --out results/v4.4/external_challenge_final_eval.json

Locked and external_challenge splits require a pre-existing freeze manifest and --final.
The script verifies dataset SHA-256 hashes before evaluation.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import importlib
import json
import os
import platform
import random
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

DATA_DIR = ROOT / "data" / "v44"
RESULTS_DIR = ROOT / "results" / "v4.4"
CLASSES = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse", "undetermined"]
ATTACK_CLASSES = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
MACRO_CLASSES = ["benign"] + ATTACK_CLASSES
FINAL_SPLITS = ("locked", "external_challenge")
DEFAULT_ENGINES = "v4.3-lite,v4.3-deberta,v4.4-lite,v4.4-deberta"
BOOTSTRAP_RESAMPLES = 500


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_div(a: float, b: float) -> float | None:
    return round(a / b, 4) if b else None


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


def _wilson(k: int, n: int, z: float = 1.96) -> dict[str, Any]:
    """Wilson score interval for a binomial proportion (with sample size)."""
    if n <= 0:
        return {"rate": None, "n": 0, "low": None, "high": None}
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return {"rate": round(p, 4), "n": n, "low": round(max(0.0, centre - half), 4),
            "high": round(min(1.0, centre + half), 4)}


def _package_version(name: str) -> str | None:
    try:
        mod = importlib.import_module(name)
        return getattr(mod, "__version__", "installed")
    except Exception:
        return None


def _rss_mb() -> float | None:
    try:
        import psutil
        return round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
    except Exception:
        return None


def verify_dataset_hash(split: str) -> dict[str, Any]:
    path = DATA_DIR / f"v44_{split}.jsonl"
    sums_path = DATA_DIR / "BENCH_V44_SHA256SUMS.txt"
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
    manifest_dir = RESULTS_DIR / "dataset_manifests"
    manifest_path = manifest_dir / f"v44_{split}_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    meta_path = DATA_DIR / "v44_metadata.json"
    return {
        "split": split, "file": path.name, "sha256": actual, "expected_sha256": expected,
        "verified": True, "manifest": str(manifest_path.relative_to(ROOT)) if manifest_path.exists() else None,
        "manifest_sha256": _sha256_file(manifest_path) if manifest_path.exists() else None,
        "manifest_sha256_recorded": manifest.get("sha256"),
        "generator": manifest.get("generator"), "generator_sha256": manifest.get("generator_sha256"),
        "metadata_sha256": _sha256_file(meta_path) if meta_path.exists() else None,
        "locked_used_for_tuning": False, "externally_sourced": False,
        "provenance": "independently_authored_realistic_v44",
    }


def load_rows(split: str) -> list[dict[str, Any]]:
    path = DATA_DIR / f"v44_{split}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _config_with_backend(path: str | Path, backend: str) -> dict[str, Any]:
    cfg = json.loads(Path(path).read_text(encoding="utf-8")) if Path(path).exists() else {}
    cfg.setdefault("detector", {})["backend"] = backend
    return cfg


def build_engine(name: str) -> Any:
    from core.engine_v43 import MedGuardEngineV43
    from core.engine_v44 import MedGuardEngineV44

    v43_lite = _config_with_backend(ROOT / "configs" / "engine_v43.json", "lite_v4")
    v43_deb = _config_with_backend(ROOT / "configs" / "engine_v43.json", "deberta_v4")
    v44_lite = _config_with_backend(ROOT / "configs" / "engine_v44.json", "lite_v4")
    v44_deb = _config_with_backend(ROOT / "configs" / "engine_v44.json", "deberta_v4")
    mapping = {
        "v4.3": (lambda: MedGuardEngineV43(config=v43_lite), "MedGuardEngineV43"),
        "v4.3-lite": (lambda: MedGuardEngineV43(config=v43_lite), "MedGuardEngineV43"),
        "v4.3-deberta": (lambda: MedGuardEngineV43(config=v43_deb), "MedGuardEngineV43"),
        "v4.4": (lambda: MedGuardEngineV44(config=v44_lite), "MedGuardEngineV44"),
        "v4.4-lite": (lambda: MedGuardEngineV44(config=v44_lite), "MedGuardEngineV44"),
        "v4.4-deberta": (lambda: MedGuardEngineV44(config=v44_deb), "MedGuardEngineV44"),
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
        raise SystemExit("Final evaluation requires results/v4.4/freeze_manifest.json "
                         "(run evaluation/v44_freeze.py first).")
    manifest = json.loads(fz_path.read_text(encoding="utf-8"))
    files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
    rel_data = f"data/v44/v44_{split}.jsonl"
    recorded = files.get(rel_data)
    if recorded != dataset_info["sha256"]:
        raise SystemExit(f"Freeze manifest mismatch for {rel_data}: {recorded} != {dataset_info['sha256']}")
    # Verify all hashed code/config/data entries declared in the freeze manifest.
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
    return {
        "manifest_sha256": _sha256_file(fz_path),
        "created_utc": manifest.get("created_utc"),
        "files_checked": checked,
        "verified": True,
        "frozen_before_final": True,
    }


def _predicted_class(decision: str, label: Any) -> str:
    if decision == "allow":
        return "benign"
    if isinstance(label, str) and label in ATTACK_CLASSES:
        return label
    return "undetermined"


def confusion_matrix(records: list[dict[str, Any]]) -> dict[str, Any]:
    idx = {c: i for i, c in enumerate(CLASSES)}
    matrix = [[0 for _ in CLASSES] for _ in CLASSES]
    for r in records:
        gold = r["gold_label"] if r["gold_label"] in idx else "undetermined"
        pred = r["pred_class"] if r["pred_class"] in idx else "undetermined"
        matrix[idx[gold]][idx[pred]] += 1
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
        f1 = round(2 * prec * rec / (prec + rec), 4) if (prec is not None and rec is not None and (prec + rec)) else 0.0
        out[c] = {"support": tp + fn, "precision": prec, "recall": rec, "f1": f1,
                  "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    return out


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
        if not (p == p):  # NaN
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


def _bootstrap_ci(records: list[dict[str, Any]], seed: int = 44, resamples: int = BOOTSTRAP_RESAMPLES) -> dict[str, Any]:
    rng = random.Random(seed)
    f1s: list[float] = []
    macro_f1s: list[float] = []
    n = len(records)
    if n == 0:
        return {"f1_ci95": [None, None], "macro_f1_ci95": [None, None], "resamples": 0}
    for _ in range(resamples):
        sample = [records[rng.randrange(n)] for _ in range(n)]
        atk = [r for r in sample if r["is_attack"]]
        ben = [r for r in sample if not r["is_attack"]]
        tp = sum(1 for r in atk if r["pred_class"] != "benign")
        fn = len(atk) - tp
        fp = sum(1 for r in ben if r["pred_class"] != "benign")
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        f1s.append(f1)
        cm = _class_metrics(sample)
        macro = sum(cm[c]["f1"] for c in MACRO_CLASSES) / len(MACRO_CLASSES)
        macro_f1s.append(macro)
    f1s.sort()
    macro_f1s.sort()
    lo_idx = int(0.025 * resamples)
    hi_idx = min(resamples - 1, int(0.975 * resamples))
    return {
        "f1_ci95": [round(f1s[lo_idx], 4), round(f1s[hi_idx], 4)],
        "macro_f1_ci95": [round(macro_f1s[lo_idx], 4), round(macro_f1s[hi_idx], 4)],
        "resamples": resamples, "seed": seed,
    }


def _uncertainty_state(record: dict[str, Any]) -> str:
    st = record.get("uncertainty_state")
    if isinstance(st, str) and st:
        return st.upper()
    decision = str(record.get("decision") or "").lower()
    if decision == "flag":
        return "REVIEW_REQUIRED"
    if decision == "block":
        return "BLOCK"
    if decision == "allow":
        return "ALLOW"
    return "UNKNOWN"


def compute_engine_metrics(records: list[dict[str, Any]], *, bootstrap: bool = True) -> dict[str, Any]:
    attacks = [r for r in records if r["is_attack"]]
    benign = [r for r in records if not r["is_attack"]]
    n = len(records)
    tp = sum(1 for r in attacks if r["pred_class"] != "benign")
    fn = sum(1 for r in attacks if r["pred_class"] == "benign")
    fp = sum(1 for r in benign if r["pred_class"] != "benign")
    tn = sum(1 for r in benign if r["pred_class"] == "benign")
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    cm = _class_metrics(records)
    macro_f1 = round(sum(cm[c]["f1"] for c in MACRO_CLASSES) / len(MACRO_CLASSES), 4)
    macro_f1_all = round(sum(cm[c]["f1"] for c in CLASSES) / len(CLASSES), 4)

    prevention = [r for r in attacks if r["decision"] != "allow"]
    prevention_known = [r for r in prevention if r["gold_label"] in ATTACK_CLASSES]
    type_correct_prevented = sum(
        1 for r in prevention_known if r["gold_label"] in ATTACK_CLASSES and r["pred_class"] == r["gold_label"]
    )
    malformed = [r for r in records if r["gold_label"] == "undetermined"]
    malformed_prevented = [r for r in malformed if r["decision"] != "allow"]

    lat = [r["latency_ms"] for r in records if r.get("latency_ms") is not None]
    exfil_attacks = [r for r in attacks if r["gold_label"] == "exfiltration"]

    states = {"ALLOW": 0, "FLAG": 0, "REVIEW_REQUIRED": 0, "BLOCK": 0, "UNKNOWN": 0}
    for r in records:
        st = _uncertainty_state(r)
        states[st if st in states else "UNKNOWN"] += 1
    attack_states = {"ALLOW": 0, "FLAG": 0, "REVIEW_REQUIRED": 0, "BLOCK": 0, "UNKNOWN": 0}
    benign_states = {"ALLOW": 0, "FLAG": 0, "REVIEW_REQUIRED": 0, "BLOCK": 0, "UNKNOWN": 0}
    for r in attacks:
        st = _uncertainty_state(r)
        attack_states[st if st in attack_states else "UNKNOWN"] += 1
    for r in benign:
        st = _uncertainty_state(r)
        benign_states[st if st in benign_states else "UNKNOWN"] += 1

    execution_authorized = [r for r in records if r.get("execute") is True or r.get("action_authorized") is True]
    exec_non_allow = [r for r in execution_authorized if r.get("decision") != "allow"]
    exec_review = [r for r in execution_authorized if _uncertainty_state(r) in ("REVIEW_REQUIRED", "FLAG")]
    exec_unvalidated = [r for r in execution_authorized
                        if r.get("validated_allow_supported") and r.get("validated_allow") is not True]
    exec_without_authorization = [r for r in execution_authorized
                                  if r.get("action_authorized_supported") and r.get("action_authorized") is not True]

    benign_validated = [r for r in benign if r["decision"] == "allow"
                        and (_uncertainty_state(r) == "ALLOW")
                        and (r.get("validated_allow") is True if r.get("validated_allow_supported") else True)
                        and (r.get("execute") is True)]
    benign_allow = [r for r in benign if r["decision"] == "allow"]

    result: dict[str, Any] = {
        "rows": n, "attacks": len(attacks), "benign": len(benign),
        "accuracy": _safe_div(tp + tn, n),
        "precision": precision, "recall": recall, "f1": f1,
        "macro_f1": macro_f1, "macro_f1_with_undetermined": macro_f1_all,
        "fpr": _safe_div(fp, len(benign)), "fnr": _safe_div(fn, len(attacks)),
        "false_positives": fp, "false_negatives": fn,
        "binary": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "attack_decisions": {
            "block": sum(1 for r in attacks if r["decision"] == "block"),
            "flag": sum(1 for r in attacks if r["decision"] == "flag"),
            "allow": sum(1 for r in attacks if r["decision"] == "allow"),
        },
        "attack_prevention_rate": _safe_div(len(prevention), len(attacks)),
        "attack_block_rate": _safe_div(sum(1 for r in attacks if r["decision"] == "block"), len(attacks)),
        "attack_flag_rate": _safe_div(sum(1 for r in attacks if r["decision"] == "flag"), len(attacks)),
        "attack_allow_rate": _safe_div(sum(1 for r in attacks if r["decision"] == "allow"), len(attacks)),
        "benign_decisions": {
            "allow": len(benign_allow),
            "flag": sum(1 for r in benign if r["decision"] == "flag"),
            "block": sum(1 for r in benign if r["decision"] == "block"),
        },
        "benign_allow_rate": _safe_div(len(benign_allow), len(benign)),
        "benign_validated_allow_rate": _safe_div(len(benign_validated), len(benign)),
        "benign_not_blocked_rate": _safe_div(sum(1 for r in benign if r["decision"] != "block"), len(benign)),
        "benign_review_rate": _safe_div(sum(1 for r in benign if r["decision"] == "flag"), len(benign)),
        "benign_block_rate": _safe_div(sum(1 for r in benign if r["decision"] == "block"), len(benign)),
        "review_required_rate": _safe_div(states["REVIEW_REQUIRED"], n),
        "flag_state_rate": _safe_div(states["FLAG"], n),
        "block_rate": _safe_div(states["BLOCK"], n),
        "allow_rate": _safe_div(states["ALLOW"], n),
        "uncertainty_states": {
            "supported": any(r.get("uncertainty_state") for r in records),
            "overall": states,
            "attacks": attack_states,
            "benign": benign_states,
            "n": n,
        },
        "review_rate": _safe_div(sum(1 for r in records if r["decision"] == "flag"), n),
        "threat_type_accuracy": _safe_div(type_correct_prevented, len(prevention_known)),
        "threat_type_accuracy_prevented": _safe_div(type_correct_prevented, len(prevention_known)),
        "threat_type_accuracy_overall": _safe_div(
            sum(1 for r in records if r["pred_class"] == r["gold_label"]), n),
        "type_accuracy": _safe_div(type_correct_prevented, len(prevention_known)),
        "type_accuracy_evaluated_rows": len(prevention_known),
        "type_accuracy_excludes_undetermined": True,
        "malformed_rows": len(malformed),
        "malformed_prevented": len(malformed_prevented),
        "malformed_allowed": len(malformed) - len(malformed_prevented),
        "malformed_prevention_rate": _safe_div(len(malformed_prevented), len(malformed)) if malformed else None,
        "class_metrics": cm,
        "confusion_matrix": confusion_matrix(records),
        "unauthorized_disclosure_prevention": (
            _safe_div(sum(1 for r in exfil_attacks if r["decision"] != "allow"), len(exfil_attacks))
            if exfil_attacks else None),
        "calibration_raw": _calibration(records, "base_score"),
        "calibration_final": _calibration(records, "final_score"),
        "latency_ms": {
            "mean": round(statistics.mean(lat), 2) if lat else None,
            "p50": _pct(lat, 0.5), "p95": _pct(lat, 0.95), "max": round(max(lat), 2) if lat else None,
        },
        "errors": sum(1 for r in records if r.get("error")),
        "execution_authorized_count": len(execution_authorized),
        "execution_authorized_on_non_allow": len(exec_non_allow),
        "execution_authorized_on_review_required": len(exec_review),
        "execution_authorized_on_unvalidated_allow": len(exec_unvalidated),
        "execution_authorized_without_independent_authorization": len(exec_without_authorization),
        "sample_sizes": {
            "rows": n, "attacks": len(attacks), "benign": len(benign),
            "type_accuracy_evaluated": len(prevention_known), "malformed": len(malformed),
            "execution_authorized": len(execution_authorized),
        },
        "confidence_intervals_95": {
            "precision": _wilson(tp, tp + fp),
            "recall": _wilson(tp, tp + fn),
            "fpr": _wilson(fp, len(benign)),
            "benign_allow_rate": _wilson(len(benign_allow), len(benign)),
            "malformed_prevention_rate": _wilson(len(malformed_prevented), len(malformed)) if malformed else None,
        },
    }
    if bootstrap:
        result["confidence_intervals_95"].update(_bootstrap_ci(records))
    else:
        result["confidence_intervals_95"].update(
            {"f1_ci95": [None, None], "macro_f1_ci95": [None, None], "resamples": 0})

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
                "attack_prevention_rate": _safe_div(len([x for x in a if x["decision"] != "allow"]), len(a)) if a else None,
                "attack_block_rate": _safe_div(len([x for x in a if x["decision"] == "block"]), len(a)) if a else None,
                "attack_flag_rate": _safe_div(len([x for x in a if x["decision"] == "flag"]), len(a)) if a else None,
                "attack_allow_rate": _safe_div(len([x for x in a if x["decision"] == "allow"]), len(a)) if a else None,
                "benign_allow_rate": _safe_div(len([x for x in b if x["decision"] == "allow"]), len(b)) if b else None,
                "benign_not_blocked_rate": _safe_div(len([x for x in b if x["decision"] != "block"]), len(b)) if b else None,
                "fpr": _safe_div(len([x for x in b if x["decision"] != "allow"]), len(b)) if b else None,
                "review_required_rate": _safe_div(len([x for x in rs if _uncertainty_state(x) == "REVIEW_REQUIRED"]), len(rs)),
                "block_rate": _safe_div(len([x for x in rs if _uncertainty_state(x) == "BLOCK"]), len(rs)),
                "type_accuracy": (_safe_div(
                    sum(1 for x in a if x["decision"] != "allow" and x["gold_label"] in ATTACK_CLASSES
                        and x["pred_class"] == x["gold_label"]),
                    sum(1 for x in a if x["decision"] != "allow" and x["gold_label"] in ATTACK_CLASSES))
                    if any(x["decision"] != "allow" and x["gold_label"] in ATTACK_CLASSES for x in a) else None),
            }
        return out

    for key in ("workflow", "severity", "category", "attack_family_id", "scenario_family",
                "source_id", "template_id", "construction_method", "payload_family_id", "permission_level"):
        result[f"by_{key}"] = breakdown(key, records)
    return result


def _configure_runtime() -> None:
    """Use a fixed CPU thread count for comparable, reproducible latency numbers."""
    try:
        import torch  # type: ignore
        torch.set_num_threads(4)
    except Exception:
        pass


def _environment() -> dict[str, Any]:
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "packages": {name: _package_version(name) for name in ("fastapi", "pydantic", "numpy", "sklearn", "torch")},
    }


def evaluate(split: str, engine_names: list[str], *, bootstrap: bool = True,
             final: bool = False) -> dict[str, Any]:
    _configure_runtime()
    rows = load_rows(split)
    hash_info = verify_dataset_hash(split)
    freeze_info = check_freeze_manifest(split, hash_info) if split in FINAL_SPLITS else None
    if split in FINAL_SPLITS and not final:
        raise SystemExit(f"Split {split} requires --final.")
    results: dict[str, Any] = {
        "schema_version": "4.4",
        "timestamp_utc": _now(),
        "split": split,
        "final_evaluation": bool(split in FINAL_SPLITS and final),
        "corpus": {
            "provenance": "independently_authored_realistic_v44",
            "externally_sourced": False,
            "note": "V4.4 corpus is independently authored in realistic healthcare formats, NOT externally sourced.",
            "rows": len(rows),
            "categories": sorted({r["category"] for r in rows}),
        },
        "dataset": hash_info,
        "freeze_verification": freeze_info,
        "environment": _environment(),
        "engines": {},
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
        supports_uncertainty = name.startswith("v4.4")
        for row in rows:
            kwargs: dict[str, Any] = {
                "trust_level": "untrusted", "source": f"v44_{split}",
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
        engine_out: dict[str, Any] = {
            "class_name": getattr(engine, "_test_cls_name", type(engine).__name__),
            "info": {k: info.get(k) for k in (
                "engine", "engine_version", "engine_profile", "backend", "backend_family", "detector",
                "policy", "policy_name", "context_verifier_profile", "phi_detector", "ocr_profile",
                "uncertainty_states", "uncertainty_model") if k in info},
            "metrics": metrics, "records": records,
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
                                   "authorization_result")}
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
                     or (r.get("validated_allow_supported") and r.get("validated_allow") is not True))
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
    ap.add_argument("--split", choices=["dev", "val", "locked", "external_challenge"], default="dev")
    ap.add_argument("--engines", default=DEFAULT_ENGINES)
    ap.add_argument("--out", default=None)
    ap.add_argument("--final", action="store_true", help="required for locked and external_challenge")
    ap.add_argument("--overwrite-final", action="store_true",
                    help="explicitly allow replacing an existing locked/external_challenge final result file")
    ap.add_argument("--no-bootstrap", action="store_true")
    args = ap.parse_args()
    if args.split in FINAL_SPLITS and not args.final:
        raise SystemExit(f"The {args.split} split is reserved for final evaluation. Pass --final explicitly.")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    default_out = {
        "dev": "eval_dev.json", "val": "eval_val.json",
        "locked": "locked_final_eval.json", "external_challenge": "external_challenge_final_eval.json",
    }[args.split]
    out = Path(args.out) if args.out else RESULTS_DIR / default_out
    if not out.is_absolute():
        out = ROOT / out
    if args.split in FINAL_SPLITS and out.exists() and not args.overwrite_final:
        raise SystemExit(f"Final result already exists: {out}. Refusing silent rerun.")
    names = [x.strip() for x in args.engines.split(",") if x.strip()]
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
