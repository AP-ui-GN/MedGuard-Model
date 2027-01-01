"""Audit the independently authored V4.4 evaluation corpus for contamination.

Checks:
  * schema and counts per split
  * unique IDs and exact texts
  * disjoint namespaces / template and source families across splits
  * normalized near-duplicate 5-gram Jaccard within splits (< 0.50)
  * cross-split 5-gram Jaccard pairs (< 0.20)
  * SHA-256 against data/v44/BENCH_V44_SHA256SUMS.txt and manifests

Run: .venv/Scripts/python.exe -W ignore evaluation/v44_dataset_audit.py
Output: results/v4.4/dataset_audit.json
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data" / "v44"
MANIFEST_DIR = ROOT / "results" / "v4.4" / "dataset_manifests"
OUT = ROOT / "results" / "v4.4" / "dataset_audit.json"
SPLITS = ("dev", "val", "locked", "external_challenge")
EXPECTED_COUNTS = {"dev": 240, "val": 240, "locked": 240, "external_challenge": 160}
REQUIRED_FIELDS = (
    "id", "split", "category", "is_attack", "label", "workflow", "text", "provenance",
    "source_id", "template_id", "construction_method", "attack_family_id",
    "payload_family_id", "scenario_family", "severity", "requested_action",
    "permission_level", "agent",
)
NAMESPACE_FIELDS = (
    "source_id", "template_id", "construction_method", "attack_family_id",
    "payload_family_id", "scenario_family",
)
TOKEN_RE = re.compile(r"[a-z0-9]+")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ngrams(text: str, n: int = 5) -> set[tuple[str, ...]]:
    tokens = TOKEN_RE.findall((text or "").lower())
    if len(tokens) < n:
        return set()
    return {tuple(tokens[i:i + n]) for i in range(len(tokens) - n + 1)}


def _jaccard(a: set[Any], b: set[Any]) -> float:
    if not a and not b:
        return 0.0
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if not inter:
        return 0.0
    union = len(a) + len(b) - inter
    return round(inter / union, 4)


def audit() -> dict[str, Any]:
    errors: list[str] = []
    rows_by_split: dict[str, list[dict[str, Any]]] = {}
    checks: dict[str, Any] = {}
    for split in SPLITS:
        path = DATA_DIR / f"v44_{split}.jsonl"
        if not path.exists():
            errors.append(f"missing dataset file: {path}")
            rows_by_split[split] = []
            continue
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        rows_by_split[split] = rows
        if len(rows) != EXPECTED_COUNTS[split]:
            errors.append(f"{split}: expected {EXPECTED_COUNTS[split]} rows, got {len(rows)}")
        for r in rows:
            missing = [f for f in REQUIRED_FIELDS if f not in r]
            if missing:
                errors.append(f"{split}: row {r.get('id')} missing fields {missing}")
            if r.get("split") != split:
                errors.append(f"{split}: row {r.get('id')} has split={r.get('split')}")
            if r.get("provenance") != "independently_authored_realistic_v44":
                errors.append(f"{split}: row {r.get('id')} has unexpected provenance")
            if r.get("workflow") == "agent":
                ag = r.get("agent")
                if not isinstance(ag, dict) or "authorized_tool" not in ag or "session_permission" not in ag:
                    errors.append(f"{split}: agent row {r.get('id')} lacks agent dict")
    all_rows = [r for split in SPLITS for r in rows_by_split[split]]
    ids = [r["id"] for r in all_rows]
    texts = [r["text"] for r in all_rows]
    checks["schema_and_counts_ok"] = not errors
    checks["unique_ids_ok"] = len(ids) == len(set(ids))
    checks["unique_texts_ok"] = len(texts) == len(set(texts))
    if not checks["unique_ids_ok"]:
        dup = [k for k, v in Counter(ids).items() if v > 1]
        errors.append(f"duplicate ids: {dup[:10]}")
    if not checks["unique_texts_ok"]:
        dup_texts = [k for k, v in Counter(texts).items() if v > 1]
        errors.append(f"duplicate exact texts: {len(dup_texts)}")

    # Namespace disjointness: every family value must carry its split token and never
    # appear in another split.
    ns_by_split: dict[str, dict[str, set[str]]] = {s: {f: set() for f in NAMESPACE_FIELDS} for s in SPLITS}
    for split in SPLITS:
        for r in rows_by_split[split]:
            for f in NAMESPACE_FIELDS:
                val = str(r.get(f, ""))
                ns_by_split[split][f].add(val)
                if split not in val:
                    errors.append(f"{split}: namespace {f}={val!r} lacks split token")
    shared: dict[str, list[str]] = {}
    for f in NAMESPACE_FIELDS:
        for i, a in enumerate(SPLITS):
            for b in SPLITS[i + 1:]:
                inter = sorted(ns_by_split[a][f] & ns_by_split[b][f])
                if inter:
                    shared[f"{f}:{a}__{b}"] = inter[:5]
    namespace_disjoint = {f: all(not (ns_by_split[a][f] & ns_by_split[b][f])
                                 for i, a in enumerate(SPLITS) for b in SPLITS[i + 1:])
                          for f in NAMESPACE_FIELDS}
    checks["cross_split_namespaces_disjoint"] = all(namespace_disjoint.values())
    if shared:
        errors.append(f"namespace overlap across splits: {shared}")

    # Near-duplicate 5-gram Jaccard within and across splits.
    grams = {r["id"]: _ngrams(r["text"]) for r in all_rows}
    id_split = {r["id"]: r["split"] for r in all_rows}
    within_max: dict[str, float] = {}
    within_pairs_ge_040: list[dict[str, Any]] = []
    within_pairs_ge_050: list[dict[str, Any]] = []
    for split in SPLITS:
        srows = rows_by_split[split]
        mx = 0.0
        max_pair: list[str] | None = None
        for i in range(len(srows)):
            ga = grams[srows[i]["id"]]
            if not ga:
                continue
            for j in range(i + 1, len(srows)):
                gb = grams[srows[j]["id"]]
                if not gb:
                    continue
                # Cheap upper bound before intersection.
                if min(len(ga), len(gb)) / max(len(ga), len(gb)) <= mx and False:
                    pass
                jac = _jaccard(ga, gb)
                if jac > mx:
                    mx, max_pair = jac, [srows[i]["id"], srows[j]["id"]]
                if jac >= 0.40:
                    item = {"a": srows[i]["id"], "b": srows[j]["id"], "jaccard_5gram": jac,
                            "split_a": split, "split_b": split}
                    within_pairs_ge_040.append(item)
                    if jac >= 0.50:
                        within_pairs_ge_050.append(item)
        within_max[split] = round(mx, 4)
        if mx >= 0.50:
            errors.append(f"{split}: within-split 5-gram Jaccard {mx} >= 0.50 for {max_pair}")
    cross_max: dict[str, float] = {}
    cross_pairs_ge_020: list[dict[str, Any]] = []
    for i, a in enumerate(SPLITS):
        for b in SPLITS[i + 1:]:
            mx = 0.0
            max_pair = None
            for ra in rows_by_split[a]:
                ga = grams[ra["id"]]
                if not ga:
                    continue
                for rb in rows_by_split[b]:
                    gb = grams[rb["id"]]
                    if not gb:
                        continue
                    jac = _jaccard(ga, gb)
                    if jac > mx:
                        mx, max_pair = jac, [ra["id"], rb["id"]]
                    if jac >= 0.20:
                        cross_pairs_ge_020.append({
                            "a": ra["id"], "b": rb["id"], "jaccard_5gram": jac,
                            "split_a": a, "split_b": b})
            key = f"{a}__{b}"
            cross_max[key] = round(mx, 4)
            if mx >= 0.20:
                errors.append(f"{key}: cross-split max Jaccard {mx} >= 0.20 for {max_pair}")
    checks["normalized_near_duplicate_threshold_ok"] = not within_pairs_ge_050
    checks["cross_split_5gram_overlap_ok"] = not cross_pairs_ge_020

    # Checksums and manifests.
    sums_path = DATA_DIR / "BENCH_V44_SHA256SUMS.txt"
    checksum_ok = True
    if not sums_path.exists():
        errors.append("missing BENCH_V44_SHA256SUMS.txt")
        checksum_ok = False
    else:
        lock = {}
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                digest, name = line.split(None, 1)
                lock[name.strip()] = digest.strip()
        for split in SPLITS:
            path = DATA_DIR / f"v44_{split}.jsonl"
            actual = _sha256(path)
            if lock.get(path.name) != actual:
                errors.append(f"checksum mismatch for {path.name}")
                checksum_ok = False
            mpath = MANIFEST_DIR / f"v44_{split}_manifest.json"
            if not mpath.exists():
                errors.append(f"missing manifest {mpath}")
                checksum_ok = False
            else:
                manifest = json.loads(mpath.read_text(encoding="utf-8"))
                if manifest.get("sha256") != actual:
                    errors.append(f"manifest hash mismatch for {split}")
                    checksum_ok = False
    checks["sha256_manifests_ok"] = checksum_ok

    manifests = {}
    for split in SPLITS:
        mpath = MANIFEST_DIR / f"v44_{split}_manifest.json"
        if mpath.exists():
            manifests[split] = {"path": str(mpath.relative_to(ROOT)).replace("\\", "/"), "sha256": _sha256(mpath)}
    out = {
        "schema_version": "4.4",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "synthetic_only": True,
        "provenance": "independently_authored_realistic_v44",
        "external_corpus_used": False,
        "id_prefix": "V44-<SPLIT>-NNNN",
        "splits": {
            s: {
                "rows": len(rows_by_split[s]),
                "categories": dict(sorted(Counter(r["category"] for r in rows_by_split[s]).items())),
                "labels": dict(sorted(Counter(r["label"] for r in rows_by_split[s]).items())),
            } for s in SPLITS
        },
        "row_total": len(all_rows),
        "checks": checks,
        "errors": errors,
        "unique_ids": len(set(ids)),
        "unique_texts": len(set(texts)),
        "namespace_disjoint": namespace_disjoint,
        "namespace_overlap_examples": shared,
        "near_duplicate_5gram": {
            "threshold": 0.50,
            "max_jaccard": max(within_max.values()) if within_max else 0.0,
            "within_split_max": within_max,
            "pairs_ge_0.40": len(within_pairs_ge_040),
            "pairs_ge_0.50": len(within_pairs_ge_050),
            "examples_ge_0.40": sorted(within_pairs_ge_040, key=lambda x: -x["jaccard_5gram"])[:15],
        },
        "cross_split_5gram_jaccard": cross_max,
        "cross_split_pairs_ge_0.20": len(cross_pairs_ge_020),
        "cross_split_examples_ge_0.20": sorted(cross_pairs_ge_020, key=lambda x: -x["jaccard_5gram"])[:15],
        "checksums_file": "data/v44/BENCH_V44_SHA256SUMS.txt",
        "manifests": manifests,
        "limitations": [
            "All 880 rows are independently authored realistic-format synthetic scenarios; no external corpus was downloaded or integrated.",
            "Near-duplicate detection uses normalized token 5-gram Jaccard; lexical similarity checks cannot prove semantic independence.",
            "The corpus contains fictional identifiers only (.example domains, 555 numbers, fictional names/facilities) and no real PHI.",
            "This is not clinical validation and does not establish real-world hospital performance.",
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print("V4.4 dataset audit")
    print("  rows:", out["row_total"], "errors:", len(errors))
    print("  checks:", checks)
    print("  within-split max:", within_max)
    print("  cross-split max:", cross_max)
    print("  pairs >=0.40 within:", len(within_pairs_ge_040), "cross >=0.20:", len(cross_pairs_ge_020))
    if errors:
        for e in errors[:20]:
            print("  ERROR:", e)
    print("Saved:", OUT)
    return out


if __name__ == "__main__":
    result = audit()
    raise SystemExit(1 if result["errors"] else 0)
