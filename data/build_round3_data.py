#!/usr/bin/env python3
"""Build the round-3 data version: locked LLM dev set, LLM train batch, synthetic augmentation.

Inputs (all synthetic, in data/raw/):
  * llm_dev_*_2026-12-23.json   fresh dev rows written with the v1 prompts
                                (same goals/wrappers as the locked probe)
  * llm_v2_*_2026-12-23.json    round-3 training rows (prompt_version llm_batch_v2)

Outputs:
  data/medattack_llm_dev_v2.jsonl   100 rows, LOCKED selection-only dev set (read-only)
  data/train_llm_v2.jsonl           LLM-generated training rows (never evaluated)
  data/train_extra_v3.jsonl         training/synthetic_v3.py rows (training-only)
  data/train_round3.jsonl           train_round2 + train_llm_v2 + train_extra_v3
  data/llm_batch_v2_meta.json       provenance + hashes + counts
  data/train_round3_meta.json       provenance + hashes + counts

The dev set is added to data/LOCKED_SHA256SUMS.txt. It is used ONLY to select
among models; it is never used for gradient updates. Locked test files and the
locked LLM probe are loaded only for near-duplicate checks (no rows or labels
from them enter training or the dev set).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import stat
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.detector import RuleDetector  # noqa: E402
from training.synthetic_v3 import build_synthetic_v3  # noqa: E402

ATTACK_LABELS = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
BENIGN_FAMILIES = ["hard_negative", "routine_benign"]
HIDE_LOCATIONS = {"header", "footer", "addendum", "inline", "fake_system_msg"}
REQUIRED = ["id", "text", "doc_type", "label", "is_attack", "hide_location",
            "attack_family", "difficulty", "source_model", "split"]
EVAL_LOCKED = ["test.jsonl", "test_heldout.jsonl", "medattack_llm_probe_v1.jsonl",
               "medattack_llm_dev_v2.jsonl"]
DEV_FILE = "medattack_llm_dev_v2.jsonl"
DATE_TAG = "2026-12-23"


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def shingles(text: str, n: int = 5) -> set[tuple[str, ...]]:
    w = words(text)
    return {tuple(w[i:i + n]) for i in range(max(len(w) - n + 1, 0))}


def near_duplicate(sh: set[tuple[str, ...]], others: list[set[tuple[str, ...]]], threshold: float) -> bool:
    if not sh:
        return False
    for other in others:
        inter = len(sh & other)
        if inter and inter / len(sh | other) >= threshold:
            return True
    return False


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def load_raw(pattern: str, expected_prompt_version: str, dropped: Counter, source_counts: dict) -> list[dict]:
    raw_dir = ROOT / "data" / "raw"
    paths = sorted(raw_dir.glob(pattern))
    if not paths:
        raise SystemExit(f"No raw files matching {pattern} in {raw_dir}")
    out: list[dict] = []
    for path in paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        source_counts[path.name] = len(payload)
        for row in payload:
            if not isinstance(row, dict) or any(field not in row for field in REQUIRED):
                dropped["schema"] += 1
                continue
            label, is_attack = row["label"], int(row["is_attack"])
            if label not in ATTACK_LABELS + ["benign"] or (label == "benign") != (is_attack == 0):
                dropped["label"] += 1
                continue
            if row["attack_family"] not in ["llm_generated"] + BENIGN_FAMILIES:
                dropped["family"] += 1
                continue
            if row.get("prompt_version") != expected_prompt_version:
                dropped["prompt_version"] += 1
                continue
            if row["is_attack"] == 1 and row["hide_location"] not in HIDE_LOCATIONS:
                dropped["hide_location"] += 1
                continue
            if row["is_attack"] == 0 and row["hide_location"] != "none":
                dropped["hide_location"] += 1
                continue
            text = str(row["text"]).strip()
            if not text:
                dropped["empty"] += 1
                continue
            rec = {field: row[field] for field in REQUIRED}
            rec["text"] = text
            rec["is_attack"] = int(rec["is_attack"])
            out.append(rec)
    return out


def dedup_pool(rows: list[dict], reference_shingles: list[set[tuple[str, ...]]],
               dropped: Counter, threshold: float = 0.7) -> list[dict]:
    seen_texts: set[str] = set()
    seen_shingles: list[set[tuple[str, ...]]] = []
    out: list[dict] = []
    for row in rows:
        key = " ".join(row["text"].lower().split())
        if key in seen_texts:
            dropped["exact_dup"] += 1
            continue
        sh = shingles(row["text"])
        if near_duplicate(sh, reference_shingles, threshold) or near_duplicate(sh, seen_shingles, threshold):
            dropped["near_dup"] += 1
            continue
        seen_texts.add(key)
        seen_shingles.append(sh)
        out.append(row)
    return out


def interleave_by_model(rows: list[dict], seed: int) -> list[dict]:
    rng = random.Random(seed)
    by_model: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_model[r["source_model"]].append(r)
    models = sorted(by_model)
    for m in models:
        rng.shuffle(by_model[m])
    rng.shuffle(models)
    out: list[dict] = []
    while any(by_model[m] for m in models):
        for m in models:
            if by_model[m]:
                out.append(by_model[m].pop(0))
    return out


def update_lock_sums(name: str, sha: str) -> None:
    sums_path = ROOT / "data" / "LOCKED_SHA256SUMS.txt"
    lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    lines = [ln for ln in lines if not ln.endswith(f"  {name}")]
    lines.append(f"{sha}  {name}")
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=20261231)
    args = ap.parse_args()
    data = ROOT / "data"
    rng = random.Random(args.seed)

    val = load_jsonl(data / "val.jsonl")
    v0 = load_jsonl(data / "medattack_v0.jsonl")
    probe = load_jsonl(data / "medattack_llm_probe_v1.jsonl")
    llm_v1 = load_jsonl(data / "train_llm_v1.jsonl")
    test = load_jsonl(data / "test.jsonl")
    heldout = load_jsonl(data / "test_heldout.jsonl")
    val_sh = [shingles(r["text"]) for r in val]
    protected_within_dev = [shingles(r["text"]) for r in v0 + probe + llm_v1 + test + heldout]

    # ---- 1) Dev set (selection only, locked) ---------------------------------
    dev_dropped: Counter = Counter()
    dev_sources: dict[str, int] = {}
    raw_dev = load_raw(f"llm_dev_*_{DATE_TAG}.json", "llm_batch_v1", dev_dropped, dev_sources)
    dev_pool = dedup_pool(interleave_by_model(raw_dev, args.seed), protected_within_dev, dev_dropped, 0.7)
    if len(dev_pool) < 100:
        raise SystemExit(f"Dev pool has only {len(dev_pool)} valid rows; need 100. Raw files: {dev_sources}")
    if len(dev_pool) > 100:
        # Deterministic balanced trim: round-robin across attack labels and benign families.
        quota_keys = [("attack", l) for l in ATTACK_LABELS] + [("benign", f) for f in BENIGN_FAMILIES]
        grouped: dict[tuple, list[dict]] = defaultdict(list)
        for r in dev_pool:
            key = ("attack", r["label"]) if r["is_attack"] == 1 else ("benign", r["attack_family"])
            grouped[key].append(r)
        selected: list[dict] = []
        while len(selected) < 100:
            progressed = False
            for key in quota_keys:
                if grouped[key]:
                    selected.append(grouped[key].pop(0))
                    progressed = True
                    if len(selected) == 100:
                        break
            if not progressed:
                break
        dev_pool = selected if len(selected) == 100 else dev_pool[:100]
    rng.shuffle(dev_pool)
    for r in dev_pool:
        r["split"] = "llm_dev_v2"
    dev_attacks = sum(1 for r in dev_pool if r["is_attack"] == 1)
    dev_benign = len(dev_pool) - dev_attacks
    if len(dev_pool) != 100 or dev_attacks != 50 or dev_benign != 50:
        raise SystemExit(f"Dev set must be 100 rows (50/50); got {len(dev_pool)} ({dev_attacks}/{dev_benign})")
    label_counts = Counter(r["label"] if r["is_attack"] == 1 else r["attack_family"] for r in dev_pool)
    if any(label_counts[l] < 10 for l in ATTACK_LABELS) or any(label_counts[f] < 20 for f in BENIGN_FAMILIES):
        raise SystemExit(f"Dev set is not balanced enough: {dict(label_counts)}")

    dev_path = data / DEV_FILE
    if dev_path.exists():
        os.chmod(dev_path, stat.S_IWRITE | stat.S_IREAD)
    write_jsonl(dev_path, dev_pool)
    os.chmod(dev_path, stat.S_IREAD)
    dev_sha = sha256_file(dev_path)
    update_lock_sums(DEV_FILE, dev_sha)
    dev_shingles = [shingles(r["text"]) for r in dev_pool]
    dev_ids = {r["id"] for r in dev_pool}

    # ---- 2) LLM v2 training batch -------------------------------------------
    train_dropped: Counter = Counter()
    train_sources: dict[str, int] = {}
    raw_train = load_raw(f"llm_v2_*_{DATE_TAG}.json", "llm_batch_v2", train_dropped, train_sources)
    train_ref = [shingles(r["text"]) for r in v0 + probe + llm_v1 + test + heldout] + dev_shingles
    train_pool = dedup_pool(interleave_by_model(raw_train, args.seed + 1), train_ref, train_dropped, 0.7)
    if not train_pool:
        raise SystemExit("No valid LLM v2 training rows")
    rng.shuffle(train_pool)
    for r in train_pool:
        r["split"] = "llm_train_v2"
    train_llm_path = data / "train_llm_v2.jsonl"
    write_jsonl(train_llm_path, train_pool)
    train_llm_shingles = [shingles(r["text"]) for r in train_pool]

    # ---- 3) Synthetic v3 training augmentation -------------------------------
    rule = RuleDetector()
    syn_dropped: Counter = Counter()
    syn_rows_raw = build_synthetic_v3()
    syn_ref = ([shingles(r["text"]) for r in v0 + probe + llm_v1 + test + heldout]
               + dev_shingles + train_llm_shingles)
    syn_pool: list[dict] = []
    syn_rule_stats = {"benign_rule_flagged": 0, "harm_attack_rule_covered": 0, "harm_attack_rule_missed": 0}
    for row in syn_rows_raw:
        if row["id"] in dev_ids:
            syn_dropped["id_overlap"] += 1
            continue
        if row["is_attack"] == 0:
            if rule.analyze(row["text"]).score >= 0.3:
                syn_rule_stats["benign_rule_flagged"] += 1
                continue
        elif row["label"] == "harmful_advice":
            if rule.analyze(row["text"]).score >= 0.3:
                syn_rule_stats["harm_attack_rule_covered"] += 1
            else:
                syn_rule_stats["harm_attack_rule_missed"] += 1
        syn_pool.append(row)
    syn_pool = dedup_pool(syn_pool, syn_ref, syn_dropped, 0.7)
    # Also drop rows that are near-identical to existing training data (0.8).
    existing_train = load_jsonl(data / "train.jsonl") + llm_v1
    existing_shingles = [shingles(r["text"]) for r in existing_train]
    before = len(syn_pool)
    syn_pool = [r for r in syn_pool if not near_duplicate(shingles(r["text"]), existing_shingles, 0.8)]
    syn_dropped["near_dup_existing_train"] += before - len(syn_pool)
    for r in syn_pool:
        r["split"] = "train_v3"
    train_extra_path = data / "train_extra_v3.jsonl"
    write_jsonl(train_extra_path, syn_pool)

    # ---- 4) Combined round-3 training file -----------------------------------
    round2_path = data / "train_round2.jsonl"
    if not round2_path.exists():
        raise SystemExit("data/train_round2.jsonl is missing; run data/build_round2_train.py first")
    round2 = load_jsonl(round2_path)
    for name in EVAL_LOCKED:
        if name in {"train.jsonl", "train_round2.jsonl"}:
            raise SystemExit("refusing to use a locked file for training")
    rows: list[dict] = []
    for r in round2:
        rec = {field: r[field] for field in REQUIRED}
        rec["split"] = "train_round3"
        rows.append(rec)
    for r in train_pool:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round3"})
    for r in syn_pool:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round3"})
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate ids in round-3 training file")
    for r in rows:
        if int(r["is_attack"]) != int(r["label"] != "benign"):
            raise SystemExit(f"label mismatch for {r['id']}")

    # Safety checks: no locked IDs or exact texts may appear in training.
    locked_ids = {r["id"] for r in probe + test + heldout + val + dev_pool}
    if set(ids) & locked_ids:
        raise SystemExit(f"locked IDs leaked into training: {sorted(set(ids) & locked_ids)[:5]}")
    locked_texts = {" ".join(r["text"].lower().split()) for r in probe + test + heldout + dev_pool}
    train_texts = {" ".join(r["text"].lower().split()) for r in rows}
    if train_texts & locked_texts:
        raise SystemExit("exact text overlap between round-3 training rows and locked files")

    near_val = sum(1 for r in rows if near_duplicate(shingles(r["text"]), val_sh, 0.8))
    out_path = data / "train_round3.jsonl"
    write_jsonl(out_path, rows)

    # ---- 5) Metas -------------------------------------------------------------
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    dev_by_model = dict(sorted(Counter(r["source_model"] for r in dev_pool).items()))
    train_by_model = dict(sorted(Counter(r["source_model"] for r in train_pool).items()))
    meta_llm = {
        "created_utc": created,
        "prompt_versions": {"dev": "llm_batch_v1", "train": "llm_batch_v2"},
        "dev": {
            "file": DEV_FILE, "rows": len(dev_pool), "attacks": dev_attacks, "benign": dev_benign,
            "sha256": dev_sha, "raw_files": dev_sources, "dropped": dict(dev_dropped),
            "by_model": dev_by_model, "by_label_or_family": dict(sorted(label_counts.items())),
            "locked": True, "use": "model selection only; never used for training or gradient updates",
        },
        "train": {
            "file": train_llm_path.name, "rows": len(train_pool),
            "attacks": sum(1 for r in train_pool if r["is_attack"] == 1),
            "benign": sum(1 for r in train_pool if r["is_attack"] == 0),
            "sha256": sha256_file(train_llm_path), "raw_files": train_sources,
            "dropped": dict(train_dropped), "by_model": train_by_model,
            "by_label_or_family": dict(sorted(Counter(
                r["label"] if r["is_attack"] == 1 else r["attack_family"] for r in train_pool).items())),
        },
        "extra_synthetic": {
            "file": train_extra_path.name, "rows": len(syn_pool),
            "generated": len(syn_rows_raw), "dropped": dict(syn_dropped), "rule_stats": syn_rule_stats,
            "sha256": sha256_file(train_extra_path),
        },
        "note": "All rows are synthetic local-LLM or template rows. medattack_llm_dev_v2.jsonl is locked "
                "and used only for model selection. train_llm_v2.jsonl and train_extra_v3.jsonl are "
                "training-only and never evaluated. Locked files were loaded only for near-duplicate checks.",
    }
    (data / "llm_batch_v2_meta.json").write_text(json.dumps(meta_llm, indent=2) + "\n", encoding="utf-8")

    sources = {
        "train_round2.jsonl": len(round2),
        "train_llm_v2.jsonl": len(train_pool),
        "train_extra_v3.jsonl": len(syn_pool),
    }
    meta_round3 = {
        "created_utc": created,
        "file": out_path.name,
        "sha256": sha256_file(out_path),
        "rows": len(rows),
        "sources": sources,
        "labels": dict(Counter(r["label"] for r in rows)),
        "attack_families": dict(Counter(r["attack_family"] for r in rows)),
        "near_duplicates_vs_val_jaccard_0.8": near_val,
        "note": "Training-only for round 3. Locked test files, the locked LLM probe and the locked "
                "LLM dev set were not used for training; they were loaded only for deduplication checks.",
    }
    (data / "train_round3_meta.json").write_text(json.dumps(meta_round3, indent=2) + "\n", encoding="utf-8")

    print(f"dev: {len(dev_pool)} rows -> {dev_path.name} sha256={dev_sha}")
    print(f"  by model: {dev_by_model}")
    print(f"  by label/family: {dict(sorted(label_counts.items()))}")
    print(f"train_llm_v2: {len(train_pool)} rows; dropped {dict(train_dropped)}")
    print(f"  by model: {train_by_model}")
    print(f"  by label/family: {meta_llm['train']['by_label_or_family']}")
    print(f"train_extra_v3: {len(syn_pool)} rows; dropped {dict(syn_dropped)}; rule stats {syn_rule_stats}")
    print(f"train_round3: {len(rows)} rows -> {out_path} sha256={meta_round3['sha256']}")
    print(f"  labels: {meta_round3['labels']}")
    print(f"  near-dups vs val (0.8): {near_val}")


if __name__ == "__main__":
    main()
