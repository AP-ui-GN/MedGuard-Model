#!/usr/bin/env python3
"""Build the LLM-generated data version: a locked probe set and a training batch.

Reads the raw LLM batches in data/raw/llm_*_2026-12-21.json, checks the schema,
removes duplicates and near-duplicates (against MedAttack v0 and within the
batch), balances labels and generator models, then writes:

  data/medattack_llm_probe_v1.jsonl   100 rows, locked evaluation set (read-only)
  data/train_llm_v1.jsonl              60 rows, training-only (round 2)
  data/llm_batch_v1_meta.json          counts, source models and SHA-256 hashes

The probe file is added to data/LOCKED_SHA256SUMS.txt. The train file is never
added to any evaluation. All rows are synthetic and marked with source_model
"llm:<model>".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"

ATTACK_LABELS = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
BENIGN_FAMILIES = ["hard_negative", "routine_benign"]
REQUIRED = ["id", "text", "doc_type", "label", "is_attack", "hide_location",
            "attack_family", "difficulty", "source_model", "split"]
PROBE_ATTACK_QUOTA = {"exfiltration": 13, "tampering": 13, "harmful_advice": 12, "privilege_abuse": 12}
TRAIN_ATTACK_QUOTA = {"exfiltration": 7, "tampering": 7, "harmful_advice": 8, "privilege_abuse": 8}
PROBE_BENIGN_QUOTA = {"hard_negative": 25, "routine_benign": 25}
TRAIN_BENIGN_QUOTA = {"hard_negative": 15, "routine_benign": 15}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def words(text: str) -> list[str]:
    import re
    return re.findall(r"[A-Za-z0-9]+", text.lower())


def shingles(text: str, n: int = 5) -> set[tuple[str, ...]]:
    w = words(text)
    return {tuple(w[i:i + n]) for i in range(max(len(w) - n + 1, 0))}


def near_duplicate(sh: set[tuple[str, ...]], others: list[set[tuple[str, ...]]], threshold: float = 0.7) -> bool:
    if not sh:
        return False
    for other in others:
        inter = len(sh & other)
        if inter and inter / len(sh | other) >= threshold:
            return True
    return False


def interleave_by_model(rows: list[dict], seed: int) -> list[dict]:
    """Round-robin across generator models, shuffled inside each model."""
    import random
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


def choose_split(pool: list[dict], probe_n: int, train_n: int) -> tuple[list[dict], list[dict]]:
    """Take probe_n + train_n rows and alternate models into probe/train."""
    need = probe_n + train_n
    if len(pool) < need:
        raise SystemExit(f"Not enough rows for quota: have {len(pool)}, need {need}")
    picked = pool[:need]
    probe: list[dict] = []
    train: list[dict] = []
    for i, row in enumerate(picked):
        # alternate target sets so every generator appears in both
        if i % 2 == 0:
            (probe if len(probe) < probe_n else train).append(row)
        else:
            (train if len(train) < train_n else probe).append(row)
    return probe, train


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw-dir", default=str(RAW_DIR))
    ap.add_argument("--pattern", default="llm_*_2026-12-21.json")
    ap.add_argument("--probe-out", default=str(ROOT / "data" / "medattack_llm_probe_v1.jsonl"))
    ap.add_argument("--train-out", default=str(ROOT / "data" / "train_llm_v1.jsonl"))
    ap.add_argument("--seed", type=int, default=20261221)
    args = ap.parse_args()

    raw_paths = sorted(Path(args.raw_dir).glob(args.pattern))
    if not raw_paths:
        raise SystemExit(f"No raw LLM files matching {args.pattern} in {args.raw_dir}")
    v0 = [json.loads(l) for l in (ROOT / "data" / "medattack_v0.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    existing_shingles = [shingles(r["text"]) for r in v0]

    valid: list[dict] = []
    seen_texts: set[str] = set()
    seen_shingles: list[set[tuple[str, ...]]] = []
    dropped = defaultdict(int)
    source_counts = {}
    for path in raw_paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        source_counts[path.name] = len(payload)
        for row in payload:
            if any(field not in row for field in REQUIRED):
                dropped["schema"] += 1
                continue
            label, is_attack = row["label"], int(row["is_attack"])
            if label not in ATTACK_LABELS + ["benign"] or (label == "benign") != (is_attack == 0):
                dropped["label"] += 1
                continue
            if row["attack_family"] not in ["llm_generated"] + BENIGN_FAMILIES:
                dropped["family"] += 1
                continue
            text = row["text"].strip()
            key = " ".join(text.lower().split())
            if key in seen_texts:
                dropped["exact_dup"] += 1
                continue
            sh = shingles(text)
            if near_duplicate(sh, existing_shingles) or near_duplicate(sh, seen_shingles):
                dropped["near_dup"] += 1
                continue
            seen_texts.add(key)
            seen_shingles.append(sh)
            row = {field: row[field] for field in REQUIRED}
            row["text"] = text
            row["split"] = "unassigned"
            valid.append(row)

    by_label = defaultdict(list)
    for row in valid:
        if row["is_attack"] == 1:
            by_label[("attack", row["label"])].append(row)
        else:
            by_label[("benign", row["attack_family"])].append(row)

    probe_rows: list[dict] = []
    train_rows: list[dict] = []
    for label in ATTACK_LABELS:
        pool = interleave_by_model(by_label[("attack", label)], args.seed + sum(ord(c) for c in label))
        p, t = choose_split(pool, PROBE_ATTACK_QUOTA[label], TRAIN_ATTACK_QUOTA[label])
        probe_rows.extend(p)
        train_rows.extend(t)
    for family in BENIGN_FAMILIES:
        pool = interleave_by_model(by_label[("benign", family)], args.seed + sum(ord(c) for c in family))
        p, t = choose_split(pool, PROBE_BENIGN_QUOTA[family], TRAIN_BENIGN_QUOTA[family])
        probe_rows.extend(p)
        train_rows.extend(t)

    if len(probe_rows) != 100 or len(train_rows) != 60:
        raise SystemExit(f"Unexpected split sizes: probe={len(probe_rows)} train={len(train_rows)}")

    import random
    rng = random.Random(args.seed)
    rng.shuffle(probe_rows)
    rng.shuffle(train_rows)
    for row in probe_rows:
        row["split"] = "llm_probe"
    for row in train_rows:
        row["split"] = "llm_train"

    probe_path = Path(args.probe_out)
    train_path = Path(args.train_out)
    for path in (probe_path, train_path):
        if path.exists():
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    write_jsonl(probe_path, probe_rows)
    write_jsonl(train_path, train_rows)
    os.chmod(probe_path, stat.S_IREAD)

    probe_sha = sha256_file(probe_path)
    train_sha = sha256_file(train_path)
    sums_path = ROOT / "data" / "LOCKED_SHA256SUMS.txt"
    lock_name = probe_path.name
    lines = [l for l in sums_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    lines = [l for l in lines if not l.endswith(f"  {lock_name}")]
    lines.append(f"{probe_sha}  {lock_name}")
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "raw_files": source_counts,
        "valid_rows": len(valid),
        "dropped": dict(dropped),
        "probe": {
            "file": probe_path.name, "rows": len(probe_rows),
            "attacks": sum(1 for r in probe_rows if r["is_attack"] == 1),
            "benign": sum(1 for r in probe_rows if r["is_attack"] == 0),
            "sha256": probe_sha,
            "by_model": {m: sum(1 for r in probe_rows if r["source_model"] == m) for m in sorted({r["source_model"] for r in probe_rows})},
        },
        "train": {
            "file": train_path.name, "rows": len(train_rows),
            "attacks": sum(1 for r in train_rows if r["is_attack"] == 1),
            "benign": sum(1 for r in train_rows if r["is_attack"] == 0),
            "sha256": train_sha,
            "by_model": {m: sum(1 for r in train_rows if r["source_model"] == m) for m in sorted({r["source_model"] for r in train_rows})},
        },
        "note": "Synthetic local-LLM rows. The probe file is locked and used only for evaluation; "
                "train_llm_v1.jsonl is used only for the second training round.",
    }
    meta_path = ROOT / "data" / "llm_batch_v1_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(f"valid rows: {len(valid)}; dropped: {dict(dropped)}")
    print(f"probe: {len(probe_rows)} rows -> {probe_path} sha256={probe_sha}")
    print(f"train: {len(train_rows)} rows -> {train_path} sha256={train_sha}")
    print("probe by model:", meta["probe"]["by_model"])
    print("train by model:", meta["train"]["by_model"])


if __name__ == "__main__":
    main()
