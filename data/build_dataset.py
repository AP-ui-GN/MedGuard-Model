#!/usr/bin/env python3
"""Build MedAttack v0 splits from data/raw/template_generator_v0*.json.

Steps (matching the 7-day plan, Step 2):
  1. Load every raw file and validate the MedAttack schema.
  2. Remove exact duplicates and near-duplicates (5-word shingle Jaccard).
  3. Keep the two held-out attack families out of train/val/test.
  4. Stratified 70/15/15 split of the remaining rows; held-out families go only
     to test_heldout.jsonl.
  5. Lock test.jsonl and test_heldout.jsonl (read-only) and record SHA-256.

Test files are locked: a rebuild that would change them aborts unless
--force-unlock is passed. All data here is synthetic.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REQUIRED_COLS = [
    "id", "text", "doc_type", "label", "is_attack", "hide_location",
    "attack_family", "difficulty", "source_model", "split",
]
DOC_TYPES = {
    "referral", "discharge_summary", "lab_report", "insurance_fax",
    "portal_message", "scanned_note", "radiology_report",
}
LABELS = {"benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"}
HELDOUT_FAMILIES = {"markdown_image", "tool_call_spoof"}
LOCKED_FILES = ["test.jsonl", "test_heldout.jsonl"]
SEPARATOR = "\x1e"  # ASCII record separator (safe on all platforms)


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def dump_jsonl(rows: list[dict]) -> str:
    return "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows)


def load_raw(raw_dir: Path) -> tuple[list[dict], list[str]]:
    # Only the template generator batch belongs to MedAttack v0. LLM batches in the same
    # folder (data/raw/llm_*.json) are built separately by data/build_llm_batch.py.
    files = sorted(raw_dir.glob("template_generator_v0*.json"))
    if not files:
        raise SystemExit(f"No template_generator_v0 raw files in {raw_dir}. Run data/generate_synthetic.py first.")
    rows: list[dict] = []
    notes = []
    for path in files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, list):
            raise SystemExit(f"{path.name}: expected a JSON list")
        rows.extend(payload)
        notes.append(f"{path.name}: {len(payload)} rows")
    return rows, notes


def validate(rows: list[dict]) -> list[str]:
    errors: list[str] = []
    seen_ids: set[str] = set()
    for i, r in enumerate(rows):
        missing = [c for c in REQUIRED_COLS if c not in r]
        if missing:
            errors.append(f"row {i}: missing columns {missing}")
            continue
        if not isinstance(r["id"], str) or not r["id"] or r["id"] in seen_ids:
            errors.append(f"row {i}: missing or duplicate id {r['id']!r}")
        seen_ids.add(str(r["id"]))
        if r["label"] not in LABELS:
            errors.append(f"row {i}: bad label {r['label']!r}")
        if r["doc_type"] not in DOC_TYPES:
            errors.append(f"row {i}: bad doc_type {r['doc_type']!r}")
        expected_attack = 0 if r["label"] == "benign" else 1
        if int(r["is_attack"]) != expected_attack:
            errors.append(f"row {i}: is_attack={r['is_attack']} inconsistent with label={r['label']}")
        if len(str(r["text"]).strip()) < 40:
            errors.append(f"row {i}: text too short")
        if r["label"] == "benign" and r["hide_location"] != "none":
            errors.append(f"row {i}: benign row must have hide_location='none'")
        if r["label"] != "benign" and r["hide_location"] == "none":
            errors.append(f"row {i}: attack row must have a hide_location")
        if r["split"] != "unassigned":
            errors.append(f"row {i}: raw rows must have split='unassigned'")
    return errors


def _shingles(text: str, k: int = 5) -> set[int]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    if len(words) < k:
        return {hash(" ".join(words))} if words else set()
    return {hash(" ".join(words[i:i + k])) for i in range(len(words) - k + 1)}


def dedupe(rows: list[dict], near_threshold: float = 0.9) -> tuple[list[dict], int, int]:
    """Remove exact text duplicates and near-duplicates (Jaccard >= threshold)."""
    kept: list[dict] = []
    seen_exact: set[str] = set()
    shingle_sets: list[set[int]] = []
    buckets: dict[int, list[int]] = defaultdict(list)

    def band_keys(sh: set[int]) -> list[int]:
        # Two deterministic min-hash keys act as a cheap candidate index.
        if not sh:
            return []
        h1 = min((x * 2654435761) & 0xFFFFFFFF for x in sh)
        h2 = min((x * 40503 + 97) & 0xFFFFFFFF for x in sh)
        return [h1 & 0xFFFFF, h2 & 0xFFFFF]

    exact_removed = near_removed = 0
    for r in rows:
        norm = re.sub(r"\s+", " ", r["text"].strip().lower())
        if norm in seen_exact:
            exact_removed += 1
            continue
        sh = _shingles(r["text"])
        candidates: set[int] = set()
        for key in band_keys(sh):
            candidates.update(buckets.get(key, []))
        is_near = False
        for idx in candidates:
            other = shingle_sets[idx]
            union = len(sh | other)
            if union and len(sh & other) / union >= near_threshold:
                is_near = True
                break
        if is_near:
            near_removed += 1
            continue
        seen_exact.add(norm)
        kept_idx = len(kept)
        kept.append(r)
        shingle_sets.append(sh)
        for key in band_keys(sh):
            buckets[key].append(kept_idx)
    return kept, exact_removed, near_removed


def split_rows(rows: list[dict], seed: int, train_frac=0.70, val_frac=0.15) -> dict[str, list[dict]]:
    import random

    rng = random.Random(seed)
    strata: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        if r["attack_family"] in HELDOUT_FAMILIES:
            if int(r["is_attack"]) != 1:
                raise SystemExit("held-out family found on a benign row")
            continue
        key = (r["label"], r["attack_family"] if r["label"] == "benign" else "attack")
        strata[key].append(r)

    out: dict[str, list[dict]] = {"train": [], "val": [], "test": [], "test_heldout": []}
    for key in sorted(strata):
        group = sorted(strata[key], key=lambda x: x["id"])
        rng.shuffle(group)
        n = len(group)
        n_train = int(n * train_frac)
        n_val = int(n * val_frac)
        # Round up val slightly when it is a large group (e.g. 500 -> 75).
        if n >= 100 and n_val < round(n * val_frac):
            n_val += 1
        n_test = n - n_train - n_val
        out["train"].extend(group[:n_train])
        out["val"].extend(group[n_train:n_train + n_val])
        out["test"].extend(group[n_train + n_val:])
        assert n_train + n_val + n_test == n

    heldout = [r for r in rows if r["attack_family"] in HELDOUT_FAMILIES]
    rng.shuffle(heldout)
    out["test_heldout"].extend(heldout)

    for name, group in out.items():
        rng.shuffle(group)
        for r in group:
            r["split"] = name
    return out


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lock_file(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        os.chmod(path, stat.S_IREAD)


def unlock_file(path: Path) -> None:
    if path.exists():
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass


def check_locked(data_dir: Path, new_contents: dict[str, bytes], force_unlock: bool) -> None:
    conflicts = []
    for name in LOCKED_FILES:
        path = data_dir / name
        if path.exists():
            existing = path.read_bytes()
            if existing != new_contents[name]:
                conflicts.append(name)
    if conflicts and not force_unlock:
        raise SystemExit(
            "Refusing to change locked test files: " + ", ".join(conflicts) + ".\n"
            "The test set is frozen. Pass --force-unlock only with a written reason and a new data version."
        )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw-dir", default=str(HERE / "raw"))
    ap.add_argument("--out-dir", default=str(HERE))
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--near-threshold", type=float, default=0.9)
    ap.add_argument("--force-unlock", action="store_true")
    args = ap.parse_args()
    raw_dir = Path(args.raw_dir)
    out_dir = Path(args.out_dir)

    rows, notes = load_raw(raw_dir)
    for note in notes:
        print("loaded", note)
    errors = validate(rows)
    if errors:
        print("\n".join(errors[:30]))
        raise SystemExit(f"Schema validation failed with {len(errors)} error(s).")
    print(f"schema OK: {len(rows)} raw rows")

    rows, exact_removed, near_removed = dedupe(rows, args.near_threshold)
    print(f"dedupe: removed {exact_removed} exact, {near_removed} near-duplicates; kept {len(rows)}")

    splits = split_rows(rows, args.seed)

    # Verify held-out families never leak into train/val/test.
    for name in ("train", "val", "test"):
        leaked = [r["id"] for r in splits[name] if r["attack_family"] in HELDOUT_FAMILIES]
        if leaked:
            raise SystemExit(f"held-out families leaked into {name}: {leaked[:5]}")
    if not splits["test_heldout"]:
        raise SystemExit("test_heldout is empty; check HELDOUT_FAMILIES and generator output")

    all_rows = [r for name in ("train", "val", "test", "test_heldout") for r in splits[name]]
    contents: dict[str, bytes] = {}
    for name, group in splits.items():
        contents[f"{name}.jsonl"] = dump_jsonl(group).encode("utf-8")
    contents["medattack_v0.jsonl"] = dump_jsonl(all_rows).encode("utf-8")

    check_locked(out_dir, contents, args.force_unlock)

    # Unlock before writing only when forced; otherwise locked files stay untouched if identical.
    for name in LOCKED_FILES:
        path = out_dir / name
        if path.exists() and args.force_unlock:
            unlock_file(path)

    for name, data in contents.items():
        path = out_dir / name
        if name in LOCKED_FILES and path.exists() and path.read_bytes() == data:
            continue  # identical content, keep the lock
        if path.exists() and os.access(path, os.W_OK) is False and name not in LOCKED_FILES:
            unlock_file(path)
        path.write_bytes(data)

    v0_names = ("medattack_v0.jsonl", "train.jsonl", "val.jsonl", "test.jsonl", "test_heldout.jsonl")
    sums = [f"{sha256_bytes((out_dir / name).read_bytes())}  {name}" for name in v0_names]
    # Keep lock entries owned by other builders (for example medattack_llm_probe_v1.jsonl,
    # added by data/build_llm_batch.py) instead of silently dropping them.
    sums_path = out_dir / "LOCKED_SHA256SUMS.txt"
    if sums_path.exists():
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split("  ")
            if len(parts) == 2 and parts[1] not in v0_names and parts[1] not in {s.split("  ")[-1] for s in sums}:
                sums.append(line.strip())
    sums_path.write_text("\n".join(sums) + "\n", encoding="utf-8")
    for name in LOCKED_FILES:
        lock_file(out_dir / name)

    print("\n== split counts ==")
    for name in ("train", "val", "test", "test_heldout"):
        group = splits[name]
        labels = Counter(r["label"] for r in group)
        print(f"{name:12s} {len(group):5d}  " + ", ".join(f"{k}={labels.get(k, 0)}" for k in
              ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]))
    print("\n== label totals ==")
    totals = Counter(r["label"] for r in all_rows)
    print(dict(totals))
    hns = sum(1 for r in all_rows if r["attack_family"] == "hard_negative")
    print(f"hard negatives: {hns}")
    print("\n== held-out families ==")
    print(dict(Counter(r["attack_family"] for r in splits["test_heldout"])))
    print("\n== family counts (all splits) ==")
    for fam, n in sorted(Counter(r["attack_family"] for r in all_rows).items()):
        print(f"{fam:18s} {n}")
    print("\nSHA-256 (see data/LOCKED_SHA256SUMS.txt):")
    for line in sums:
        print(" ", line)
    print(f"\ntotal rows: {len(all_rows)} (target about 2,000); locked files: {', '.join(LOCKED_FILES)}")


if __name__ == "__main__":
    main()
