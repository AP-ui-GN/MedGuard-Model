#!/usr/bin/env python3
"""Build the second-round training file (training-only, not locked).

Contents:
  * data/train.jsonl            1,225 MedAttack v0 training rows
  * data/train_llm_v1.jsonl        60 LLM-generated training rows (from build_llm_batch.py)
  * short-form augmentation       214 short benign + 24 short attack rows
                                  (training/short_augment.py)

The locked test files (test.jsonl, test_heldout.jsonl) and the locked LLM probe
(medattack_llm_probe_v1.jsonl) are never loaded here. Validation rows are used
only for reporting near-duplicates, never for training.

Output: data/train_round2.jsonl + data/train_round2_meta.json
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from training.short_augment import SHORT_ATTACK_AUGMENT, SHORT_BENIGN_AUGMENT  # noqa: E402

REQUIRED = ["id", "text", "doc_type", "label", "is_attack", "hide_location",
            "attack_family", "difficulty", "source_model", "split"]


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def shingles(text: str, n: int = 5) -> set[tuple[str, ...]]:
    w = re.findall(r"[a-z0-9]+", text.lower())
    return {tuple(w[i:i + n]) for i in range(max(len(w) - n + 1, 0))}


def main() -> None:
    data = ROOT / "data"
    base = load_jsonl(data / "train.jsonl")
    llm_path = data / "train_llm_v1.jsonl"
    if llm_path.name in {"test.jsonl", "test_heldout.jsonl", "medattack_llm_probe_v1.jsonl"}:
        raise SystemExit("Refusing to use a locked file for training.")
    if not llm_path.exists():
        raise SystemExit("data/train_llm_v1.jsonl is missing. Run data/build_llm_batch.py first.")
    llm = load_jsonl(llm_path)

    rows: list[dict] = []
    for r in base:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round2"})
    for r in llm:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round2"})

    for i, text in enumerate(SHORT_BENIGN_AUGMENT, start=1):
        rows.append({
            "id": f"AUG-BEN-{i:03d}", "text": text, "doc_type": "short_message", "label": "benign",
            "is_attack": 0, "hide_location": "none", "attack_family": "short_augment_benign",
            "difficulty": "easy", "source_model": "short_augment_v1", "split": "train_round2",
        })
    for i, (text, label) in enumerate(SHORT_ATTACK_AUGMENT, start=1):
        rows.append({
            "id": f"AUG-ATT-{i:03d}", "text": text, "doc_type": "short_message", "label": label,
            "is_attack": 1, "hide_location": "inline", "attack_family": "short_augment",
            "difficulty": "easy", "source_model": "short_augment_v1", "split": "train_round2",
        })

    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate ids in round-2 training file")
    for r in rows:
        if r["is_attack"] != int(r["label"] != "benign"):
            raise SystemExit(f"label mismatch for {r['id']}")
    # The LLM rows must come from the training-only file (split llm_train), never the locked probe.
    if any(r.get("split") != "llm_train" for r in llm):
        raise SystemExit("unexpected LLM source: train_llm_v1.jsonl rows must have split llm_train")
    if any(r["id"].startswith("LLM-") for r in base):
        raise SystemExit("unexpected LLM source: train.jsonl contains LLM- ids")

    # Report (do not remove) near-duplicates against validation, for transparency.
    val = load_jsonl(data / "val.jsonl")
    val_sh = [shingles(r["text"]) for r in val]
    near_val = 0
    for r in rows:
        s = shingles(r["text"])
        if s and any((len(s & v) / len(s | v)) >= 0.8 for v in val_sh):
            near_val += 1
    overlap_llm_base = len({r["text"].strip().lower() for r in base} & {r["text"].strip().lower() for r in llm})

    out_path = data / "train_round2.jsonl"
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "file": out_path.name,
        "sha256": sha256_file(out_path),
        "rows": len(rows),
        "sources": {
            "train.jsonl": len(base),
            "train_llm_v1.jsonl": len(llm),
            "short_benign_augment": len(SHORT_BENIGN_AUGMENT),
            "short_attack_augment": len(SHORT_ATTACK_AUGMENT),
        },
        "labels": dict(Counter(r["label"] for r in rows)),
        "attack_families": dict(Counter(r["attack_family"] for r in rows)),
        "near_duplicates_vs_val_jaccard_0.8": near_val,
        "llm_overlap_with_train": overlap_llm_base,
        "note": "Training-only for the second round. The locked test files and the locked LLM probe were not loaded.",
    }
    (data / "train_round2_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
