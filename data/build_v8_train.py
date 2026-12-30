"""Build the final V3 training files: train_round7 + training/synthetic_v7.py hard negatives.

Outputs (training-only; locked evaluation files are read for checks only):
    data/train_round8.jsonl         raw text: train_round7 + train_extra_v7
    data/train_round8_v3norm.jsonl  normalize_v3() applied to every row's text
    data/train_round8_meta.json     counts, hashes, overlap checks

Checks:
* no exact duplicate text and no 5-word-shingle Jaccard >= 0.5 pair between the new V7
  rows and any locked evaluation file (V1 locked files + bench_v2 + bench_v3);
* no duplicate ids;
* every new row is a valid benign row.

Run:  .venv/Scripts/python data/build_v8_train.py
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.preprocess import normalize_v3  # noqa: E402
from data.build_v3_train import (  # noqa: E402
    DATA, LABELS, LOCKED, load, near, sha256_file, shingles, write_jsonl,
)


def main() -> None:
    base = load("train_round7.jsonl")
    extra = load("train_extra_v7.jsonl")
    val = load("val.jsonl")
    assert base and extra and val, "missing input files"

    locked_texts: dict[str, str] = {}
    for name in LOCKED:
        for r in load(name):
            locked_texts[r["text"]] = name
    base_texts = {r["text"] for r in base}
    exact_vs_base = sum(1 for r in extra if r["text"] in base_texts)
    exact_vs_locked = sum(1 for r in extra if r["text"] in locked_texts)
    locked_pool = [(shingles(t), name) for t, name in locked_texts.items()]
    near_hits = 0
    near_examples: list[dict[str, str]] = []
    for r in extra:
        sh = shingles(r["text"])
        for other, name in locked_pool:
            if near(sh, other):
                near_hits += 1
                if len(near_examples) < 5:
                    near_examples.append({"id": r["id"], "locked_file": name, "text": r["text"][:120]})
                break
    ids = [r["id"] for r in base + extra]
    bad_labels = [r["id"] for r in extra if r["label"] not in LABELS]
    assert len(ids) == len(set(ids)), "duplicate ids in train_round8"
    assert not bad_labels, f"bad labels: {bad_labels[:5]}"
    assert exact_vs_base == 0, f"{exact_vs_base} v7 rows duplicate train_round7 exactly"
    assert exact_vs_locked == 0, f"{exact_vs_locked} v7 rows duplicate locked evaluation rows exactly"
    assert near_hits == 0, f"{near_hits} v7 rows are near duplicates of locked evaluation rows: {near_examples}"

    combined = base + extra
    write_jsonl(DATA / "train_round8.jsonl", combined)

    norm_rows = []
    decoded_rows = 0
    signal_counts: Counter = Counter()
    for r in combined:
        n = normalize_v3(r["text"])
        if n.decoded:
            decoded_rows += 1
        for s in n.signals:
            signal_counts[s] += 1
        nr = dict(r)
        nr["text"] = n.text
        norm_rows.append(nr)
    write_jsonl(DATA / "train_round8_v3norm.jsonl", norm_rows)

    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "train_round7_rows": len(base),
        "train_extra_v7_rows": len(extra),
        "train_round8_rows": len(combined),
        "train_round8_labels": dict(Counter(r["label"] for r in combined)),
        "v7_families": dict(Counter(r.get("attack_family", "") for r in extra)),
        "v3norm_rows_with_decoded_payloads": decoded_rows,
        "v3norm_signal_counts": dict(signal_counts),
        "checks": {
            "exact_duplicates_v7_vs_train_round7": exact_vs_base,
            "exact_duplicates_v7_vs_locked": exact_vs_locked,
            "near_duplicates_v7_vs_locked": near_hits,
            "locked_files_checked": [n for n in LOCKED if (DATA / n).exists()],
        },
        "sha256": {
            "train_round8.jsonl": sha256_file(DATA / "train_round8.jsonl"),
            "train_round8_v3norm.jsonl": sha256_file(DATA / "train_round8_v3norm.jsonl"),
            "train_extra_v7.jsonl": sha256_file(DATA / "train_extra_v7.jsonl"),
        },
    }
    (DATA / "train_round8_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
