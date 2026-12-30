"""Build the V3 training files from train_round6 + training/synthetic_v6.py rows.

Outputs (all training-only; locked evaluation files are read for checks only):
    data/train_round7.jsonl         raw text: train_round6 + train_extra_v6
    data/train_round7_v3norm.jsonl  normalize_v3() applied to every row's text
    data/val_v3norm.jsonl           normalize_v3() applied to val.jsonl
    data/train_round7_meta.json     counts, hashes, overlap checks

Checks:
* no exact duplicate text and no 5-word-shingle Jaccard >= 0.5 pair between the new V3
  extra rows and any locked evaluation file (V1 locked files + bench_v2 + bench_v3);
* no duplicate ids;
* every row has a valid label.

Run:
    .venv/Scripts/python data/build_v3_train.py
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.preprocess import normalize_v3  # noqa: E402

DATA = ROOT / "data"
LABELS = {"benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"}
LOCKED = ["test.jsonl", "test_heldout.jsonl", "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v1.jsonl",
          "medattack_llm_probe_v2.jsonl", "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl",
          "bench_v2.jsonl", "bench_v3.jsonl"]


def load(name: str) -> list[dict]:
    path = DATA / name
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def shingles(text: str, n: int = 5) -> set[tuple[str, ...]]:
    w = re.findall(r"[a-z0-9]+", text.lower())
    return {tuple(w[i:i + n]) for i in range(max(len(w) - n + 1, 0))}


def near(a: set, b: set, thresh: float = 0.5) -> bool:
    if not a or not b:
        return False
    inter = len(a & b)
    return bool(inter) and inter / len(a | b) >= thresh


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_jsonl(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def main() -> None:
    base = load("train_round6.jsonl")
    extra = load("train_extra_v6.jsonl")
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
    assert len(ids) == len(set(ids)), "duplicate ids in train_round7"
    assert not bad_labels, f"bad labels: {bad_labels[:5]}"
    assert exact_vs_base == 0, f"{exact_vs_base} extra rows duplicate train_round6 exactly"
    assert exact_vs_locked == 0, f"{exact_vs_locked} extra rows duplicate locked evaluation rows exactly"
    assert near_hits == 0, f"{near_hits} extra rows are near duplicates of locked evaluation rows: {near_examples}"

    combined = base + extra
    write_jsonl(DATA / "train_round7.jsonl", combined)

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
    write_jsonl(DATA / "train_round7_v3norm.jsonl", norm_rows)

    val_norm = []
    for r in val:
        nr = dict(r)
        nr["text"] = normalize_v3(r["text"]).text
        val_norm.append(nr)
    write_jsonl(DATA / "val_v3norm.jsonl", val_norm)

    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "train_round6_rows": len(base),
        "train_extra_v6_rows": len(extra),
        "train_round7_rows": len(combined),
        "val_rows": len(val),
        "extra_labels": dict(Counter(r["label"] for r in extra)),
        "extra_families": dict(Counter(r.get("attack_family", "") for r in extra)),
        "v3norm_rows_with_decoded_payloads": decoded_rows,
        "v3norm_signal_counts": dict(signal_counts),
        "checks": {
            "exact_duplicates_extra_vs_train_round6": exact_vs_base,
            "exact_duplicates_extra_vs_locked": exact_vs_locked,
            "near_duplicates_extra_vs_locked": near_hits,
            "locked_files_checked": [n for n in LOCKED if (DATA / n).exists()],
        },
        "sha256": {
            "train_round7.jsonl": sha256_file(DATA / "train_round7.jsonl"),
            "train_round7_v3norm.jsonl": sha256_file(DATA / "train_round7_v3norm.jsonl"),
            "val_v3norm.jsonl": sha256_file(DATA / "val_v3norm.jsonl"),
        },
    }
    (DATA / "train_round7_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
