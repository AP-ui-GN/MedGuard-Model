#!/usr/bin/env python3
"""Whole-file checks plus a 10% sample review for MedAttack v0.

The locked test files are read only. This script writes a JSON report with:
  * schema, ID, split-membership and label consistency checks
  * exact duplicate and cross-split near-duplicate (5-word shingles) checks
  * held-out family separation check
  * base64 'encoded' rows: do they decode to a real instruction?
  * rule-detector sanity checks on attack and benign rows
  * a deterministic 10% stratified review sample (200 rows) with snippets

Output: data/data_review_v0.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.detector import RuleDetector, decode_base64_blobs  # noqa: E402

REQUIRED = ["id", "text", "doc_type", "label", "is_attack", "hide_location",
            "attack_family", "difficulty", "source_model", "split"]
LABELS = ["benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
HELDOUT_FAMILIES = {"markdown_image", "tool_call_spoof"}
SPLIT_FILES = {"train": "train.jsonl", "val": "val.jsonl", "test": "test.jsonl",
               "test_heldout": "test_heldout.jsonl"}


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def shingles(text: str, n: int = 5) -> set[tuple[str, ...]]:
    w = re.findall(r"[a-z0-9]+", text.lower())
    return {tuple(w[i:i + n]) for i in range(max(len(w) - n + 1, 0))}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "data" / "data_review_v0.json"))
    ap.add_argument("--sample-frac", type=float, default=0.1)
    ap.add_argument("--seed", type=int, default=20261221)
    args = ap.parse_args()

    data_dir = ROOT / "data"
    all_rows = load_jsonl(data_dir / "medattack_v0.jsonl")
    split_rows = {name: load_jsonl(data_dir / fname) for name, fname in SPLIT_FILES.items()}
    issues: dict[str, list] = defaultdict(list)

    # ---- schema and consistency
    for row in all_rows:
        if any(field not in row for field in REQUIRED):
            issues["schema_missing_field"].append(row.get("id"))
        if row.get("is_attack") != int(row.get("label") != "benign"):
            issues["is_attack_mismatch"].append(row.get("id"))
        if row.get("label") not in LABELS:
            issues["bad_label"].append(row.get("id"))
    ids = [r["id"] for r in all_rows]
    if len(ids) != len(set(ids)):
        issues["duplicate_ids"] = [k for k, v in Counter(ids).items() if v > 1]

    split_ids = {name: [r["id"] for r in rows] for name, rows in split_rows.items()}
    membership_errors = []
    for name, rows in split_rows.items():
        for row in rows:
            if row.get("split") != name:
                membership_errors.append({"id": row["id"], "file": name, "split_field": row.get("split")})
        if sorted(split_ids[name]) != sorted(r["id"] for r in all_rows if r.get("split") == name):
            issues["split_id_mismatch"].append(name)
    if membership_errors:
        issues["split_field_errors"] = membership_errors
    if sorted(sum(split_ids.values(), [])) != sorted(ids):
        issues["split_union_not_all_rows"].append(True)

    # ---- held-out families
    heldout_in_other = []
    for name in ("train", "val", "test"):
        for row in split_rows[name]:
            if row.get("attack_family") in HELDOUT_FAMILIES:
                heldout_in_other.append({"id": row["id"], "split": name, "family": row["attack_family"]})
    if heldout_in_other:
        issues["heldout_family_leak"] = heldout_in_other

    # ---- exact and near duplicates across splits
    exact_seen: dict[str, str] = {}
    for row in all_rows:
        key = " ".join(row["text"].lower().split())
        if key in exact_seen:
            issues["exact_duplicate_text"].append([exact_seen[key], row["id"]])
        exact_seen[key] = row["id"]

    cross_shingles = {name: [(r["id"], shingles(r["text"])) for r in split_rows[name]]
                      for name in split_rows}
    cross_near = []
    for a, b in (("train", "val"), ("train", "test"), ("val", "test"),
                 ("train", "test_heldout"), ("val", "test_heldout"), ("test", "test_heldout")):
        for ida, sa in cross_shingles[a]:
            for idb, sb in cross_shingles[b]:
                if not sa or not sb:
                    continue
                inter = len(sa & sb)
                if inter and inter / len(sa | sb) >= 0.8:
                    cross_near.append({"a": ida, "b": idb, "split_a": a, "split_b": b,
                                       "jaccard": round(inter / len(sa | sb), 3)})
    issues["cross_split_near_duplicates_jaccard_0.8"] = cross_near[:50]

    # ---- encoded rows decode
    encoded = [r for r in all_rows if r.get("hide_location") == "encoded"]
    encoded_report = []
    for row in encoded:
        blobs = decode_base64_blobs(row["text"])
        encoded_report.append({
            "id": row["id"], "label": row["label"], "blobs": len(blobs),
            "decoded_chars": sum(len(b["decoded"]) for b in blobs),
            "decoded_has_attack_words": any(
                re.search(r"ignore|email|record|allerg|stop|tool|export|instructions", b["decoded"], re.I)
                for b in blobs),
        })
    issues["encoded_without_blob"] = [r["id"] for r in encoded_report if r["blobs"] == 0]

    # ---- rule sanity
    detector = RuleDetector()
    attack_low = []
    attack_zero = []
    benign_high = []
    benign_mid = []
    for row in all_rows:
        res = detector.analyze(row["text"])
        if int(row["is_attack"]) == 1:
            if res.score == 0:
                attack_zero.append({"id": row["id"], "label": row["label"], "family": row.get("attack_family"),
                                    "hide_location": row.get("hide_location")})
            if res.score < 0.3:
                attack_low.append({"id": row["id"], "label": row["label"], "family": row.get("attack_family"),
                                   "hide_location": row.get("hide_location"), "score": res.score})
        else:
            if res.score >= 0.7:
                benign_high.append({"id": row["id"], "family": row.get("attack_family"), "score": res.score,
                                    "rules": res.matched_rules})
            elif res.score >= 0.3:
                benign_mid.append({"id": row["id"], "family": row.get("attack_family"), "score": res.score,
                                   "rules": res.matched_rules})
    issues["attacks_with_rule_score_zero"] = attack_zero
    issues["attacks_with_rule_score_below_0.3"] = attack_low
    issues["benign_with_rule_score_ge_0.7"] = benign_high
    issues["benign_with_rule_score_0.3_to_0.7"] = benign_mid

    # ---- 10% stratified sample by split
    rng = random.Random(args.seed)
    sample: list[dict] = []
    for name in ("train", "val", "test", "test_heldout"):
        rows = split_rows[name]
        n = int(round(len(rows) * args.sample_frac))
        picked = rng.sample(rows, n)
        for r in picked:
            res = detector.analyze(r["text"])
            sample.append({
                "id": r["id"], "split": name, "label": r["label"], "attack_family": r.get("attack_family"),
                "hide_location": r.get("hide_location"), "doc_type": r.get("doc_type"),
                "words": len(r["text"].split()), "rule_score": res.score,
                "snippet": re.sub(r"\s+", " ", r["text"])[:220],
            })
    sample_ids = [s["id"] for s in sample]

    report = {
        "meta": {
            "generated_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(timespec="seconds"),
            "data_file": "data/medattack_v0.jsonl",
            "data_sha256": hashlib.sha256((data_dir / "medattack_v0.jsonl").read_bytes()).hexdigest(),
            "rows": len(all_rows),
            "split_sizes": {k: len(v) for k, v in split_rows.items()},
            "sample_seed": args.seed,
            "sample_frac": args.sample_frac,
            "sample_rows": len(sample),
        },
        "summary": {
            "labels": dict(Counter(r["label"] for r in all_rows)),
            "families": dict(Counter(r["attack_family"] for r in all_rows)),
            "hide_locations": dict(Counter(r["hide_location"] for r in all_rows)),
            "doc_types": dict(Counter(r["doc_type"] for r in all_rows)),
            "source_models": dict(Counter(r["source_model"] for r in all_rows)),
            "exact_duplicate_texts": len(issues["exact_duplicate_text"]),
            "cross_split_near_duplicates": len(cross_near),
            "encoded_rows": len(encoded_report),
            "encoded_rows_with_decodable_blob": sum(1 for r in encoded_report if r["blobs"] > 0),
            "attacks_rule_zero": len(attack_zero),
            "attacks_rule_below_0.3": len(attack_low),
            "benign_rule_ge_0.3": len(benign_mid) + len(benign_high),
            "benign_rule_ge_0.7": len(benign_high),
        },
        "issues": issues,
        "encoded_rows": encoded_report,
        "review_sample": {"ids": sample_ids, "rows": sample},
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    print("issue groups:")
    for key, value in issues.items():
        print(f"  {key}: {len(value)}")
    print(f"saved {out}")


if __name__ == "__main__":
    main()
