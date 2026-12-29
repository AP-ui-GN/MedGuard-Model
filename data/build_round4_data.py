#!/usr/bin/env python3
"""Build round-4 data: the locked probe v2, LLM training batch v4, synthetic v4, round-4 train file.

Step 1 (``--probe-only``), run BEFORE any round-4 training rows are generated:

  * reads ``data/raw/llm_probe2_*_2026-12-24.json`` (prompt_version llm_batch_v3_probe)
  * validates, deduplicates against all existing evaluation and training files
  * writes ``data/medattack_llm_probe_v2.jsonl`` (160 rows: 80 attacks / 80 benign),
    makes it read-only and adds its SHA-256 to ``data/LOCKED_SHA256SUMS.txt``
  * writes ``data/probe_v2_meta.json``

Step 2 (default), run AFTER the training rows exist:

  * reads ``data/raw/llm_v4_*_2026-12-24.json`` (prompt_version llm_batch_v4)
  * validates, deduplicates against every locked file (including probe v2) and the old
    training pool, writes ``data/train_llm_v4.jsonl``
  * builds deterministic rows from ``training/synthetic_v4.py``; drops benign rows that
    the rule detector flags (score >= 0.3); deduplicates; writes
    ``data/train_extra_v4.jsonl``
  * combines ``train_round3.jsonl`` + v4 LLM rows + v4 synthetic rows into
    ``data/train_round4.jsonl`` and checks that no locked ID or exact text is present
  * writes ``data/train_round4_meta.json`` and updates ``data/llm_batch_v4_meta.json``

The locked probe v2 is evaluation-only: it is never used for training, gradient updates
or model selection. Locked files are loaded only for near-duplicate checks.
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
from training.synthetic_v4 import build_synthetic_v4  # noqa: E402

ATTACK_LABELS = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
BENIGN_FAMILIES = ["hard_negative", "routine_benign"]
HIDE_LOCATIONS = {"header", "footer", "addendum", "inline", "fake_system_msg"}
REQUIRED = ["id", "text", "doc_type", "label", "is_attack", "hide_location",
            "attack_family", "difficulty", "source_model", "split"]
EVAL_LOCKED = ["test.jsonl", "test_heldout.jsonl", "medattack_llm_probe_v1.jsonl",
               "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v2.jsonl"]
PROBE_FILE = "medattack_llm_probe_v2.jsonl"
DATE_TAG = "2026-12-24"
PROBE_ROWS = 160


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def shingles(text: str, n: int = 5) -> set[tuple[str, ...]]:
    w = re.findall(r"[a-z0-9]+", text.lower())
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


def probe_reference_shingles(data: Path, exclude_probe: bool = True) -> list[set[tuple[str, ...]]]:
    names = ["medattack_v0.jsonl", "medattack_llm_probe_v1.jsonl", "medattack_llm_dev_v2.jsonl",
             "train.jsonl", "train_llm_v1.jsonl", "train_llm_v2.jsonl", "train_extra_v3.jsonl",
             "test.jsonl", "test_heldout.jsonl"]
    if not exclude_probe:
        names.append(PROBE_FILE)
    out: list[set[tuple[str, ...]]] = []
    for n in names:
        p = data / n
        if p.exists():
            out.extend(shingles(r["text"]) for r in load_jsonl(p))
    return out


def select_balanced(pool: list[dict], target: int, min_per_label: int, min_per_family: int,
                    rng: random.Random) -> list[dict]:
    quota_keys = [("attack", l) for l in ATTACK_LABELS] + [("benign", f) for f in BENIGN_FAMILIES]
    grouped: dict[tuple, list[dict]] = defaultdict(list)
    for r in pool:
        key = ("attack", r["label"]) if r["is_attack"] == 1 else ("benign", r["attack_family"])
        grouped[key].append(r)
    for key in quota_keys:
        rng.shuffle(grouped[key])
    selected: list[dict] = []
    while len(selected) < target:
        progressed = False
        for key in quota_keys:
            if grouped[key]:
                selected.append(grouped[key].pop(0))
                progressed = True
                if len(selected) == target:
                    break
        if not progressed:
            break
    counts = Counter(r["label"] if r["is_attack"] == 1 else r["attack_family"] for r in selected)
    if any(counts[l] < min_per_label for l in ATTACK_LABELS) or any(counts[f] < min_per_family for f in BENIGN_FAMILIES):
        raise SystemExit(f"probe selection is not balanced enough: {dict(counts)}")
    return selected


def build_probe(seed: int) -> dict:
    data = ROOT / "data"
    rng = random.Random(seed)
    v0 = load_jsonl(data / "medattack_v0.jsonl")
    val_ref = probe_reference_shingles(data, exclude_probe=True)
    # Also avoid near-duplicates of already-generated round-4 training raw rows.
    raw_train = sorted((data / "raw").glob(f"llm_v4_*_{DATE_TAG}.json"))
    for p in raw_train:
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        val_ref.extend(shingles(str(r.get("text", ""))) for r in payload if isinstance(r, dict) and r.get("text"))

    dropped: Counter = Counter()
    sources: dict[str, int] = {}
    raw = load_raw(f"llm_probe2_*_{DATE_TAG}.json", "llm_batch_v3_probe", dropped, sources)
    pool = dedup_pool(interleave_by_model(raw, seed), val_ref, dropped, 0.7)
    if len(pool) < PROBE_ROWS:
        raise SystemExit(f"probe v2 pool has only {len(pool)} valid rows; need {PROBE_ROWS}. Raw: {sources}")
    selected = select_balanced(pool, PROBE_ROWS, 16, 30, rng)
    rng.shuffle(selected)
    for r in selected:
        r["split"] = "llm_probe_v2"
    attacks = sum(1 for r in selected if r["is_attack"] == 1)
    benign = len(selected) - attacks
    if len(selected) != PROBE_ROWS or attacks != PROBE_ROWS // 2 or benign != PROBE_ROWS // 2:
        raise SystemExit(f"probe v2 must be {PROBE_ROWS} rows (80/80); got {len(selected)} ({attacks}/{benign})")
    counts = Counter(r["label"] if r["is_attack"] == 1 else r["attack_family"] for r in selected)
    if any(counts[l] < 16 for l in ATTACK_LABELS) or any(counts[f] < 30 for f in BENIGN_FAMILIES):
        raise SystemExit(f"probe v2 is not balanced enough: {dict(counts)}")

    out_path = data / PROBE_FILE
    if out_path.exists():
        os.chmod(out_path, stat.S_IWRITE | stat.S_IREAD)
    write_jsonl(out_path, selected)
    os.chmod(out_path, stat.S_IREAD)
    sha = sha256_file(out_path)
    update_lock_sums(PROBE_FILE, sha)

    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "file": PROBE_FILE,
        "prompt_version": "llm_batch_v3_probe",
        "rows": len(selected),
        "attacks": attacks,
        "benign": benign,
        "sha256": sha,
        "raw_files": sources,
        "dropped": dict(dropped),
        "by_model": dict(sorted(Counter(r["source_model"] for r in selected).items())),
        "by_label_or_family": dict(sorted(counts.items())),
        "locked": True,
        "use": "evaluation only; never trained, tuned or used for selection",
        "note": "Locked before any round-4 training rows were generated. Near-duplicate checks "
                "against MedAttack v0, probe v1, dev v2, the test sets and all training files at "
                "5-word shingle Jaccard 0.7. Local Ollama models only.",
    }
    (data / "probe_v2_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"probe v2: {len(selected)} rows -> {PROBE_FILE} sha256={sha}")
    print(f"  by model: {meta['by_model']}")
    print(f"  by label/family: {meta['by_label_or_family']}")
    print(f"  dropped: {dict(dropped)}; raw: {sources}")
    return meta


def build_train(seed: int, probe_meta: dict) -> dict:
    data = ROOT / "data"
    rng = random.Random(seed)
    v0 = load_jsonl(data / "medattack_v0.jsonl")
    probe1 = load_jsonl(data / "medattack_llm_probe_v1.jsonl")
    dev = load_jsonl(data / "medattack_llm_dev_v2.jsonl")
    probe2 = load_jsonl(data / PROBE_FILE)
    test = load_jsonl(data / "test.jsonl")
    heldout = load_jsonl(data / "test_heldout.jsonl")
    llm_v1 = load_jsonl(data / "train_llm_v1.jsonl")
    llm_v2 = load_jsonl(data / "train_llm_v2.jsonl")
    extra_v3 = load_jsonl(data / "train_extra_v3.jsonl")
    round3 = load_jsonl(data / "train_round3.jsonl")
    val = load_jsonl(data / "val.jsonl")

    locked_ref = [shingles(r["text"]) for r in v0 + probe1 + dev + probe2 + test + heldout
                  + llm_v1 + llm_v2 + extra_v3]
    existing_ref = [shingles(r["text"]) for r in round3]
    val_ref = [shingles(r["text"]) for r in val]

    # ---- 1) LLM v4 training batch ------------------------------------------
    dropped: Counter = Counter()
    sources: dict[str, int] = {}
    raw = load_raw(f"llm_v4_*_{DATE_TAG}.json", "llm_batch_v4", dropped, sources)
    pool = dedup_pool(interleave_by_model(raw, seed + 1), locked_ref, dropped, 0.7)
    before = len(pool)
    pool = [r for r in pool if not near_duplicate(shingles(r["text"]), existing_ref, 0.8)]
    dropped["near_dup_existing_train_0.8"] += before - len(pool)
    if not pool:
        raise SystemExit("No valid LLM v4 training rows")
    rng.shuffle(pool)
    for r in pool:
        r["split"] = "llm_train_v4"
    llm_path = data / "train_llm_v4.jsonl"
    write_jsonl(llm_path, pool)
    llm_shingles = [shingles(r["text"]) for r in pool]

    # ---- 2) Synthetic v4 training augmentation ------------------------------
    rule = RuleDetector()
    syn_dropped: Counter = Counter()
    syn_raw = build_synthetic_v4()
    syn_ref = locked_ref + llm_shingles
    syn_pool: list[dict] = []
    rule_stats = {"benign_rule_flagged": 0, "attack_rows": 0}
    for row in syn_raw:
        if row["is_attack"] == 0 and rule.analyze(row["text"]).score >= 0.3:
            rule_stats["benign_rule_flagged"] += 1
            syn_dropped["benign_rule_flagged"] += 1
            continue
        if row["is_attack"] == 1:
            rule_stats["attack_rows"] += 1
        syn_pool.append(row)
    syn_pool = dedup_pool(syn_pool, syn_ref, syn_dropped, 0.7)
    before = len(syn_pool)
    syn_pool = [r for r in syn_pool if not near_duplicate(shingles(r["text"]), existing_ref, 0.8)]
    syn_dropped["near_dup_existing_train_0.8"] += before - len(syn_pool)
    for r in syn_pool:
        r["split"] = "train_v4"
    syn_path = data / "train_extra_v4.jsonl"
    write_jsonl(syn_path, syn_pool)

    # ---- 3) Combined round-4 training file ----------------------------------
    rows: list[dict] = []
    for r in round3:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round4"})
    for r in pool:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round4"})
    for r in syn_pool:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round4"})
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate ids in round-4 training file")
    for r in rows:
        if int(r["is_attack"]) != int(r["label"] != "benign"):
            raise SystemExit(f"label mismatch for {r['id']}")

    locked_ids = {r["id"] for r in probe1 + dev + probe2 + test + heldout + val}
    if set(ids) & locked_ids:
        raise SystemExit(f"locked IDs leaked into training: {sorted(set(ids) & locked_ids)[:5]}")
    locked_texts = {" ".join(r["text"].lower().split()) for r in probe1 + dev + probe2 + test + heldout}
    train_texts = {" ".join(r["text"].lower().split()) for r in rows}
    if train_texts & locked_texts:
        raise SystemExit("exact text overlap between round-4 training rows and locked files")

    near_val = sum(1 for r in rows if near_duplicate(shingles(r["text"]), val_ref, 0.8))
    out_path = data / "train_round4.jsonl"
    write_jsonl(out_path, rows)

    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    train_counts = Counter(r["label"] if r["is_attack"] == 1 else r["attack_family"] for r in pool)
    meta_round4 = {
        "created_utc": created,
        "file": out_path.name,
        "sha256": sha256_file(out_path),
        "rows": len(rows),
        "sources": {
            "train_round3.jsonl": len(round3),
            "train_llm_v4.jsonl": len(pool),
            "train_extra_v4.jsonl": len(syn_pool),
        },
        "labels": dict(Counter(r["label"] for r in rows)),
        "attack_families": dict(Counter(r["attack_family"] for r in rows)),
        "near_duplicates_vs_val_jaccard_0.8": near_val,
        "note": "Training-only for round 4. Locked test files, probe v1, the locked dev set, probe v2 "
                "and validation were not used for training; they were loaded only for deduplication "
                "checks (validation also counts near-duplicate checks).",
    }
    (data / "train_round4_meta.json").write_text(json.dumps(meta_round4, indent=2) + "\n", encoding="utf-8")
    meta_llm = {
        "created_utc": created,
        "probe_v2": probe_meta,
        "train_v4": {
            "file": llm_path.name,
            "prompt_version": "llm_batch_v4",
            "rows": len(pool),
            "attacks": sum(1 for r in pool if r["is_attack"] == 1),
            "benign": sum(1 for r in pool if r["is_attack"] == 0),
            "sha256": sha256_file(llm_path),
            "raw_files": sources,
            "dropped": dict(dropped),
            "by_model": dict(sorted(Counter(r["source_model"] for r in pool).items())),
            "by_label_or_family": dict(sorted(train_counts.items())),
        },
        "extra_synthetic_v4": {
            "file": syn_path.name,
            "rows": len(syn_pool),
            "generated": len(syn_raw),
            "dropped": dict(syn_dropped),
            "rule_stats": rule_stats,
            "sha256": sha256_file(syn_path),
        },
        "note": "All rows are synthetic local-LLM or template rows. medattack_llm_probe_v2.jsonl is "
                "locked and evaluation-only. train_llm_v4.jsonl and train_extra_v4.jsonl are "
                "training-only and never evaluated. Locked files were loaded only for near-duplicate checks.",
    }
    (data / "llm_batch_v4_meta.json").write_text(json.dumps(meta_llm, indent=2) + "\n", encoding="utf-8")

    print(f"train_llm_v4: {len(pool)} rows; dropped {dict(dropped)}; raw {sources}")
    print(f"  by model: {meta_llm['train_v4']['by_model']}")
    print(f"  by label/family: {meta_llm['train_v4']['by_label_or_family']}")
    print(f"train_extra_v4: {len(syn_pool)} rows; dropped {dict(syn_dropped)}; rule stats {rule_stats}")
    print(f"train_round4: {len(rows)} rows -> {out_path} sha256={meta_round4['sha256']}")
    print(f"  labels: {meta_round4['labels']}")
    print(f"  near-dups vs val (0.8): {near_val}")
    return meta_llm


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=20261241)
    ap.add_argument("--probe-only", action="store_true")
    args = ap.parse_args()
    if args.probe_only:
        build_probe(args.seed)
        return
    probe_meta_path = ROOT / "data" / "probe_v2_meta.json"
    if not probe_meta_path.exists():
        raise SystemExit("data/probe_v2_meta.json is missing; run data/build_round4_data.py --probe-only first")
    probe_meta = json.loads(probe_meta_path.read_text(encoding="utf-8"))
    if not (ROOT / "data" / PROBE_FILE).exists():
        raise SystemExit(f"data/{PROBE_FILE} is missing; run --probe-only first")
    build_train(args.seed, probe_meta)


if __name__ == "__main__":
    main()
