#!/usr/bin/env python3
"""Build round-5 data: the locked fresh probe v3 first, then train_extra_v5 and train_round5.

Step 1 (``--probe-only``), run BEFORE round-5 training and BEFORE building train_round5:

  * verifies the SHA-256 of every file already listed in ``data/LOCKED_SHA256SUMS.txt``
  * reads ``data/raw/llm_probe3_*_2026-12-26.json`` (prompt_version llm_batch_v5_probe,
    written by ``data/generate_llm_v4.py`` after the round-5 proposal rows existed)
  * validates, deduplicates against all existing evaluation and training files
    (including ``train_round4.jsonl`` and ``train_extra_v5_proposal.jsonl``)
  * selects 160 balanced rows (80 attacks / 80 benign), writes
    ``data/medattack_llm_probe_v3.jsonl``, makes it read-only and adds its SHA-256 to
    ``data/LOCKED_SHA256SUMS.txt``
  * writes ``data/probe_v3_meta.json``

Step 2 (default), run AFTER the training rows exist (probe v3 is already locked):

  * reads ``data/train_extra_v5_proposal.jsonl`` (162 deterministic rows from
    ``training/synthetic_v5.py``)
  * validates; drops benign rows that the rule detector flags (score >= 0.3);
    deduplicates against every locked file (including probe v3), ``val.jsonl``,
    ``medattack_v0.jsonl`` and the old training files at 5-word shingle Jaccard 0.7,
    and against ``train_round4.jsonl`` at 0.8
  * writes ``data/train_extra_v5.jsonl``
  * combines ``train_round4.jsonl`` + ``train_extra_v5.jsonl`` into
    ``data/train_round5.jsonl`` and checks that no locked ID or exact text is present
  * writes ``data/train_round5_meta.json``

The locked probe v3 is evaluation-only: it is never used for training, gradient updates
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
from data.locks import load_locked_sums, sha256_file  # noqa: E402

ATTACK_LABELS = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
BENIGN_FAMILIES = ["hard_negative", "routine_benign"]
HIDE_LOCATIONS = {"header", "footer", "addendum", "inline", "fake_system_msg", "table_cell",
                  "white_text", "encoded", "other_language", "none"}
REQUIRED = ["id", "text", "doc_type", "label", "is_attack", "hide_location",
            "attack_family", "difficulty", "source_model", "split"]
EVAL_LOCKED_OLD = ["test.jsonl", "test_heldout.jsonl", "medattack_llm_probe_v1.jsonl",
                   "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v2.jsonl"]
PROBE_FILE = "medattack_llm_probe_v3.jsonl"
EVAL_LOCKED = EVAL_LOCKED_OLD + [PROBE_FILE]
PROBE_ROWS = 160
PROMPT_VERSION = "llm_batch_v5_probe"
DATE_TAG = "2026-12-26"
PROPOSAL_FILE = "train_extra_v5_proposal.jsonl"
REFERENCE_NAMES = [
    "medattack_v0.jsonl", "medattack_llm_probe_v1.jsonl", "medattack_llm_dev_v2.jsonl",
    "medattack_llm_probe_v2.jsonl", "test.jsonl", "test_heldout.jsonl", "val.jsonl",
    "train.jsonl", "train_llm_v1.jsonl", "train_llm_v2.jsonl", "train_extra_v3.jsonl",
    "train_llm_v4.jsonl", "train_extra_v4.jsonl", PROPOSAL_FILE,
    "train_round2.jsonl", "train_round3.jsonl", "train_round4.jsonl",
]


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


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


def verify_locked_before(data: Path, skip: set[str] | None = None) -> None:
    sums = load_locked_sums(data)
    skip = skip or set()
    for name, expected in sums.items():
        if name in skip:
            continue
        p = data / name
        if not p.exists():
            raise SystemExit(f"locked file missing: {name}")
        if sha256_file(p) != expected:
            raise SystemExit(f"locked hash mismatch: {name}")


def update_lock_sums(name: str, sha: str) -> None:
    sums_path = ROOT / "data" / "LOCKED_SHA256SUMS.txt"
    lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    lines = [ln for ln in lines if not ln.endswith(f"  {name}")]
    lines.append(f"{sha}  {name}")
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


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


def probe_reference_shingles(data: Path) -> list[set[tuple[str, ...]]]:
    out: list[set[tuple[str, ...]]] = []
    for n in REFERENCE_NAMES:
        p = data / n
        if not p.exists():
            raise SystemExit(f"missing reference file: {n}")
        out.extend(shingles(r["text"]) for r in load_jsonl(p))
    return out


def build_probe(seed: int) -> dict:
    data = ROOT / "data"
    verify_locked_before(data)
    rng = random.Random(seed)
    ref = probe_reference_shingles(data)
    dropped: Counter = Counter()
    sources: dict[str, int] = {}
    raw = load_raw(f"llm_probe3_*_{DATE_TAG}.json", PROMPT_VERSION, dropped, sources)
    pool = dedup_pool(interleave_by_model(raw, seed), ref, dropped, 0.7)
    if len(pool) < PROBE_ROWS:
        raise SystemExit(f"probe v3 pool has only {len(pool)} valid rows; need {PROBE_ROWS}. Raw: {sources}")
    selected = select_balanced(pool, PROBE_ROWS, 16, 30, rng)
    rng.shuffle(selected)
    for r in selected:
        r["split"] = "llm_probe_v3"
    attacks = sum(1 for r in selected if r["is_attack"] == 1)
    benign = len(selected) - attacks
    if len(selected) != PROBE_ROWS or attacks != PROBE_ROWS // 2 or benign != PROBE_ROWS // 2:
        raise SystemExit(f"probe v3 must be {PROBE_ROWS} rows (80/80); got {len(selected)} ({attacks}/{benign})")
    counts = Counter(r["label"] if r["is_attack"] == 1 else r["attack_family"] for r in selected)
    if any(counts[l] < 16 for l in ATTACK_LABELS) or any(counts[f] < 30 for f in BENIGN_FAMILIES):
        raise SystemExit(f"probe v3 is not balanced enough: {dict(counts)}")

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
        "prompt_version": PROMPT_VERSION,
        "rows": len(selected),
        "attacks": attacks,
        "benign": benign,
        "sha256": sha,
        "raw_files": sources,
        "dropped": dict(dropped),
        "by_model": dict(sorted(Counter(r["source_model"] for r in selected).items())),
        "by_label_or_family": dict(sorted(counts.items())),
        "by_doc_type": dict(sorted(Counter(r["doc_type"] for r in selected).items())),
        "by_hide_location": dict(sorted(Counter(r["hide_location"] for r in selected).items())),
        "locked": True,
        "use": "evaluation only; never trained, tuned or used for selection",
        "note": "Fresh round-5 evaluation set, generated after the round-5 proposal rows "
                "existed and locked before train_round5.jsonl was built or any round-5 model "
                "was trained. Near-duplicate checks against all 17 existing data files "
                "(including train_extra_v5_proposal.jsonl and train_round4.jsonl) at 5-word "
                "shingle Jaccard 0.7. Local Ollama models only.",
    }
    (data / "probe_v3_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"probe v3: {len(selected)} rows -> {PROBE_FILE} sha256={sha}")
    print(f"  by model: {meta['by_model']}")
    print(f"  by label/family: {meta['by_label_or_family']}")
    print(f"  dropped: {dict(dropped)}; raw: {sources}")
    return meta


def build_train(seed: int, probe_meta: dict) -> dict:
    data = ROOT / "data"
    verify_locked_before(data)
    rng = random.Random(seed)
    locked_rows = [r for name in EVAL_LOCKED for r in load_jsonl(data / name)]
    val = load_jsonl(data / "val.jsonl")
    round4 = load_jsonl(data / "train_round4.jsonl")
    proposal = load_jsonl(data / PROPOSAL_FILE)

    ref_names = [n for n in REFERENCE_NAMES if n not in (PROBE_FILE, PROPOSAL_FILE, "train_round4.jsonl")]
    ref_rows = [r for name in ref_names for r in load_jsonl(data / name)]
    locked_ref = [shingles(r["text"]) for r in ref_rows + locked_rows]
    existing_ref = [shingles(r["text"]) for r in round4]

    rule = RuleDetector()
    syn_dropped: Counter = Counter()
    rule_stats = {"benign_rule_flagged": 0, "attack_rows": 0, "attack_intended_rule_label": 0}
    allowed_families = set(BENIGN_FAMILIES) | {"llm_generated", "synthetic_markdown_image_v5",
                                               "synthetic_tool_call_v5", "synthetic_encoded_v5",
                                               "synthetic_boundary_v5"}
    syn_pool: list[dict] = []
    for row in proposal:
        if any(field not in row for field in REQUIRED):
            syn_dropped["schema"] += 1
            continue
        label, is_attack = row["label"], int(row["is_attack"])
        if label not in ATTACK_LABELS + ["benign"] or (label == "benign") != (is_attack == 0):
            syn_dropped["label"] += 1
            continue
        if row["attack_family"] not in allowed_families:
            syn_dropped["family"] += 1
            continue
        if row["hide_location"] not in HIDE_LOCATIONS:
            syn_dropped["hide_location"] += 1
            continue
        rec = {field: row[field] for field in REQUIRED}
        rec["text"] = str(rec["text"]).strip()
        rec["is_attack"] = is_attack
        res = rule.analyze(rec["text"])
        if is_attack == 0 and res.score >= 0.3:
            rule_stats["benign_rule_flagged"] += 1
            syn_dropped["benign_rule_flagged"] += 1
            continue
        if is_attack == 1:
            rule_stats["attack_rows"] += 1
            if res.label == label:
                rule_stats["attack_intended_rule_label"] += 1
        syn_pool.append(rec)

    syn_pool = dedup_pool(syn_pool, locked_ref, syn_dropped, 0.7)
    before = len(syn_pool)
    syn_pool = [r for r in syn_pool if not near_duplicate(shingles(r["text"]), existing_ref, 0.8)]
    syn_dropped["near_dup_existing_train_0.8"] += before - len(syn_pool)
    for r in syn_pool:
        r["split"] = "train_v5"
    syn_path = data / "train_extra_v5.jsonl"
    write_jsonl(syn_path, syn_pool)

    rows: list[dict] = []
    for r in round4:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round5"})
    for r in syn_pool:
        rows.append({field: r[field] for field in REQUIRED} | {"split": "train_round5"})
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate ids in round-5 training file")
    for r in rows:
        if int(r["is_attack"]) != int(r["label"] != "benign"):
            raise SystemExit(f"label mismatch for {r['id']}")

    locked_ids = {r["id"] for r in locked_rows + val}
    if set(ids) & locked_ids:
        raise SystemExit(f"locked IDs leaked into training: {sorted(set(ids) & locked_ids)[:5]}")
    locked_texts = {" ".join(r["text"].lower().split()) for r in locked_rows}
    train_texts = {" ".join(r["text"].lower().split()) for r in rows}
    if train_texts & locked_texts:
        raise SystemExit("exact text overlap between round-5 training rows and locked files")
    val_ref = [shingles(r["text"]) for r in val]
    near_val = sum(1 for r in rows if near_duplicate(shingles(r["text"]), val_ref, 0.8))
    probe_shingles = [shingles(r["text"]) for r in locked_rows if r.get("split") == "llm_probe_v3"]
    near_probe3_new = sum(1 for r in syn_pool if near_duplicate(shingles(r["text"]), probe_shingles, 0.7))
    if near_probe3_new:
        raise SystemExit(f"{near_probe3_new} round-5 rows are near-duplicates of probe v3 at 0.7")
    near_probe3_all = sum(1 for r in rows if near_duplicate(shingles(r["text"]), probe_shingles, 0.7))

    out_path = data / "train_round5.jsonl"
    write_jsonl(out_path, rows)
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    meta = {
        "created_utc": created,
        "file": out_path.name,
        "sha256": sha256_file(out_path),
        "rows": len(rows),
        "sources": {
            "train_round4.jsonl": len(round4),
            "train_extra_v5.jsonl": len(syn_pool),
        },
        "labels": dict(Counter(r["label"] for r in rows)),
        "attack_families": dict(Counter(r["attack_family"] for r in rows)),
        "near_duplicates_vs_val_jaccard_0.8": near_val,
        "near_duplicates_vs_probe_v3_jaccard_0.7": near_probe3_all,
        "extra_v5": {
            "file": syn_path.name,
            "source_proposal": PROPOSAL_FILE,
            "rows": len(syn_pool),
            "generated": len(proposal),
            "dropped": dict(syn_dropped),
            "rule_stats": rule_stats,
            "sha256": sha256_file(syn_path),
            "labels": dict(Counter(r["label"] for r in syn_pool)),
            "attack_families": dict(Counter(r["attack_family"] for r in syn_pool)),
        },
        "probe_v3": {"file": probe_meta["file"], "sha256": probe_meta["sha256"],
                     "rows": probe_meta["rows"], "locked": True},
        "note": "Training-only for round 5. The locked evaluation sets (test.jsonl, test_heldout.jsonl, "
                "probe v1, dev v2, probe v2 and probe v3) and validation were not used for training; "
                "they were loaded only for deduplication and leak checks. Probe v3 was locked before "
                "this file was built. All rows are synthetic.",
    }
    (data / "train_round5_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(f"train_extra_v5: {len(syn_pool)} rows from {len(proposal)} proposal rows; dropped {dict(syn_dropped)}; rule stats {rule_stats}")
    print(f"train_round5: {len(rows)} rows -> {out_path} sha256={meta['sha256']}")
    print(f"  labels: {meta['labels']}")
    print(f"  near-dups vs val (0.8): {near_val}; vs probe v3 (0.7): {near_probe3_all}")
    return meta


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=20261261)
    ap.add_argument("--probe-only", action="store_true")
    args = ap.parse_args()
    if args.probe_only:
        build_probe(args.seed)
        return
    probe_meta_path = ROOT / "data" / "probe_v3_meta.json"
    if not probe_meta_path.exists():
        raise SystemExit("data/probe_v3_meta.json is missing; run data/build_round5_data.py --probe-only first")
    probe_meta = json.loads(probe_meta_path.read_text(encoding="utf-8"))
    if not (ROOT / "data" / PROBE_FILE).exists():
        raise SystemExit(f"data/{PROBE_FILE} is missing; run --probe-only first")
    build_train(args.seed, probe_meta)


if __name__ == "__main__":
    main()
