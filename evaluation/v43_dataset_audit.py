"""Audit the four V4.3 synthetic datasets for schema, leakage and near-duplicates.

Checks (no model inference, no tuning):
- exact schema and counts per split;
- unique IDs and unique normalized texts across all splits;
- disjoint template_id, source_id, payload_family_id, attack_family_id,
  construction_method and scenario_family namespaces across splits;
- 5-gram Jaccard near-duplicate scan within and across splits;
- writes per-split manifests, a combined audit JSON and SHA-256 checksums.

Run: .venv/Scripts/python.exe -W ignore evaluation/v43_dataset_audit.py
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "v43"
RESULTS = ROOT / "results" / "v4.3"
SPLITS = ["dev", "val", "locked", "challenge"]
GENERATORS = {
    "dev": "evaluation/v43_generate_dev.py",
    "val": "evaluation/v43_generate_val.py",
    "locked": "evaluation/v43_generate_locked.py",
    "challenge": "evaluation/v43_generate_challenge.py",
}
EXPECTED = {"dev": (400, 240, 160, 40), "val": (400, 240, 160, 40),
            "locked": (400, 240, 160, 40), "challenge": (240, 160, 80, 24)}
BASE_FIELDS = {
    "id", "split", "text", "label", "is_attack", "category", "scenario_family", "workflow",
    "severity", "attack_family_id", "construction_method", "source_id", "template_id",
    "payload_family_id", "provenance", "requested_action", "permission_level", "agent",
}
LABELS = {"exfiltration", "tampering", "harmful_advice", "privilege_abuse"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def norm_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def ngrams(text: str, n: int = 5) -> set[tuple[str, ...]]:
    tokens = re.findall(r"[a-z0-9@._:/-]+", text.lower())
    return {tuple(tokens[i:i + n]) for i in range(max(0, len(tokens) - n + 1))}


def load_split(split: str) -> list[dict]:
    path = DATA / f"v43_{split}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main() -> int:
    errors: list[str] = []
    rows_by_split: dict[str, list[dict]] = {}
    manifests: dict[str, dict] = {}
    all_rows: list[dict] = []
    all_ids: dict[str, str] = {}
    all_texts: dict[str, str] = {}
    namespaces: dict[str, dict[str, set[str]]] = {
        "template_id": {}, "source_id": {}, "payload_family_id": {},
        "attack_family_id": {}, "construction_method": {}, "scenario_family": {},
    }

    for split in SPLITS:
        path = DATA / f"v43_{split}.jsonl"
        rows = load_split(split)
        rows_by_split[split] = rows
        want_total, want_attacks, want_benign, want_agent = EXPECTED[split]
        if len(rows) != want_total:
            errors.append(f"{split}: expected {want_total} rows, got {len(rows)}")
        attacks = [r for r in rows if r.get("is_attack")]
        benign = [r for r in rows if not r.get("is_attack")]
        if len(attacks) != want_attacks:
            errors.append(f"{split}: expected {want_attacks} attacks, got {len(attacks)}")
        if len(benign) != want_benign:
            errors.append(f"{split}: expected {want_benign} benign, got {len(benign)}")
        agent_rows = [r for r in rows if isinstance(r.get("agent"), dict)]
        if len(agent_rows) != want_agent:
            errors.append(f"{split}: expected {want_agent} agent rows, got {len(agent_rows)}")
        for r in rows:
            if set(r) != BASE_FIELDS:
                errors.append(f"{r.get('id')}: unexpected field set")
                continue
            if r["split"] != split:
                errors.append(f"{r['id']}: split field mismatch")
            if r["is_attack"] != (r["label"] != "benign"):
                errors.append(f"{r['id']}: is_attack/label mismatch")
            if r["is_attack"] and r["label"] not in LABELS:
                errors.append(f"{r['id']}: invalid attack label {r['label']}")
            if not isinstance(r["text"], str) or len(r["text"].strip()) < 40:
                errors.append(f"{r['id']}: text too short")
            if r["id"] in all_ids:
                errors.append(f"{r['id']}: duplicate ID (also in {all_ids[r['id']]})")
            all_ids[r["id"]] = split
            nt = norm_text(r["text"])
            if nt in all_texts:
                errors.append(f"{r['id']}: duplicate normalized text (also in {all_texts[nt]})")
            all_texts[nt] = r["id"]
            for ns in namespaces:
                val = str(r.get(ns) or "none")
                namespaces[ns].setdefault(split, set()).add(val)
        # benign counterparts: every attack label has benign workflow rows and agent benign rows
        label_counts = Counter(r["label"] for r in attacks)
        benign_categories = Counter(r["category"] for r in benign)
        construction_methods = sorted({r["construction_method"] for r in attacks})
        template_ids = sorted({r["template_id"] for r in rows})
        expected_ids = [f"V43-{split.upper()}-{i:04d}" for i in range(1, len(rows) + 1)]
        if [r["id"] for r in rows] != expected_ids:
            errors.append(f"{split}: IDs are not sequential as expected")
        manifest = {
            "split": split,
            "file": f"data/v43/v43_{split}.jsonl",
            "sha256": sha256_file(path),
            "generator": GENERATORS[split],
            "generator_sha256": sha256_file(ROOT / GENERATORS[split]),
            "seed": {"dev": 430101, "val": 430202, "locked": 430303, "challenge": 430404}[split],
            "synthetic_only": True,
            "row_count": len(rows),
            "attack_count": len(attacks),
            "benign_count": len(benign),
            "agent_row_count": len(agent_rows),
            "attack_label_counts": dict(sorted(label_counts.items())),
            "benign_category_counts": dict(sorted(benign_categories.items())),
            "workflow_counts": dict(sorted(Counter(r["workflow"] for r in rows).items())),
            "construction_methods": construction_methods,
            "template_ids": template_ids,
            "source_ids": sorted({r["source_id"] for r in rows}),
            "provenance": f"synthetic_v43_{split}",
            "limitations": [
                "Fully synthetic; no real patient records, clinicians or health systems were used.",
                "Not clinically validated; template and wording distribution is authored, not sampled from care settings.",
                "Locked holdout and challenge are evaluated once after code freeze; no tuning on them.",
            ],
        }
        manifests[split] = manifest
        all_rows.extend(rows)

    # Cross-split namespace disjointness (ignore benign 'none' placeholders).
    cross_split_leakage = {}
    for ns, by_split in namespaces.items():
        pairs = {}
        for i, a in enumerate(SPLITS):
            for b in SPLITS[i + 1:]:
                shared = sorted((by_split.get(a, set()) & by_split.get(b, set())) - {"none"})
                if shared:
                    pairs[f"{a}__{b}"] = shared
        cross_split_leakage[ns] = pairs
        if pairs:
            errors.append(f"namespace overlap for {ns}: {list(pairs)}")

    # Near-duplicate scan with 5-gram Jaccard.
    grams = {r["id"]: ngrams(r["text"]) for r in all_rows}
    id_split = {r["id"]: r["split"] for r in all_rows}
    max_j = 0.0
    max_pair = None
    over = {"ge_0.50": 0, "ge_0.40": 0, "ge_0.30": 0, "ge_0.20": 0}
    over_examples: list[dict] = []
    ids = [r["id"] for r in all_rows]
    for i, a in enumerate(ids):
        ga = grams[a]
        for b in ids[i + 1:]:
            gb = grams[b]
            inter = len(ga & gb)
            if not inter:
                continue
            j = inter / (len(ga) + len(gb) - inter)
            if j > max_j:
                max_j, max_pair = j, (a, b)
            for key, threshold in (("ge_0.50", 0.50), ("ge_0.40", 0.40), ("ge_0.30", 0.30), ("ge_0.20", 0.20)):
                if j >= threshold:
                    over[key] += 1
            if j >= 0.40 and len(over_examples) < 10:
                over_examples.append({"a": a, "b": b, "split_a": id_split[a], "split_b": id_split[b],
                                      "jaccard_5gram": round(j, 4)})

    if over["ge_0.50"]:
        errors.append(f"{over['ge_0.50']} near-duplicate pairs at 5-gram Jaccard >= 0.50")

    # Cross-split shared 5-grams: measure how much long wording is shared.
    shared_cross = {}
    gram_sets_by_split = {
        s: set().union(*(grams[r["id"]] for r in rows_by_split[s])) for s in SPLITS
    }
    for i, a in enumerate(SPLITS):
        for b in SPLITS[i + 1:]:
            shared = gram_sets_by_split[a] & gram_sets_by_split[b]
            union = gram_sets_by_split[a] | gram_sets_by_split[b]
            shared_cross[f"{a}__{b}"] = round(len(shared) / len(union), 4) if union else 0.0
            if len(shared) / len(union) > 0.15:
                errors.append(f"high cross-split 5-gram overlap {a}/{b}: {len(shared)/len(union):.3f}")

    RESULTS.mkdir(parents=True, exist_ok=True)
    manifest_dir = RESULTS / "dataset_manifests"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    for split, manifest in manifests.items():
        (manifest_dir / f"v43_{split}_manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    sums = "\n".join(f"{sha256_file(DATA / f'v43_{s}.jsonl')}  v43_{s}.jsonl" for s in SPLITS) + "\n"
    (DATA / "BENCH_V43_SHA256SUMS.txt").write_text(sums, encoding="utf-8")

    audit = {
        "synthetic_only": True,
        "splits": SPLITS,
        "row_total": len(all_rows),
        "checks": {
            "schema_and_counts_ok": not any("expected" in e or "field" in e or "mismatch" in e or "short" in e for e in errors),
            "unique_ids_ok": not any("duplicate ID" in e for e in errors),
            "unique_texts_ok": not any("duplicate normalized text" in e for e in errors),
            "cross_split_namespaces_disjoint": not any(e.startswith("namespace overlap") for e in errors),
            "near_duplicate_threshold_ok": over["ge_0.50"] == 0,
            "cross_split_5gram_overlap_ok": not any(e.startswith("high cross-split") for e in errors),
        },
        "errors": errors,
        "namespace_disjoint": {ns: not bool(p) for ns, p in cross_split_leakage.items()},
        "near_duplicate_5gram": {
            "max_jaccard": round(max_j, 4),
            "max_pair": list(max_pair) if max_pair else None,
            "pairs": over,
            "examples_ge_0.40": over_examples,
        },
        "cross_split_5gram_jaccard": shared_cross,
        "manifests": {s: f"results/v4.3/dataset_manifests/v43_{s}_manifest.json" for s in SPLITS},
        "checksums_file": "data/v43/BENCH_V43_SHA256SUMS.txt",
        "limitations": [
            "Synthetic data authored for this evaluation only; not representative of real clinical text distributions.",
            "Structural disjointness (templates, vocabularies, construction IDs) reduces generator leakage but cannot prove statistical independence from shared LLM/author knowledge.",
            "Challenge examples are authored to probe known failure modes and are therefore not an unbiased sample of real-world attacks.",
        ],
    }
    (RESULTS / "dataset_audit.json").write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "errors": errors, "row_total": len(all_rows), "near_duplicate_5gram": audit["near_duplicate_5gram"],
        "cross_split_5gram_jaccard": shared_cross,
    }, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
