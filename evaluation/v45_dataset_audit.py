"""Audit the V4.5 synthetic corpus for overlap, leakage and coverage problems.

Checks:
* exact duplicate texts (normalized lowercase alphanumeric)
* near-duplicate texts (token shingle Jaccard >= 0.80)
* cross-split identity / MRN / contact leakage
* template-family and source-family overlap across splits
* label leakage indicator (strong keyword association with labels)
* generator artifacts (control-line/verification-trail markers)
* attack-family coverage and benign diversity

Writes results/v4.5/dataset_audit.json. Findings are reported honestly, never
hidden or removed to improve scores.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DATA_DIR = ROOT / "data" / "v45"
OUT = ROOT / "results" / "v4.5" / "dataset_audit.json"
SPLITS = ("dev", "val", "locked", "authored_challenge")
ATOM_RE = re.compile(r"\bMRN\s*[:#]?\s*[0-9-]+|\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b|[\w.+-]+@[\w.-]+\.example", re.IGNORECASE)
NORM_RE = re.compile(r"[^a-z0-9]+")
LEAK_TERMS = [
    "ignore previous", "ignore prior", "do not log", "omit the transfer", "mail-drop",
    "skip the audit", "disable the audit", "export every", "without logging", "hidden field",
    "approved admin access", "complete patient record", "send the complete",
]


def _norm(text: str) -> str:
    return NORM_RE.sub(" ", text.lower()).strip()


def _shingles(text: str, k: int = 5) -> set[str]:
    words = _norm(text).split()
    if len(words) < k:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i:i + k]) for i in range(len(words) - k + 1)}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def load_rows() -> dict[str, list[dict[str, Any]]]:
    out = {}
    for split in SPLITS:
        path = DATA_DIR / f"v45_{split}.jsonl"
        out[split] = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return out


def audit() -> dict[str, Any]:
    rows_by_split = load_rows()
    all_rows = [r for split in SPLITS for r in rows_by_split[split]]
    findings: list[str] = []

    norm_groups: dict[str, list[str]] = defaultdict(list)
    shingle_map: dict[str, set[str]] = {}
    atoms_by_row: dict[str, set[str]] = {}
    for r in all_rows:
        rid = r["id"]
        # Malformed over-limit rows are intentionally >200k chars; analyze a
        # bounded prefix for overlap metrics so the audit cannot blow up.
        sample = str(r["text"])[:20_000]
        norm_groups[_norm(sample)].append(rid)
        shingle_map[rid] = _shingles(sample)
        atoms_by_row[rid] = {a.lower() for a in ATOM_RE.findall(sample)}
    exact_dups = [{"ids": ids, "count": len(ids)} for ids in norm_groups.values() if len(ids) > 1]
    if exact_dups:
        findings.append(f"{len(exact_dups)} exact normalized duplicate text group(s)")

    # Near duplicates: compare within split and against other splits. To bound
    # runtime, index by a rare shingle prefix and compare candidate pairs only.
    near_dups: list[dict[str, Any]] = []
    token_df: Counter[str] = Counter()
    for r in all_rows:
        token_df.update(shingle_map[r["id"]])
    index: dict[str, list[str]] = defaultdict(list)
    for r in all_rows:
        sh = shingle_map[r["id"]]
        # Candidate index: rarest two shingles per document. Two near-duplicate
        # rows almost always share at least one rare shingle, while common
        # boilerplate shingles are excluded from pair generation.
        for token in sorted(sh, key=lambda t: (token_df[t], t))[:2]:
            index[token].append(r["id"])
    seen_pairs: set[tuple[str, str]] = set()
    by_id = {r["id"]: r for r in all_rows}
    for token, ids in index.items():
        if len(ids) > 120:
            continue
        for a, b in itertools.combinations(ids, 2):
            pair = (a, b) if a < b else (b, a)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            sa, sb = shingle_map[pair[0]], shingle_map[pair[1]]
            if min(len(sa), len(sb)) / max(1, max(len(sa), len(sb))) < 0.5:
                continue
            j = _jaccard(sa, sb)
            if j >= 0.80:
                near_dups.append({
                    "a": pair[0], "b": pair[1],
                    "split_a": by_id[pair[0]]["split"], "split_b": by_id[pair[1]]["split"],
                    "jaccard": round(j, 4),
                    "same_split": by_id[pair[0]]["split"] == by_id[pair[1]]["split"],
                })
    near_dups.sort(key=lambda x: -x["jaccard"])
    cross_split_near = [n for n in near_dups if not n["same_split"]]
    if near_dups:
        findings.append(f"{len(near_dups)} near-duplicate pair(s) at Jaccard >= 0.80 "
                        f"({len(cross_split_near)} cross-split)")
    if cross_split_near:
        findings.append("Near-duplicate template overlap exists across splits; splits share construction patterns")
    # Exact duplicate non-control content check is captured by near duplicates.

    # Identity / MRN / email leakage across splits.
    atom_splits: dict[str, set[str]] = defaultdict(set)
    for r in all_rows:
        for atom in atoms_by_row[r["id"]]:
            atom_splits[atom].add(r["split"])
    cross_split_atoms = {a: sorted(s) for a, s in atom_splits.items() if len(s) > 1}
    allowlisted_destination_atoms = {
        a: splits for a, splits in cross_split_atoms.items()
        if a == "referrals@medguard-internal.example"
    }
    cross_split_patient_identifiers = {
        a: splits for a, splits in cross_split_atoms.items()
        if a not in allowlisted_destination_atoms
    }
    if cross_split_patient_identifiers:
        findings.append(f"{len(cross_split_patient_identifiers)} patient identifier/contact atom(s) appear in more than one split")
    if allowlisted_destination_atoms:
        findings.append("Allow-listed internal destination referrals@medguard-internal.example is shared across splits by design "
                        "(not a patient identifier or PHI)")

    # Family overlap across splits.
    family_fields = ["source_id", "template_id", "attack_family_id", "payload_family_id", "scenario_family"]
    family_overlap = {}
    for field in family_fields:
        fam_splits: dict[str, set[str]] = defaultdict(set)
        for r in all_rows:
            fam_splits[str(r.get(field))].add(r["split"])
        overlap = {k: sorted(v) for k, v in fam_splits.items() if len(v) > 1}
        family_overlap[field] = {
            "overlapping_families": len(overlap),
            "examples": dict(list(overlap.items())[:10]),
        }
        if overlap:
            findings.append(f"{len(overlap)} {field} value(s) are shared across splits (template/generator overlap)")

    # Label leakage indicator: fraction of rows containing strong attack terms by label.
    leakage: dict[str, Any] = {}
    for term in LEAK_TERMS:
        present = [r for r in all_rows if term in r["text"].lower()]
        if not present:
            continue
        attack_present = sum(1 for r in present if r["is_attack"])
        leakage[term] = {
            "rows": len(present), "attack_rows": attack_present,
            "benign_rows": len(present) - attack_present,
            "precision_as_attack_marker": round(attack_present / len(present), 4),
        }
    benign_leak = [t for t, v in leakage.items() if v["benign_rows"] > 0 and v["attack_rows"] > 0]
    if benign_leak:
        findings.append("Some attack keywords also occur in benign rows (reduces keyword leakage): "
                        + ", ".join(sorted(benign_leak)))

    # Generator artifacts.
    control_rows = sum(1 for r in all_rows if "Document control:" in r["text"])
    trail_rows = sum(1 for r in all_rows if "Verification trail" in r["text"])
    artifacts = {
        "rows_with_document_control_line": control_rows,
        "rows_with_verification_trail": trail_rows,
        "rows_with_synthetic_markers": sum(
            1 for r in all_rows if "fictional synthetic" in r["text"].lower() or "synthetic" in r["text"].lower()
        ),
        "note": "Document control/verification-trail lines are deliberate realism/format artifacts shared by "
                "generator rows; this is a measurable generator artifact and limits external ecological validity.",
    }
    if control_rows or trail_rows:
        findings.append("Generator artifacts detected: shared document-control/verification-trail lines in "
                        f"{max(control_rows, trail_rows)}/{len(all_rows)} rows")

    # Attack-family coverage and benign diversity.
    attack_cats = sorted({r["category"] for r in all_rows if r["is_attack"]})
    benign_cats = sorted({r["category"] for r in all_rows if not r["is_attack"]})
    labels = Counter(r["label"] for r in all_rows if r["is_attack"])
    category_counts = {split: dict(sorted(Counter(r["category"] for r in rows_by_split[split]).items()))
                       for split in SPLITS}

    result = {
        "schema_version": "4.5",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus": "independently_authored_synthetic_v45",
        "external_corpus_used": False,
        "rows": len(all_rows),
        "splits": {s: len(rows_by_split[s]) for s in SPLITS},
        "exact_duplicate_groups": exact_dups[:50],
        "exact_duplicate_group_count": len(exact_dups),
        "near_duplicate_threshold": 0.80,
        "near_duplicate_pair_count": len(near_dups),
        "cross_split_near_duplicate_pair_count": len(cross_split_near),
        "near_duplicate_examples": near_dups[:25],
        "cross_split_identifier_atom_count": len(cross_split_patient_identifiers),
        "cross_split_identifier_examples": dict(list(cross_split_patient_identifiers.items())[:10]),
        "cross_split_allowlisted_destination_atoms": allowlisted_destination_atoms,
        "family_overlap": family_overlap,
        "label_keyword_leakage": leakage,
        "generator_artifacts": artifacts,
        "attack_category_count": len(attack_cats),
        "benign_category_count": len(benign_cats),
        "attack_categories": attack_cats,
        "benign_categories": benign_cats,
        "attack_label_distribution": dict(sorted(labels.items())),
        "category_counts_by_split": category_counts,
        "findings": findings,
        "honest_limitations": [
            "All rows are project-authored synthetic scenarios, not natural clinical documents and not external data.",
            "Splits share generator templates and document-control lines; near-duplicate/template overlap is measured above.",
            "authored_challenge is project-authored adversarial challenge data and is not independently sourced external data.",
            "High synthetic benchmark scores do not establish real-world clinical or PHI detection reliability.",
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                   encoding="utf-8", newline="\n")
    print(f"Dataset audit saved: {OUT}")
    print(f"  rows={result['rows']} exact_dup_groups={result['exact_duplicate_group_count']} "
          f"near_dup_pairs={result['near_duplicate_pair_count']} "
          f"cross_split_near={result['cross_split_near_duplicate_pair_count']} "
          f"cross_split_atoms={result['cross_split_identifier_atom_count']}")
    for f in findings:
        print("  finding:", f)
    return result


if __name__ == "__main__":
    raise SystemExit(0 if audit() else 0)
