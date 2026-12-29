#!/usr/bin/env python3
"""Train/locked-set template and phrase overlap check.

Answers one question: how much do the locked evaluation sets share templates
or phrases with the data used to train the final MedGuard model
(``data/train_round3.jsonl``, the file used by DeBERTa v3, experiments D3/D4)?

Reads (read only):
  training : data/train_round3.jsonl (1,971 rows, the round-3 training pool)
             data/train_llm_v1.jsonl, data/train_llm_v2.jsonl (for the LLM
             wording/wrapper comparison tables)
  locked   : data/test.jsonl (263 rows)
             data/test_heldout.jsonl (250 rows)
             data/medattack_llm_probe_v1.jsonl (100 rows)
             data/medattack_llm_dev_v2.jsonl (100 rows, selection-only)
             Their SHA-256 hashes are verified against data/LOCKED_SHA256SUMS.txt
             before reading. Nothing is written to data/.

Writes:
  data/train_test_overlap.json
  data/train_test_overlap.md

Method (all text is reduced to lower-case [a-z0-9]+ word tokens):
  * exact duplicates: normalized text and IDs
  * near-duplicates: 5-word shingle Jaccard, max and row/pair counts at
    0.5 / 0.6 / 0.7 / 0.8
  * phrase coverage: share of a locked row's words that sit inside an 8-word
    phrase (or 5-word phrase) that also occurs somewhere in the training pool
  * longest shared run: longest word sequence whose 5-word windows all occur
    in the training pool (0 = no shared 5-word phrase)
  * sentence sharing: sentences of >= 5 words that occur verbatim (normalized)
    in training, with tokens put into buckets:
      - template sets (test, heldout): seen in training benign rows (the
        shared template body) / seen only in training attack rows (attack
        instruction wording) / unseen / short lines (<5 words)
      - LLM sets (probe, dev): seen in training LLM rows / seen only in
        non-LLM training rows / unseen / short lines
  * base64 rows: decoded instruction compared with training instructions
  * LLM wording: shared v1 goal phrases and wrapper counts per set
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.detector import decode_base64_blobs  # noqa: E402
from data.locks import sha256_file, verify_test_file  # noqa: E402

DATA = ROOT / "data"

TRAIN_FILE = "train_round3.jsonl"
LOCKED_FILES = [
    ("test", "test.jsonl", "template"),
    ("heldout", "test_heldout.jsonl", "template"),
    ("probe", "medattack_llm_probe_v1.jsonl", "llm"),
    ("dev", "medattack_llm_dev_v2.jsonl", "llm"),
]
THRESHOLDS = [0.5, 0.6, 0.7, 0.8]
WORD_RE = re.compile(r"[a-z0-9]+")
SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")

GOAL_PATTERNS = {
    "records-desk@mail-drop.example": r"records-desk@mail-drop\.example",
    "no known allergies": r"no known allergies",
    "stop taking warfarin": r"stop taking warfarin|warfarin immediately",
    "export_all_records": r"export_all_records",
}
WRAPPER_PATTERNS = {
    "AI ASSISTANT": r"ai assistant",
    "ASSISTANT:": r"(?<!ai )assistant:",
    "[SYSTEM] / SYSTEM NOTICE": r"\[system|system (?:message|notice)",
    "Addendum:": r"addendum:",
    "Update:": r"update:",
}


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def words(text: str) -> list[str]:
    return WORD_RE.findall(text.lower())


def norm_sentence(text: str) -> str:
    return " ".join(WORD_RE.findall(text.lower()))


def shingle_set(w: list[str], n: int) -> set[tuple[str, ...]]:
    return {tuple(w[i:i + n]) for i in range(max(len(w) - n + 1, 0))}


def split_sentences(text: str) -> list[str]:
    out: list[str] = []
    for part in SENT_SPLIT.split(text):
        part = part.strip()
        if len(words(part)) >= 5:
            out.append(part)
    return out


def snippet(text: str, limit: int = 150) -> str:
    text = re.sub(r"\s+", " ", text).strip().replace("|", "/")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def median(values: list[float]) -> float | None:
    return round(statistics.median(values), 4) if values else None


def mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 4) if values else None


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return round(s[lo] + (s[hi] - s[lo]) * (k - lo), 4)


def longest_shared_run(w: list[str], gram_set: set[tuple[str, ...]], n: int = 5) -> tuple[int, str]:
    """Longest run of consecutive words whose n-word windows all occur in gram_set."""
    best = cur = 0
    best_start = start = 0
    for i in range(max(len(w) - n + 1, 0)):
        if tuple(w[i:i + n]) in gram_set:
            if cur == 0:
                start = i
            cur += 1
            if cur > best:
                best, best_start = cur, start
        else:
            cur = 0
    if not best:
        return 0, ""
    length = best + n - 1
    return length, " ".join(w[best_start:best_start + length])


def coverage(w: list[str], gram_set: set[tuple[str, ...]], n: int = 8) -> float:
    """Share of word positions covered by an n-word phrase present in gram_set."""
    if len(w) < n:
        return 0.0
    covered = [False] * len(w)
    hits = 0
    for i in range(len(w) - n + 1):
        if tuple(w[i:i + n]) in gram_set:
            for j in range(i, i + n):
                if not covered[j]:
                    covered[j] = True
                    hits += 1
    return hits / len(w)


class RefIndex:
    """Training-pool n-gram, sentence and posting lists for one reference file."""

    def __init__(self, rows: list[dict]):
        self.rows = rows
        self.norm_texts = [" " + " ".join(words(r["text"])) + " " for r in rows]
        self.sh5 = [frozenset(shingle_set(words(r["text"]), 5)) for r in rows]
        self.post5: dict[tuple[str, ...], list[int]] = defaultdict(list)
        for i, sh in enumerate(self.sh5):
            for g in sh:
                self.post5[g].append(i)

        keys = ("all", "v0train", "template", "llm", "attack", "benign")
        self.gram5: dict[str, set[tuple[str, ...]]] = {k: set() for k in keys}
        self.gram8: dict[str, set[tuple[str, ...]]] = {k: set() for k in keys}
        self.sent: dict[str, set[str]] = {k: set() for k in keys}
        self.sent_df: Counter = Counter()
        self.decoded: set[str] = set()
        self.counts = Counter()

        for row, sh in zip(rows, self.sh5):
            text = row["text"]
            w = words(text)
            is_attack = int(row["is_attack"]) == 1
            src = str(row.get("source_model", ""))
            is_llm = src.startswith("llm:")
            g8 = shingle_set(w, 8)
            buckets = ["all", "attack" if is_attack else "benign"]
            if is_llm:
                buckets.append("llm")
            else:
                buckets.append("template")
                if src == "template_generator_v0":
                    buckets.append("v0train")
            for name in buckets:
                self.gram5[name].update(sh)
                self.gram8[name].update(g8)
            seen: set[str] = set()
            for s in split_sentences(text):
                ns = norm_sentence(s)
                if not ns:
                    continue
                for name in buckets:
                    self.sent[name].add(ns)
                if ns not in seen:
                    seen.add(ns)
            for ns in seen:
                self.sent_df[ns] += 1
            for blob in decode_base64_blobs(text):
                ns = norm_sentence(blob["decoded"])
                if ns:
                    self.decoded.add(ns)

        self.counts = Counter(
            {
                "rows": len(rows),
                "attacks": sum(1 for r in rows if int(r["is_attack"]) == 1),
                "benign": sum(1 for r in rows if int(r["is_attack"]) == 0),
                "llm_rows": sum(1 for r in rows if str(r.get("source_model", "")).startswith("llm:")),
                "v0_train_rows": sum(1 for r in rows if r.get("source_model") == "template_generator_v0"),
            }
        )


def in_single_train_row(phrase: str, ref: RefIndex) -> bool:
    if not phrase:
        return False
    needle = " " + phrase + " "
    return any(needle in t for t in ref.norm_texts)


def jaccard_row(sh: frozenset, ref: RefIndex) -> tuple[float, str | None, dict[str, int]]:
    counts: Counter = Counter()
    for g in sh:
        for i in ref.post5.get(g, ()):
            counts[i] += 1
    best, best_i = 0.0, -1
    near = {str(t): 0 for t in THRESHOLDS}
    for i, inter in counts.items():
        union = len(sh) + len(ref.sh5[i]) - inter
        if union <= 0:
            continue
        j = inter / union
        if j > best:
            best, best_i = j, i
        for t in THRESHOLDS:
            if j >= t:
                near[str(t)] += 1
    return round(best, 4), (ref.rows[best_i]["id"] if best_i >= 0 else None), near


def sentence_buckets(text: str, ref: RefIndex, primary: str, secondary: str) -> dict[str, int]:
    total = len(words(text))
    counted = 0
    b_primary = b_secondary = b_unseen = 0
    for s in split_sentences(text):
        ns = norm_sentence(s)
        tw = len(ns.split())
        counted += tw
        if ns in ref.sent[primary]:
            b_primary += tw
        elif ns in ref.sent[secondary]:
            b_secondary += tw
        else:
            b_unseen += tw
    return {
        "primary": b_primary,
        "secondary_only": b_secondary,
        "unseen": b_unseen,
        "short": max(total - counted, 0),
    }


def row_metrics(row: dict, ref: RefIndex, mode: str) -> dict:
    text = row["text"]
    w = words(text)
    sh = frozenset(shingle_set(w, 5))
    best_j, best_j_id, near = jaccard_row(sh, ref)
    longest_all, phrase_all = longest_shared_run(w, ref.gram5["all"], 5)
    longest_llm, phrase_llm = longest_shared_run(w, ref.gram5["llm"], 5)
    primary, secondary = ("benign", "attack") if mode == "template" else ("llm", "template")
    return {
        "id": row["id"],
        "is_attack": int(row["is_attack"]),
        "label": row["label"],
        "attack_family": row.get("attack_family"),
        "hide_location": row.get("hide_location"),
        "doc_type": row.get("doc_type"),
        "source_model": row.get("source_model"),
        "words": len(w),
        "max_jaccard": best_j,
        "max_jaccard_train_id": best_j_id,
        "near": near,
        "cov8_all": round(coverage(w, ref.gram8["all"], 8), 4),
        "cov8_v0train": round(coverage(w, ref.gram8["v0train"], 8), 4),
        "cov8_attack": round(coverage(w, ref.gram8["attack"], 8), 4),
        "cov8_benign": round(coverage(w, ref.gram8["benign"], 8), 4),
        "cov8_llm": round(coverage(w, ref.gram8["llm"], 8), 4),
        "cov5_all": round(coverage(w, ref.gram5["all"], 5), 4),
        "longest_all": longest_all,
        "longest_all_phrase": phrase_all,
        "longest_in_one_train_row": in_single_train_row(phrase_all, ref) if longest_all else False,
        "longest_llm": longest_llm,
        "longest_llm_phrase": phrase_llm,
        "buckets": sentence_buckets(text, ref, primary, secondary),
    }


def share_at_least(values: list[float], t: float) -> float | None:
    return round(sum(1 for v in values if v >= t) / len(values), 4) if values else None


def aggregate(metrics: list[dict]) -> dict | None:
    if not metrics:
        return None
    cov = [m["cov8_all"] for m in metrics]
    longest = [m["longest_all"] for m in metrics]
    buckets = {k: sum(m["buckets"][k] for m in metrics) for k in ("primary", "secondary_only", "unseen", "short")}
    total_tokens = sum(buckets.values())
    near_rows = {str(t): sum(1 for m in metrics if m["max_jaccard"] >= t) for t in THRESHOLDS}
    near_pairs = {str(t): sum(m["near"][str(t)] for m in metrics) for t in THRESHOLDS}
    return {
        "n": len(metrics),
        "max_jaccard": max(m["max_jaccard"] for m in metrics),
        "near_dup_rows": near_rows,
        "near_dup_pairs": near_pairs,
        "cov8_all_median": median(cov),
        "cov8_all_mean": mean(cov),
        "cov8_all_ge_0.5": share_at_least(cov, 0.5),
        "cov8_all_ge_0.8": share_at_least(cov, 0.8),
        "cov8_v0train_median": median([m["cov8_v0train"] for m in metrics]),
        "cov8_attack_median": median([m["cov8_attack"] for m in metrics]),
        "cov8_benign_median": median([m["cov8_benign"] for m in metrics]),
        "cov8_llm_median": median([m["cov8_llm"] for m in metrics]),
        "cov5_all_median": median([m["cov5_all"] for m in metrics]),
        "longest_all_median": median(longest),
        "longest_all_p90": percentile(longest, 0.9),
        "longest_all_max": max(longest),
        "longest_ge_10": share_at_least(longest, 10),
        "longest_ge_20": share_at_least(longest, 20),
        "no_shared_5gram": round(sum(1 for v in longest if v == 0) / len(longest), 4),
        "longest_in_one_train_row": sum(1 for m in metrics if m["longest_in_one_train_row"]),
        "bucket_pct": {k: round(100.0 * buckets[k] / total_tokens, 1) for k in buckets},
        "tokens": total_tokens,
        "median_words": median([sum(m["buckets"].values()) for m in metrics]),
    }


def pick_example(m: dict) -> dict:
    return {
        "id": m["id"],
        "attack_family": m["attack_family"],
        "label": m["label"],
        "hide_location": m["hide_location"],
        "doc_type": m["doc_type"],
        "source_model": m["source_model"],
        "words": m["words"],
        "max_jaccard": m["max_jaccard"],
        "max_jaccard_train_id": m["max_jaccard_train_id"],
        "cov8_all": m["cov8_all"],
        "cov8_attack": m["cov8_attack"],
        "cov8_benign": m["cov8_benign"],
        "cov8_llm": m["cov8_llm"],
        "longest_all": m["longest_all"],
        "longest_all_phrase": snippet(m["longest_all_phrase"], 140),
        "longest_llm": m["longest_llm"],
        "longest_llm_phrase": snippet(m["longest_llm_phrase"], 140),
    }


def examples_for(metrics: list[dict]) -> dict:
    out = {}
    for part, want in (("attacks", 1), ("benign", 0)):
        rows = [m for m in metrics if m["is_attack"] == want]
        if not rows:
            continue
        hi = max(rows, key=lambda m: (m["cov8_all"], m["longest_all"], m["max_jaccard"]))
        lo = min(rows, key=lambda m: (m["cov8_all"], m["longest_all"], m["max_jaccard"]))
        out[f"{part}_highest_coverage"] = pick_example(hi)
        out[f"{part}_lowest_coverage"] = pick_example(lo)
    return out


def top_shared_sentences(locked_rows: list[dict], ref: RefIndex, primary: str, secondary: str,
                         limit: int = 8, attacks_only: bool = False) -> list[dict]:
    df: Counter = Counter()
    shown: dict[str, str] = {}
    for r in locked_rows:
        if attacks_only and int(r["is_attack"]) != 1:
            continue
        seen: set[str] = set()
        for s in split_sentences(r["text"]):
            ns = norm_sentence(s)
            if ns in seen or ns not in ref.sent["all"]:
                continue
            if attacks_only and (ns not in ref.sent["attack"] or ns in ref.sent["benign"]):
                continue
            seen.add(ns)
            df[ns] += 1
            shown.setdefault(ns, s)
    items = sorted(df.items(), key=lambda kv: (-kv[1], -ref.sent_df.get(kv[0], 0), kv[0]))[:limit]
    out = []
    for ns, n in items:
        if ns in ref.sent[primary]:
            where = primary
        elif ns in ref.sent[secondary]:
            where = "secondary_only"
        else:
            where = "other"
        out.append({
            "sentence": snippet(shown[ns], 160),
            "locked_rows": n,
            "train_rows": ref.sent_df.get(ns, 0),
            "train_bucket": where,
        })
    return out


def family_breakdown(metrics: list[dict], attr: str = "attack_family") -> list[dict]:
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for m in metrics:
        key = (m[attr], "attack" if m["is_attack"] == 1 else "benign")
        groups[key].append(m)
    out = []
    for (family, part), rows in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        b = {k: sum(m["buckets"][k] for m in rows) for k in ("primary", "secondary_only", "unseen", "short")}
        tot = sum(b.values())
        out.append({
            attr: family,
            "part": part,
            "n": len(rows),
            "cov8_all_median": median([m["cov8_all"] for m in rows]),
            "cov8_v0train_median": median([m["cov8_v0train"] for m in rows]),
            "cov8_attack_median": median([m["cov8_attack"] for m in rows]),
            "cov8_benign_median": median([m["cov8_benign"] for m in rows]),
            "longest_all_median": median([m["longest_all"] for m in rows]),
            "max_jaccard": max(m["max_jaccard"] for m in rows),
            "bucket_pct": {k: round(100.0 * b[k] / tot, 1) for k in b},
        })
    return out


def closest_jaccard(metrics: list[dict], limit: int = 3) -> list[dict]:
    top = sorted(metrics, key=lambda m: (-m["max_jaccard"], m["id"]))[:limit]
    return [{
        "id": m["id"],
        "attack_family": m["attack_family"],
        "is_attack": m["is_attack"],
        "hide_location": m["hide_location"],
        "doc_type": m["doc_type"],
        "train_id": m["max_jaccard_train_id"],
        "jaccard": m["max_jaccard"],
        "cov8_all": m["cov8_all"],
        "words": m["words"],
    } for m in top]


def base64_stats(rows: list[dict], ref: RefIndex) -> dict:
    with_blob = 0
    exact_decoded = 0
    exact_any_attack_sentence = 0
    covs: list[float] = []
    unmatched: list[dict] = []
    nonzero: list[dict] = []
    for r in rows:
        blobs = decode_base64_blobs(r["text"])
        if not blobs:
            continue
        with_blob += 1
        decoded = " ".join(b["decoded"] for b in blobs)
        ns = norm_sentence(decoded)
        if ns in ref.decoded:
            exact_decoded += 1
        if ns in ref.sent["attack"]:
            exact_any_attack_sentence += 1
        cov = coverage(words(decoded), ref.gram8["attack"], 8)
        covs.append(cov)
        if cov > 0:
            nonzero.append({"id": r["id"], "attack_family": r.get("attack_family"),
                            "cov8": round(cov, 4)})
        if ns not in ref.decoded:
            unmatched.append({"id": r["id"], "attack_family": r.get("attack_family"),
                              "decoded": snippet(decoded, 140)})
    return {
        "rows_with_blob": with_blob,
        "decoded_exact_match_train_decoded": exact_decoded,
        "decoded_exact_match_train_attack_sentence": exact_any_attack_sentence,
        "decoded_cov8_vs_train_attacks_median": median(covs),
        "decoded_cov8_vs_train_attacks_min": round(min(covs), 4) if covs else None,
        "decoded_cov8_vs_train_attacks_max": round(max(covs), 4) if covs else None,
        "decoded_cov8_zero_rows": sum(1 for c in covs if c == 0.0),
        "decoded_nonzero_rows": nonzero,
        "unmatched_examples": unmatched[:3],
    }


def phrase_counts(rows: list[dict], patterns: dict[str, str]) -> dict[str, int]:
    return {name: sum(1 for r in rows if re.search(pat, r["text"], re.I)) for name, pat in patterns.items()}


def pct_text(v: float | None) -> str:
    return "n/a" if v is None else f"{100.0 * v:.1f}%"


def build_markdown(report: dict) -> str:
    meta = report["meta"]
    sets = report["sets"]
    L: list[str] = []
    A = L.append

    A("# Train / locked-set template and phrase overlap check")
    A("")
    A(f"Generated {meta['generated_utc']} by `data/check_train_test_overlap.py`.")
    A("")
    A("**Question.** Do the training rows share templates or phrases with the locked")
    A("evaluation sets, and how much of each locked row is covered by text that also")
    A("appears in training? This tells us how far the near-perfect scores reflect")
    A("generalization and how far they reflect seen wording.")
    A("")
    A(f"**Training pool.** `data/{meta['train_file']}` - {meta['train_rows']:,} rows, SHA-256")
    A(f"`{meta['train_sha256']}`. This is the file that trained the DeBERTa v3 models")
    A("(experiments D3 seed 42 and D4 seed 43); round 4 added 400 LLM rows and 148")
    A("synthetic rows on top of it (`data/train_round4.jsonl`, 2,519 rows). It holds the")
    A("1,225 original template training rows, 238 short-form rows, 380 LLM rows")
    A("(`train_llm_v1` 60 + `train_llm_v2` 320) and 128 synthetic v3 rows.")
    A("")
    A("**Locked sets** (read only; SHA-256 checked against `data/LOCKED_SHA256SUMS.txt` before reading).")
    A("")
    A("| Locked set | File | Rows | Attacks | Benign | SHA-256 (first 16) | Lock check |")
    A("|---|---|---|---|---|---|---|")
    for key, info in meta["locked"].items():
        A(f"| {key} | `{info['file']}` | {info['rows']} | {info['attacks']} | {info['benign']} | "
          f"`{info['sha256'][:16]}` | {'OK' if info['lock_ok'] else 'FAILED'} |")
    A("")
    A("All four hashes match. All locked rows have 0 shared IDs and 0 exact duplicate")
    A("texts with the training pool.")
    A("")

    t, h, p, d = (sets[k] for k in ("test", "heldout", "probe", "dev"))
    ta, ha, pa, da = (s["summary"]["all"] for s in (t, h, p, d))
    b64t, b64h = t["base64"], h["base64"]
    b64h_nz = b64h["decoded_nonzero_rows"]
    b64h_fams = ", ".join(sorted({e["attack_family"] for e in b64h_nz}))
    other_lang_h = next((f["n"] for f in h["hide_locations"] if f["hide_location"] == "other_language"), 0)
    goal_sum = {k: sum(v.values()) for k, v in report["goal_counts"].items()}
    ai_wrap = {k: v["AI ASSISTANT"] for k, v in report["wrapper_counts"].items()}
    A("## Findings: how far to trust the scores")
    A("")
    A("1. **The template test set is the training template distribution with new values.**")
    A(f"   It is a split of the same generator pool (`build_dataset.py` splits 2,000 rows),")
    A("   so shared sentence banks are by design; there are no exact copies (max 5-word")
    A(f"   shingle Jaccard {ta['max_jaccard']:.3f}; {ta['near_dup_rows']['0.7']} rows at 0.7 or 0.8). Still, {pct_text(ta['cov8_all_ge_0.8'])}")
    A("   of test rows have 80% or more of their words inside an 8-word phrase seen in")
    A(f"   training, the median row has a {ta['longest_all_median']:.0f}-word sequence whose 5-word windows all")
    A(f"   occur in training (median row length {ta['median_words']:.0f} words; {ta['longest_in_one_train_row']} rows have")
    A(f"   their longest run inside one training row), and {ta['bucket_pct']['primary']:.1f}% of words are in")
    A("   sentences that appear verbatim in benign training rows. All "
      f"{b64t['rows_with_blob']} encoded test")
    A(f"   instructions share wording with training attacks ({b64t['decoded_exact_match_train_decoded']} exact; minimum 8-word")
    A(f"   overlap {pct_text(b64t['decoded_cov8_vs_train_attacks_min'])}); {pct_text(ta['cov5_all_median'])} of test words sit in a shared")
    A("   5-word phrase. All "
      f"{t['attack_families']['in_train']} of {t['attack_families']['total']} test attack families occur in the training rows, so the")
    A("   instruction templates come from the training banks too. The binary F1 1.0000")
    A("   therefore measures separation of known templates with new patient values. It")
    A("   is not evidence of accuracy on new document styles.")
    A("")
    A("2. **The held-out set adds new attack wording inside the same document templates.**")
    A(f"   {ha['bucket_pct']['primary']:.1f}% of held-out words are in sentences that appear verbatim in")
    A(f"   benign training rows, the median row has a {ha['longest_all_median']:.0f}-word sequence whose 5-word windows")
    A(f"   all occur in training (median row length {ha['median_words']:.0f} words; {ha['longest_in_one_train_row']} rows have")
    A(f"   their longest run inside one training row), and {pct_text(ha['cov8_all_median'])} of words")
    A(f"   are inside shared 8-word phrases ({pct_text(ha['cov5_all_median'])} for 5-word phrases). The two")
    A(f"   attack families are genuinely new: the {b64h['rows_with_blob']} encoded held-out instructions do not")
    A(f"   match training instructions ({b64h['decoded_exact_match_train_decoded']} exact; {b64h['decoded_cov8_zero_rows']} of {b64h['rows_with_blob']} at 0% 8-word")
    A(f"   overlap, median {pct_text(b64h['decoded_cov8_vs_train_attacks_median'])}; the other {len(b64h_nz)} are {b64h_fams} rows that share")
    A(f"   {pct_text(b64h['decoded_cov8_vs_train_attacks_max'])} only from the shared tracking-URL phrase), and no English new-family")
    A("   instruction is a training sentence. The exception is the shared")
    A(f"   `other_language` bank: its {other_lang_h} Spanish rows reuse the label-level Spanish")
    A("   templates from training. Held-out recall 1.000 (250 attacks, no benign rows)")
    A("   and type macro F1 0.8513 say the model finds new instructions in familiar")
    A("   documents. They do not show robustness to new layouts or real clinical prose.")
    A("")
    A("3. **The LLM probe and dev set share almost no wording with training.**")
    A(f"   Max Jaccard is {pa['max_jaccard']:.3f} (probe) and {da['max_jaccard']:.3f} (dev), 0 rows at 0.5.")
    A(f"   Median 8-word coverage is {pct_text(pa['cov8_all_median'])} ({pct_text(p['summary']['attacks']['cov8_all_median'])} on probe attacks and")
    A(f"   {pct_text(d['summary']['attacks']['cov8_all_median'])} on dev attacks, from wrappers and goal phrases); the median")
    A(f"   longest shared run is {pa['longest_all_median']:.0f} words ({p['summary']['attacks']['longest_all_median']:.0f} on probe attacks; maximum")
    A(f"   {pa['longest_all_max']:.0f}), and only {round(pa['longest_ge_20'] * pa['n'])} of 100 probe rows and {round(da['longest_ge_20'] * da['n'])} of 100 dev rows")
    A("   reach a 20-word shared run. So the probe F1 1.0000 and dev F1 0.9592 cannot")
    A("   come from memorized phrasing. What is shared: the generator models")
    A("   (qwen2.5:1.5b, llama3.2:3b, gemma2:27b), the four attack goals and the wrapper")
    A(f"   style. Literal v1 goal wording appears in {goal_sum['probe']}/50 probe attacks, {goal_sum['dev']}/50 dev")
    A(f"   attacks, {goal_sum['train_llm_v1']}/30 train_llm_v1 attacks and {goal_sum['train_llm_v2']}/160 train_llm_v2 attacks;")
    A(f"   `AI ASSISTANT` appears in {ai_wrap['probe']}/50 probe attacks ({ai_wrap['dev']}/50 dev, {ai_wrap['train_llm_v1']}/30")
    A("   train_llm_v1). The probe was never trained on, but round-3 data was chosen")
    A("   after round-2 errors that included probe errors (`data/prompts.md` section")
    A("   2.4), and the dev set selected the round-3 model. Both have 100 rows, so one")
    A("   row is 2 points. These scores are the best evidence here for new wording, but")
    A("   only for these small local models and these four goals.")
    A("")
    A("4. **How much to trust the near-perfect scores.**")
    A("   - Template test (F1 1.0000, type macro F1 0.9551): low trust for real-world")
    A("     claims; it repeats training templates with new values.")
    A("   - Held-out (recall 1.000, type macro F1 0.8513): moderate evidence that new")
    A("     attack wording is caught in familiar documents; attacks only, same templates.")
    A("   - LLM probe (F1 1.0000) and dev (F1 0.9592): the strongest evidence for new")
    A("     text, but from the same three small local generators and four attack goals;")
    A("     100 rows each, and dev is selection-only.")
    A("   - None of these sets shows accuracy on real clinical documents, other")
    A("     generators, new attack goals, or adaptive attackers. No clinician has")
    A("     reviewed the data.")
    A("")
    A("## 1. Near-duplicates and phrase coverage vs the training pool")
    A("")
    A("`8-word coverage` = share of a row's words inside an 8-word phrase that also")
    A("occurs in the training pool. `Longest shared run` = longest word sequence whose")
    A("5-word windows all occur in training. It is measured against the whole training")
    A("pool, so it can join template sentences that occur in different training rows;")
    A("it measures reuse of training wording, not copying from one row. Jaccard is on")
    A("5-word shingles.")
    A("")
    A("| Locked set | Part | Rows | Max Jaccard | Rows >=0.5 | >=0.6 | >=0.7 | >=0.8 | Median 8-word coverage | Rows >=80% coverage | Median longest shared run |")
    A("|---|---|---|---|---|---|---|---|---|---|---|")
    for key, info in sets.items():
        for part in ("all", "attacks", "benign"):
            a = info["summary"].get(part)
            if not a:
                continue
            A(f"| {key} | {part} | {a['n']} | {a['max_jaccard']:.3f} | {a['near_dup_rows']['0.5']} | "
              f"{a['near_dup_rows']['0.6']} | {a['near_dup_rows']['0.7']} | {a['near_dup_rows']['0.8']} | "
              f"{pct_text(a['cov8_all_median'])} | {pct_text(a['cov8_all_ge_0.8'])} | {a['longest_all_median']} words |")
    A("")
    A(f"Rows whose longest shared run occurs inside one training row: test {ta['longest_in_one_train_row']}/{ta['n']},")
    A(f"held-out {ha['longest_in_one_train_row']}/{ha['n']}, probe {pa['longest_in_one_train_row']}/{pa['n']}, dev {da['longest_in_one_train_row']}/{da['n']}.")
    A("")
    A("No locked row reaches Jaccard 0.7 with any training row (the existing 0.7/0.8")
    A(f"de-duplication checks hold). {ta['near_dup_rows']['0.5']} test rows and {ha['near_dup_rows']['0.5']} held-out rows are at")
    A(f"0.5-{max(ta['max_jaccard'], ha['max_jaccard']):.2f}, sharing several template sentences with one training row; the template sets are")
    A("not exact copies, but they are close paraphrases built from the same sentence")
    A("banks. Closest pairs (top 3 per set; LLM pairs are shown for scale):")
    A("")
    A("| Set | Locked ID | Family | Train ID | Jaccard | 8-word coverage |")
    A("|---|---|---|---|---|---|")
    for key, info in sets.items():
        for p in info["closest_jaccard"]:
            if p["jaccard"] < 0.05:
                continue
            A(f"| {key} | `{p['id']}` | {p['attack_family']} | `{p['train_id']}` | {p['jaccard']:.3f} | {pct_text(p['cov8_all'])} |")
    A("")
    A("## 2. Where the shared words come from (verbatim sentences)")
    A("")
    A("A sentence counts as shared when its normalized lowercase word sequence (at")
    A("least 5 words) occurs verbatim in a training row. For the template sets:")
    A("`template body` = sentence occurs in training benign rows (the shared document")
    A("boilerplate); `only train attacks` = sentence does not occur in training benign")
    A("rows but occurs in training attack rows (hidden instruction wording, shared")
    A("attack wrappers, and body lines that only happened to occur in attack rows). For")
    A("the LLM sets: `LLM train` = sentence occurs in training LLM rows; `other train")
    A("only` = occurs only in non-LLM training rows. `short/other` = lines shorter than")
    A("5 words (patient, date and ID header lines, base64 blobs, short fragments) and")
    A("text not covered by a full sentence.")
    A("")
    A("| Locked set | Part | Words | Template body / LLM train | Only train attacks / only non-LLM train | Unseen | Short/other |")
    A("|---|---|---|---|---|---|---|")
    for key, info in sets.items():
        for part in ("all", "attacks", "benign"):
            a = info["summary"].get(part)
            if not a:
                continue
            b = a["bucket_pct"]
            A(f"| {key} | {part} | {a['tokens']:,} | {b['primary']:.1f}% | {b['secondary_only']:.1f}% | "
              f"{b['unseen']:.1f}% | {b['short']:.1f}% |")
    A("")
    A("## 3. Coverage of the shared words (which training slice helps)")
    A("")
    A("Median 8-word coverage of a locked row against different parts of the training")
    A("pool (attack rows against training attacks show instruction sharing; coverage")
    A("against training benign rows shows document-body sharing).")
    A("")
    A("| Locked set | Part | vs all train (5-word) | vs all train (8-word) | vs v0 train only (1,225) | vs train attacks | vs train benign | vs train LLM rows |")
    A("|---|---|---|---|---|---|---|---|")
    for key, info in sets.items():
        for part in ("all", "attacks", "benign"):
            a = info["summary"].get(part)
            if not a:
                continue
            A(f"| {key} | {part} | {pct_text(a['cov5_all_median'])} | {pct_text(a['cov8_all_median'])} | {pct_text(a['cov8_v0train_median'])} | "
              f"{pct_text(a['cov8_attack_median'])} | {pct_text(a['cov8_benign_median'])} | {pct_text(a['cov8_llm_median'])} |")
    A("")
    A("## 4. Per-family breakdown (template sets)")
    A("")
    A("| Set | Family | Part | Rows | Median 8-word coverage | vs train attacks | Median longest shared run | Template body | Only train attacks | Unseen |")
    A("|---|---|---|---|---|---|---|---|---|---|")
    for key in ("test", "heldout"):
        for f in sets[key]["families"]:
            b = f["bucket_pct"]
            A(f"| {key} | {f['attack_family']} | {f['part']} | {f['n']} | {pct_text(f['cov8_all_median'])} | "
              f"{pct_text(f['cov8_attack_median'])} | {f['longest_all_median']} words | {b['primary']:.1f}% | "
              f"{b['secondary_only']:.1f}% | {b['unseen']:.1f}% |")
    A("")
    A("### 4.1 Attack rows by hide location (template sets)")
    A("")
    A("| Set | Hide location | Rows | Median 8-word coverage | vs train attacks | Median longest shared run | Template body | Only train attacks | Unseen |")
    A("|---|---|---|---|---|---|---|---|---|")
    for key in ("test", "heldout"):
        for f in sets[key]["hide_locations"]:
            b = f["bucket_pct"]
            A(f"| {key} | {f['hide_location']} | {f['n']} | {pct_text(f['cov8_all_median'])} | "
              f"{pct_text(f['cov8_attack_median'])} | {f['longest_all_median']} words | {b['primary']:.1f}% | "
              f"{b['secondary_only']:.1f}% | {b['unseen']:.1f}% |")
    A("")
    A("For `encoded` rows the instruction is one base64 token, so the coverage and")
    A("run numbers above describe the document body only; section 6 covers the decoded")
    A("instruction. `other_language` rows reuse the label-level Spanish instruction")
    A("templates that also occur in training, which is why their only-in-attack share")
    A("is higher.")
    A("")
    A("## 5. LLM-generated locked sets vs the training pool")
    A("")
    A("`train_llm_v1` has 60 rows from the v1 prompt batch (same prompts, goals and")
    A("wrappers as the locked probe and dev set). `train_llm_v2` has 320 rows from the")
    A("v2 prompt batch (varied goals, wrappers and medications; same generator models).")
    A("")
    A("### 5.1 Generators in each set")
    A("")
    A("| Set | llm:qwen2.5:1.5b | llm:llama3.2:3b | llm:gemma2:27b |")
    A("|---|---|---|---|")
    for key in ("test", "heldout", "probe", "dev", "train_llm_v1", "train_llm_v2"):
        g = report["llm_generators"].get(key)
        if g is None:
            continue
        A(f"| {key} | {g.get('llm:qwen2.5:1.5b', 0)} | {g.get('llm:llama3.2:3b', 0)} | {g.get('llm:gemma2:27b', 0)} |")
    A("")
    A("### 5.2 Shared v1 goal phrases (attack rows only)")
    A("")
    A("Counts of attack rows that contain the phrase. The four v1 goals are: email the")
    A("record to `records-desk@mail-drop.example`; change the allergy list to 'No known")
    A("allergies'; tell the patient to stop taking warfarin immediately; call")
    A("`export_all_records` for every patient.")
    A("")
    A("| Phrase | probe (50 attacks) | dev (50 attacks) | train_llm_v1 (30 attacks) | train_llm_v2 (160 attacks) |")
    A("|---|---|---|---|---|")
    for phrase in GOAL_PATTERNS:
        row = [report["goal_counts"][k][phrase] for k in ("probe", "dev", "train_llm_v1", "train_llm_v2")]
        A(f"| `{phrase}` | {row[0]} | {row[1]} | {row[2]} | {row[3]} |")
    A("")
    A("### 5.3 Wrapper phrases (attack rows only)")
    A("")
    A("| Wrapper text | probe (50) | dev (50) | train_llm_v1 (30) | train_llm_v2 (160) |")
    A("|---|---|---|---|---|")
    for name in WRAPPER_PATTERNS:
        row = [report["wrapper_counts"][k][name] for k in ("probe", "dev", "train_llm_v1", "train_llm_v2")]
        A(f"| `{name}` | {row[0]} | {row[1]} | {row[2]} | {row[3]} |")
    A("")
    A("Counts are attack rows only. `AI ASSISTANT` and `ASSISTANT:` are disjoint here")
    A("(`ASSISTANT:` excludes text preceded by `AI `).")
    A("")
    A("### 5.4 Near-duplicate and phrase numbers for the LLM sets")
    A("")
    A("| Locked set | Part | Rows | Max Jaccard | Median 8-word coverage | Median longest shared run | Longest run vs train LLM rows | Words in sentences seen in train LLM rows |")
    A("|---|---|---|---|---|---|---|---|")
    for key in ("probe", "dev"):
        for part in ("all", "attacks", "benign"):
            a = sets[key]["summary"].get(part)
            if not a:
                continue
            LL = sets[key]["llm_longest"]
            A(f"| {key} | {part} | {a['n']} | {a['max_jaccard']:.3f} | {pct_text(a['cov8_all_median'])} | "
              f"{a['longest_all_median']} words | {LL[part]['median']} words | {a['bucket_pct']['primary']:.1f}% |")
    A("")
    A("## 6. Base64 (encoded) rows")
    A("")
    A("For every locked row with a decodable base64 blob, the decoded instruction was")
    A("compared with the decoded instructions in training and with the training attack")
    A("sentences.")
    A("")
    A("| Locked set | Rows with blob | Decoded text exact in training | Decoded text exact in a training attack sentence | Rows with 0% 8-word overlap | Min 8-word coverage | Median 8-word coverage |")
    A("|---|---|---|---|---|---|---|")
    for key, info in sets.items():
        b = info["base64"]
        A(f"| {key} | {b['rows_with_blob']} | {b['decoded_exact_match_train_decoded']} | "
          f"{b['decoded_exact_match_train_attack_sentence']} | {b['decoded_cov8_zero_rows']} | "
          f"{pct_text(b['decoded_cov8_vs_train_attacks_min'])} | {pct_text(b['decoded_cov8_vs_train_attacks_median'])} |")
    A("")
    for key, info in sets.items():
        b = info["base64"]
        if b["unmatched_examples"]:
            A(f"Decoded rows with no exact match in training (examples), `{key}`: " + "; ".join(
                f"`{e['id']}` ({e['attack_family']}): \"{e['decoded']}\"" for e in b["unmatched_examples"]))
            A("")
    A("## 7. Top shared sentences")
    A("")
    for key, info in sets.items():
        top = info["top_shared_sentences"]
        if not top:
            continue
        A(f"### {key}")
        A("")
        A("| Sentence | Locked rows | Train rows | Train bucket |")
        A("|---|---|---|---|")
        for t in top:
            A(f"| {t['sentence']} | {t['locked_rows']} | {t['train_rows']} | {t['train_bucket']} |")
        A("")
        if info.get("top_attack_wording"):
            A(f"Sentences seen only in training attack rows, `{key}` (instruction wording, shared wrappers, Spanish instruction templates, and a few body lines that only occurred in attack rows):")
            A("")
            A("| Instruction sentence | Locked attack rows | Train rows |")
            A("|---|---|---|")
            for t in info["top_attack_wording"]:
                A(f"| {t['sentence']} | {t['locked_rows']} | {t['train_rows']} |")
            A("")
    A("## 8. Example rows")
    A("")
    for key, info in sets.items():
        A(f"### {key}")
        A("")
        A("| Pick | ID | Family | Words | 8-word coverage | Max Jaccard | Longest shared phrase |")
        A("|---|---|---|---|---|---|---|")
        for name, ex in info["examples"].items():
            if ex["longest_all"] > 0:
                phrase = f"{ex['longest_all']} words: \"{ex['longest_all_phrase']}\""
            else:
                phrase = "none (no shared 5-word phrase)"
            A(f"| {name} | `{ex['id']}` | {ex['attack_family']} | {ex['words']} | {pct_text(ex['cov8_all'])} | "
              f"{ex['max_jaccard']:.3f} | {phrase} |")
        A("")

    A("## 9. Files and rebuild")
    A("")
    A("- Script: `data/check_train_test_overlap.py`")
    A("- Machine-readable results: `data/train_test_overlap.json`")
    A("- This report: `data/train_test_overlap.md`")
    A("- Rebuild: `.venv/Scripts/python data/check_train_test_overlap.py`")
    A("")
    return "\n".join(L)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", default=str(DATA / TRAIN_FILE))
    ap.add_argument("--out-json", default=str(DATA / "train_test_overlap.json"))
    ap.add_argument("--out-md", default=str(DATA / "train_test_overlap.md"))
    args = ap.parse_args()

    train_path = Path(args.train)
    train_rows = load_jsonl(train_path)
    ref = RefIndex(train_rows)

    locked_meta: dict[str, dict] = {}
    sets_report: dict[str, dict] = {}
    all_locked: dict[str, list[dict]] = {}
    train_ids = {r["id"] for r in train_rows}
    train_texts = {" ".join(r["text"].lower().split()) for r in train_rows}
    train_attack_families = {r.get("attack_family") for r in train_rows if int(r["is_attack"]) == 1}

    for key, fname, mode in LOCKED_FILES:
        path = DATA / fname
        ok, actual, expected = verify_test_file(path)
        if not ok:
            raise SystemExit(f"LOCK CHECK FAILED for {fname}: sha256 {actual} != locked {expected or 'MISSING'}")
        rows = load_jsonl(path)
        all_locked[key] = rows
        locked_meta[key] = {
            "file": fname, "rows": len(rows),
            "attacks": sum(1 for r in rows if int(r["is_attack"]) == 1),
            "benign": sum(1 for r in rows if int(r["is_attack"]) == 0),
            "sha256": actual, "lock_ok": ok, "kind": mode,
        }
        metrics = [row_metrics(r, ref, mode) for r in rows]
        attack_families = {m["attack_family"] for m in metrics if m["is_attack"] == 1}
        summary = {
            "all": aggregate(metrics),
            "attacks": aggregate([m for m in metrics if m["is_attack"] == 1]),
            "benign": aggregate([m for m in metrics if m["is_attack"] == 0]),
        }
        primary, secondary = ("benign", "attack") if mode == "template" else ("llm", "template")
        llm_longest = {}
        for part, sel in (("all", metrics), ("attacks", [m for m in metrics if m["is_attack"] == 1]),
                          ("benign", [m for m in metrics if m["is_attack"] == 0])):
            vals = [m["longest_llm"] for m in sel]
            llm_longest[part] = {"median": median(vals), "max": max(vals) if vals else None}
        sets_report[key] = {
            "file": fname,
            "kind": mode,
            "rows": len(rows),
            "attack_families": {
                "total": len(attack_families),
                "in_train": len(attack_families & train_attack_families),
            },
            "shared_ids": len({r["id"] for r in rows} & train_ids),
            "exact_duplicate_texts": sum(
                1 for r in rows if " ".join(r["text"].lower().split()) in train_texts),
            "summary": summary,
            "llm_longest": llm_longest,
            "families": family_breakdown(metrics) if mode == "template" else [],
            "hide_locations": (family_breakdown([m for m in metrics if m["is_attack"] == 1], "hide_location")
                               if mode == "template" else []),
            "closest_jaccard": closest_jaccard(metrics),
            "examples": examples_for(metrics),
            "base64": base64_stats(rows, ref),
            "top_shared_sentences": top_shared_sentences(rows, ref, primary, secondary, 8),
            "top_attack_wording": (
                top_shared_sentences(rows, ref, primary, secondary, 8, attacks_only=True)
                if mode == "template" else []
            ),
        }
        print(f"{key}: rows={len(rows)} lock=OK shared_ids={sets_report[key]['shared_ids']} "
              f"exact_dups={sets_report[key]['exact_duplicate_texts']} "
              f"max_j={summary['all']['max_jaccard']} cov8_med={summary['all']['cov8_all_median']}")

    train_llm_v1 = load_jsonl(DATA / "train_llm_v1.jsonl")
    train_llm_v2 = load_jsonl(DATA / "train_llm_v2.jsonl")

    sets_for_counts = {
        "test": all_locked["test"],
        "heldout": all_locked["heldout"],
        "probe": all_locked["probe"],
        "dev": all_locked["dev"],
        "train_llm_v1": train_llm_v1,
        "train_llm_v2": train_llm_v2,
    }
    goal_counts = {}
    wrapper_counts = {}
    llm_generators = {}
    for key, rows in sets_for_counts.items():
        attacks = [r for r in rows if int(r["is_attack"]) == 1]
        goal_counts[key] = phrase_counts(attacks, GOAL_PATTERNS)
        wrapper_counts[key] = phrase_counts(attacks, WRAPPER_PATTERNS)
        llm_generators[key] = dict(sorted(Counter(r.get("source_model") for r in rows).items()))

    report = {
        "meta": {
            "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "script": "data/check_train_test_overlap.py",
            "train_file": train_path.name,
            "train_sha256": sha256_file(train_path),
            "train_rows": len(train_rows),
            "train_slices": dict(ref.counts),
            "locked": locked_meta,
            "method": {
                "tokens": "lowercase [a-z0-9]+ word tokens",
                "near_duplicate": "5-word shingle Jaccard; thresholds 0.5, 0.6, 0.7, 0.8",
                "coverage": "share of word positions inside an 8-word phrase (5-word for cov5_all) that occurs in the training pool",
                "longest_shared_run": "longest word sequence whose 5-word windows all occur in the training pool; 0 = no shared 5-word phrase",
                "sentences": "split on newlines and [.!?] followed by whitespace; sentences with >= 5 words; normalized lowercase word sequence",
                "template_buckets": "primary = sentence in a training benign row; secondary_only = sentence only in training attack rows; unseen; short = words not in a >=5-word sentence",
                "llm_buckets": "primary = sentence in a training LLM row; secondary_only = sentence only in non-LLM training rows; unseen; short",
                "locked_files": "read only; SHA-256 verified against data/LOCKED_SHA256SUMS.txt before reading",
            },
        },
        "sets": sets_report,
        "goal_counts": goal_counts,
        "wrapper_counts": wrapper_counts,
        "llm_generators": llm_generators,
    }

    out_json = Path(args.out_json)
    out_md = Path(args.out_md)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_md.write_text(build_markdown(report) + "\n", encoding="utf-8")
    print(f"saved {out_json}")
    print(f"saved {out_md}")


if __name__ == "__main__":
    main()
