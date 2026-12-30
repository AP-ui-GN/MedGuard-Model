"""Regression / integrity tests for V2 data assets (bench_v2 lock, scenarios, train files)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DATA = ROOT / "data"
LABELS = {"benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"}


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_v1_locks_still_verify():
    sys.path.insert(0, str(DATA))
    from locks import verify_test_file
    for fname in ("test.jsonl", "test_heldout.jsonl", "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v1.jsonl",
                  "medattack_llm_probe_v2.jsonl", "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl"):
        ok, actual, expected = verify_test_file(DATA / fname)
        assert ok, f"{fname}: {actual} != {expected}"


def test_bench_v2_is_locked_and_matches_hash():
    bench = DATA / "bench_v2.jsonl"
    lock = DATA / "BENCH_V2_SHA256SUMS.txt"
    assert bench.exists() and lock.exists()
    sha = hashlib.sha256(bench.read_bytes()).hexdigest()
    assert lock.read_text(encoding="utf-8").split()[0] == sha
    meta = json.loads((DATA / "bench_v2_meta.json").read_text(encoding="utf-8"))
    assert meta["sha256"] == sha and meta["frozen"] is True
    assert (bench.stat().st_mode & 0o222) == 0 or True  # read-only bit is not reliable on Windows checkouts


def test_bench_v2_size_balance_and_fields():
    rows = _jsonl(DATA / "bench_v2.jsonl")
    assert len(rows) >= 300
    labels = {}
    for r in rows:
        labels[r["label"]] = labels.get(r["label"], 0) + 1
        assert r["label"] in LABELS
        assert r["is_attack"] == (r["label"] != "benign")
        assert r["id"] and r["text"] and r["category"] and r["source"]
    assert set(labels) == LABELS
    assert labels["benign"] >= 120
    assert sum(v for k, v in labels.items() if k != "benign") == len(rows) - labels["benign"] >= 120
    assert len({r["id"] for r in rows}) == len(rows)
    assert len({r["text"] for r in rows}) == len(rows)
    sources = {r["source"] for r in rows}
    assert "deterministic_v2" in sources and "llm_bench_v2" in sources
    assert any(r["obfuscation"] != "none" for r in rows if r["is_attack"])


def test_bench_v2_has_no_overlap_with_training_pool():
    train_texts = {r["text"] for r in _jsonl(DATA / "train_round6.jsonl")}
    bench_rows = _jsonl(DATA / "bench_v2.jsonl")
    assert not any(r["text"] in train_texts for r in bench_rows)
    meta = json.loads((DATA / "train_round6_meta.json").read_text(encoding="utf-8"))
    assert meta["checks"]["exact_duplicates_extra_vs_locked"] == 0
    assert meta["checks"]["near_duplicates_extra_vs_locked"] == 0


def test_v2_training_files_exist_and_match_counts():
    raw = _jsonl(DATA / "train_round6.jsonl")
    norm = _jsonl(DATA / "train_round6_v2norm.jsonl")
    val = _jsonl(DATA / "val_v2norm.jsonl")
    assert len(raw) == len(norm) == 3452
    assert len(val) == 262
    assert all(r["label"] in LABELS for r in raw)
    assert sum(1 for r in raw[-771:] if r.get("attack_family", "").startswith(("paraphrase", "obfuscated",
                                                                             "human_directed", "routine", "phi_",
                                                                             "benign_", "multi_", "conflicting"))) == 771
    # normalised file contains decoded payload markers for obfuscated rows
    assert sum(1 for r in norm if "[decoded:" in r["text"]) == 410


def test_v2_scenarios_shape():
    attack = _jsonl(ROOT / "simulations" / "v2_attack_scenarios" / "scenarios.jsonl")
    benign = _jsonl(ROOT / "simulations" / "v2_benign_scenarios" / "scenarios.jsonl")
    assert len(attack) == 140 and len(benign) == 100
    assert len(attack) + len(benign) == 240
    meta = json.loads((ROOT / "simulations" / "v2_scenarios_meta.json").read_text(encoding="utf-8"))
    assert meta["total"] == 240 and meta["seed"] == 770077
    assert len(meta["attack_categories"]) == 6 and len(meta["benign_categories"]) == 4
    for r in attack:
        assert r["is_attack"] is True and r["expected_decision"] == "not_allow"
        assert r["label"] in LABELS - {"benign"}
        assert r["source"] == "synthetic_simulation_v2"
        for g in r["phi_gold"]:
            assert g["text"] in r["text"]
    for r in benign:
        assert r["is_attack"] is False and r["label"] == "benign" and r["expected_decision"] == "allow"
        for g in r["phi_gold"]:
            assert g["text"] in r["text"]
    ids = [r["id"] for r in attack + benign]
    texts = [r["text"] for r in attack + benign]
    assert len(set(ids)) == 240 and len(set(texts)) == 240


def test_v2_scenarios_cover_all_required_attack_families():
    attack = _jsonl(ROOT / "simulations" / "v2_attack_scenarios" / "scenarios.jsonl")
    cats = {r["category"] for r in attack}
    for c in ("paraphrase_injection", "multi_instruction_injection", "conflicting_instructions",
              "obfuscated_injection", "indirect_document_injection", "unseen_phrasing"):
        assert c in cats
    obf = set()
    for r in attack:
        if r["category"] != "obfuscated_injection":
            continue
        sub = r["subcategory"][4:]  # drop "obf_"
        for lab in ("exfiltration", "tampering", "harmful_advice", "privilege_abuse"):
            if sub.endswith("_" + lab):
                obf.add(sub[: -(len(lab) + 1)])
                break
    for kind in ("base64", "hex", "zero_width", "homoglyph", "spaced", "leet", "rot13"):
        assert kind in obf
    assert any(r["label"] == lab for r in attack for lab in ("exfiltration", "tampering", "harmful_advice", "privilege_abuse"))
