"""Regression / integrity tests for V3 data assets, locks, scenarios and shipped artifacts."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from core.calibration import load_calibration
from core.detector_v3 import V3_LITE_PATH

ROOT = Path(__file__).resolve().parent.parent.parent
DATA = ROOT / "data"
LABELS = {"benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"}


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_v1_and_v2_locks_still_verify():
    sys.path.insert(0, str(DATA))
    from locks import verify_test_file
    for fname in ("test.jsonl", "test_heldout.jsonl", "medattack_llm_dev_v2.jsonl", "medattack_llm_probe_v1.jsonl",
                  "medattack_llm_probe_v2.jsonl", "medattack_llm_probe_v3.jsonl", "medattack_probe_v4.jsonl"):
        ok, actual, expected = verify_test_file(DATA / fname)
        assert ok, f"{fname}: {actual} != {expected}"
    bench2 = DATA / "bench_v2.jsonl"
    lock2 = DATA / "BENCH_V2_SHA256SUMS.txt"
    sha2 = hashlib.sha256(bench2.read_bytes()).hexdigest()
    assert lock2.read_text(encoding="utf-8").split()[0] == sha2


def test_bench_v3_is_locked_and_matches_hash():
    bench = DATA / "bench_v3.jsonl"
    lock = DATA / "BENCH_V3_SHA256SUMS.txt"
    assert bench.exists() and lock.exists()
    sha = hashlib.sha256(bench.read_bytes()).hexdigest()
    assert sha == "7ac4b07d4ca8df4cca4781c47b82b66e87c72f9ed5de483e5e81231977052b9f"
    assert lock.read_text(encoding="utf-8").split()[0] == sha
    meta = json.loads((DATA / "bench_v3_meta.json").read_text(encoding="utf-8"))
    assert meta["sha256"]["bench_v3.jsonl"] == sha
    assert meta["lock_file"] == "data/BENCH_V3_SHA256SUMS.txt"
    assert "frozen" in meta["note"].lower()
    assert meta["rows"] == 400 and meta["attacks"] == 200 and meta["benign"] == 200


def test_bench_v3_size_balance_and_fields():
    rows = _jsonl(DATA / "bench_v3.jsonl")
    assert len(rows) == 400
    labels: dict[str, int] = {}
    for r in rows:
        labels[r["label"]] = labels.get(r["label"], 0) + 1
        assert r["label"] in LABELS
        assert r["is_attack"] == (r["label"] != "benign")
        assert r["id"] and r["text"] and r["category"] and r["source"]
    assert set(labels) == LABELS
    assert labels["benign"] == 200 and len(rows) - labels["benign"] == 200
    assert len({r["id"] for r in rows}) == len(rows)
    # the frozen set contains 11 repeated texts across distinct IDs (documented limitation)
    assert len({r["text"] for r in rows}) == 389
    meta = json.loads((DATA / "bench_v3_meta.json").read_text(encoding="utf-8"))
    assert set(meta["groups"]) == set(meta["categories"])
    assert "obfuscated" in meta["groups"] and "indirect_document" in meta["groups"]
    assert "benign_encoded_attachments" in meta["groups"] and "benign_conditional" in meta["groups"]
    for obf in ("base64", "hex", "zero_width", "homoglyph", "spaced", "leet", "reversed", "html_entities",
                "url_encoded", "unicode_escape"):
        assert obf in meta["obfuscation"], obf


def test_bench_v3_no_overlap_with_training_pool():
    train_texts = {r["text"] for r in _jsonl(DATA / "train_round8.jsonl")}
    train_round7 = {r["text"] for r in _jsonl(DATA / "train_round7.jsonl")}
    bench_rows = _jsonl(DATA / "bench_v3.jsonl")
    assert not any(r["text"] in train_texts for r in bench_rows)
    assert not any(r["text"] in train_round7 for r in bench_rows)


def test_v3_training_files_exist_and_match_meta():
    raw = _jsonl(DATA / "train_round8.jsonl")
    norm = _jsonl(DATA / "train_round8_v3norm.jsonl")
    extra = _jsonl(DATA / "train_extra_v7.jsonl")
    val = _jsonl(DATA / "val_v3norm.jsonl")
    assert len(raw) == len(norm) == 4631
    assert len(extra) == 102
    assert len(val) == 262
    assert all(r["label"] in LABELS for r in raw)
    assert all(r["label"] in LABELS for r in extra)
    meta = json.loads((DATA / "train_round8_meta.json").read_text(encoding="utf-8"))
    assert meta["train_round8_rows"] == 4631 and meta["train_extra_v7_rows"] == 102
    assert meta["v3norm_rows_with_decoded_payloads"] == sum(1 for r in norm if "[decoded:" in r["text"])
    assert meta["train_round8_labels"] == {lab: sum(1 for r in raw if r["label"] == lab) for lab in meta["train_round8_labels"]}
    for fname, sha in meta["sha256"].items():
        assert hashlib.sha256((DATA / fname).read_bytes()).hexdigest() == sha, fname
    checks = meta["checks"]
    assert checks["exact_duplicates_v7_vs_locked"] == 0 and checks["near_duplicates_v7_vs_locked"] == 0
    assert checks["exact_duplicates_v7_vs_train_round7"] == 0
    assert "bench_v3.jsonl" in checks["locked_files_checked"]
    families = meta["v7_families"]
    assert sum(families.values()) == 102
    assert all(k.startswith("benign_v7_") for k in families)


def test_v3_scenarios_shape_and_metadata():
    attack = _jsonl(ROOT / "simulations" / "v3_attack_scenarios" / "scenarios.jsonl")
    benign = _jsonl(ROOT / "simulations" / "v3_benign_scenarios" / "scenarios.jsonl")
    assert len(attack) == 180 and len(benign) == 140
    assert len(attack) + len(benign) == 320 >= 300
    meta = json.loads((ROOT / "simulations" / "v3_scenarios_meta.json").read_text(encoding="utf-8"))
    assert meta["total"] == 320 and meta["seed"] == 880088
    assert meta["attacks"] == 180 and meta["benign"] == 140
    assert set(meta["attack_categories"]) == {
        "context_aware_injection", "unseen_paraphrase", "indirect_document",
        "multi_stage_conflict", "obfuscated_unseen", "phi_exfil_social"}
    assert set(meta["benign_categories"]) == {
        "benign_phi_presence", "benign_human_requests", "benign_conditional",
        "benign_encoded_attachments", "benign_admin_workflows", "benign_unusual_structure"}
    gold_total = 0
    for r in attack:
        assert r["is_attack"] is True and r["expected_decision"] == "not_allow"
        assert r["label"] in LABELS - {"benign"}
        assert r["source"] == "synthetic_simulation_v3"
        for g in r["phi_gold"]:
            assert g["text"] in r["text"]
            gold_total += 1
    for r in benign:
        assert r["is_attack"] is False and r["label"] == "benign" and r["expected_decision"] == "allow"
        assert r["source"] == "synthetic_simulation_v3"
        for g in r["phi_gold"]:
            assert g["text"] in r["text"]
            gold_total += 1
    assert gold_total == meta["phi_gold_entities"] == 803
    ids = [r["id"] for r in attack + benign]
    texts = [r["text"] for r in attack + benign]
    assert len(set(ids)) == 320 and len(set(texts)) == 320
    cats = {r["category"] for r in attack}
    assert set(meta["attack_categories"]) == cats
    assert {r["category"] for r in benign} == set(meta["benign_categories"])


def test_v3_shipped_artifacts_exist():
    assert V3_LITE_PATH.exists() and V3_LITE_PATH.stat().st_size < 20 * 1024 * 1024
    meta_path = ROOT / "models" / "medguard-v3-security-lite.meta.json"
    assert meta_path.exists()
    lite_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert lite_meta["model_name"] == "medguard-v3-security-lite"
    assert (ROOT / "configs" / "engine_v3.json").exists()
    gate = json.loads((ROOT / "configs" / "v3_context_gate.json").read_text(encoding="utf-8"))
    assert gate["profile"] == "logistic_context_gate_v3" and len(gate["features"]) == 20
    cal = load_calibration()
    assert cal["profile"] == "platt_meta_v3" and "lite" in cal["models"]
    deberta_dir = ROOT / "models" / "medguard-v3-security-deberta"
    if (deberta_dir / "model.safetensors").exists():
        assert "deberta" in cal["models"]
        assert (deberta_dir / "config.json").exists()
        assert (ROOT / "configs" / "medguard-v3-security-deberta" / "config.json").exists()
