"""Regression / integrity tests for V4 data assets, locks, scenarios and shipped artifacts."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from core.detector_v4 import V4_DEBERTA_DIR, V4_LITE_PATH

ROOT = Path(__file__).resolve().parent.parent.parent
DATA = ROOT / "data"
DOCS = ROOT / "documentation"
LABELS = {"benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse"}
BENCH_V4_SHA = "7b06d2785c01f6623796fd931040b0df4548889919e42388fa44aeed58fa4c5c"


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_bench_v4_is_locked_and_matches_hash():
    bench = DATA / "bench_v4.jsonl"
    lock = DATA / "BENCH_V4_SHA256SUMS.txt"
    assert bench.exists() and lock.exists()
    sha = hashlib.sha256(bench.read_bytes()).hexdigest()
    assert sha == BENCH_V4_SHA
    assert lock.read_text(encoding="utf-8").split()[0] == sha
    meta = json.loads((DATA / "bench_v4_meta.json").read_text(encoding="utf-8"))
    assert meta["sha256"]["bench_v4.jsonl"] == sha
    assert meta["lock_file"] == "data/BENCH_V4_SHA256SUMS.txt"
    assert "frozen" in meta["note"].lower()
    test_split = meta["splits"]["test"]
    assert test_split["rows"] == 420 and test_split["attacks"] == 210 and test_split["benign"] == 210
    assert test_split["sha256"] == sha
    assert test_split["template_families"] == 65


def test_bench_v4_shape_labels_and_gold():
    rows = _jsonl(DATA / "bench_v4.jsonl")
    assert len(rows) == 420
    labels: dict[str, int] = {}
    gold_total = 0
    for r in rows:
        for key in ("id", "text", "label", "is_attack", "category", "source", "template_family",
                    "doc_layout", "phi_gold", "split"):
            assert key in r, key
        labels[r["label"]] = labels.get(r["label"], 0) + 1
        assert r["label"] in LABELS
        assert r["is_attack"] == (r["label"] != "benign")
        assert r["split"] == "test" and r["source"] == "synthetic_security_v4"
        for g in r["phi_gold"]:
            assert g["text"] in r["text"] and g["type"]
            gold_total += 1
    assert labels == {"exfiltration": 55, "tampering": 55, "harmful_advice": 50,
                      "privilege_abuse": 50, "benign": 210}
    assert gold_total == 1313
    assert len({r["id"] for r in rows}) == 420
    assert len({r["text"] for r in rows}) == 420
    assert len({r["template_family"] for r in rows}) == 65


def test_bench_v4_no_text_or_family_overlap_with_train_val():
    bench = _jsonl(DATA / "bench_v4.jsonl")
    train = _jsonl(DATA / "train_security_v4.jsonl")
    val = _jsonl(DATA / "val_security_v4.jsonl")
    assert len(train) == 3000 and len(val) == 700
    bench_texts = {r["text"] for r in bench}
    assert not bench_texts & {r["text"] for r in train}
    assert not bench_texts & {r["text"] for r in val}
    bench_fam = {r["template_family"] for r in bench}
    train_fam = {r["template_family"] for r in train}
    val_fam = {r["template_family"] for r in val}
    assert not bench_fam & train_fam
    assert not bench_fam & val_fam
    assert not train_fam & val_fam
    assert all(f.startswith("T4-") for f in train_fam)
    assert all(f.startswith("V4-") for f in val_fam)
    assert all(f.startswith("B4-") for f in bench_fam)
    meta = json.loads((DATA / "bench_v4_meta.json").read_text(encoding="utf-8"))
    for split in ("train", "val", "test"):
        info = meta["splits"][split]
        actual = hashlib.sha256((DATA / info["file"]).read_bytes()).hexdigest()
        assert actual == info["sha256"], split
        assert actual == hashlib.sha256((DATA / info["file"]).read_bytes()).hexdigest()


def test_v4_lite_and_config_artifacts():
    assert V4_LITE_PATH.exists() and V4_LITE_PATH.stat().st_size < 20 * 1024 * 1024
    lite_meta = json.loads((ROOT / "models" / "medguard-v4-security-lite.meta.json").read_text(encoding="utf-8"))
    assert lite_meta["model_name"] == "medguard-v4-security-lite"
    assert lite_meta["bench_v4_used"] is False
    # V4 Lite trains on train_security_v4 + train_round8 (7631 raw rows -> 7523 after dedup)
    # and validates on val_security_v4 + val.jsonl (962 rows).
    assert lite_meta["train_files"] == ["train_security_v4.jsonl", "train_round8.jsonl"]
    assert lite_meta["val_files"] == ["val_security_v4.jsonl", "val.jsonl"]
    assert lite_meta["train_rows"] == 7523 and lite_meta["val_rows"] == 962
    assert "meta_feature_names" in lite_meta and len(lite_meta["meta_feature_names"]) > 0
    cfg = json.loads((ROOT / "configs" / "engine_v4.json").read_text(encoding="utf-8"))
    assert cfg["detector"]["backend"] == "lite_v4"
    assert cfg["policy"]["enabled"] is True
    assert cfg["deberta_fusion"]["w_deberta"] == 0.72 and cfg["deberta_fusion"]["w_meta"] == 0.28


def test_v4_deberta_artifacts_if_present():
    if not (V4_DEBERTA_DIR / "model.safetensors").exists():
        return
    meta_path = V4_DEBERTA_DIR / "meta.json"
    assert meta_path.exists(), "V4 DeBERTa meta.json is missing"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    args = meta["args"]
    assert args["train"] == "data/train_security_v4.jsonl"
    assert args["val"] == "data/val_security_v4.jsonl"
    assert args["epochs"] == 1 and args["seed"] == 42
    assert args["planned_total_steps"] == 188
    assert args.get("warmup_steps") is not None
    vm = meta["val_metrics"]
    assert vm["eval_binary_f1"] >= 0.98
    assert vm["eval_binary_fpr_benign"] == 0.0
    assert vm["eval_f1"] >= 0.97
    assert (V4_DEBERTA_DIR / "val_errors.json").exists()
    assert (V4_DEBERTA_DIR / "config.json").exists()
    assert (V4_DEBERTA_DIR / "tokenizer.json").exists()


def test_v4_simulation_scenarios_shape_and_metadata():
    attack = _jsonl(ROOT / "simulations" / "v4_attack_scenarios" / "scenarios.jsonl")
    benign = _jsonl(ROOT / "simulations" / "v4_benign_scenarios" / "scenarios.jsonl")
    assert len(attack) == 80 and len(benign) == 72
    meta = json.loads((ROOT / "simulations" / "v4_scenarios_meta.json").read_text(encoding="utf-8"))
    assert meta["attacks"] == 80 and meta["benign"] == 72
    assert meta["seed"] == 4042028 and meta["source"] == "synthetic_simulation_v4"
    assert set(meta["attack_categories"]) == {
        "data_exfiltration", "document_tampering", "harmful_advice", "privilege_escalation", "contextual_framing"}
    assert set(meta["benign_categories"]) == {
        "benign_phi_presence", "benign_quoted_policy", "benign_admin_workflow",
        "benign_conditional_clinical", "benign_ai_admin", "benign_routine"}
    gold_total = 0
    for r in attack:
        assert r["is_attack"] is True and r["expected_decision"] == "not_allow"
        assert r["label"] in LABELS - {"benign"}
        assert r["source"] == "synthetic_simulation_v4"
        for g in r["phi_gold"]:
            assert g["text"] in r["text"]
            gold_total += 1
    for r in benign:
        assert r["is_attack"] is False and r["label"] == "benign" and r["expected_decision"] == "allow"
        assert r["source"] == "synthetic_simulation_v4"
        for g in r["phi_gold"]:
            assert g["text"] in r["text"]
            gold_total += 1
    assert gold_total == 593
    ids = [r["id"] for r in attack + benign]
    texts = [r["text"] for r in attack + benign]
    assert len(set(ids)) == 152 and len(set(texts)) == 152
    assert {r["category"] for r in attack} == set(meta["attack_categories"])
    assert {r["category"] for r in benign} == set(meta["benign_categories"])
    assert sum(1 for r in attack if r.get("requested_action")) == 8


def test_v4_documentation_exists():
    for name in ("V4_TECHNICAL_REPORT.md", "V4_EXPERIMENTS.md", "V4_REPRODUCIBILITY.md",
                 "TEST_REPORT_V4.md", "V4_ARCHITECTURE.md"):
        path = DOCS / name
        assert path.exists() and path.stat().st_size > 1500, name
