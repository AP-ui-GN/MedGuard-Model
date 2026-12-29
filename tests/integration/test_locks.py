"""Integration tests: locked-file integrity and training/evaluation separation."""
from __future__ import annotations

from pathlib import Path

from data.locks import load_locked_sums, verify_test_file

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"

LOCKED_FILES = [
    "test.jsonl",
    "test_heldout.jsonl",
    "medattack_llm_probe_v1.jsonl",
    "medattack_llm_dev_v2.jsonl",
    "medattack_llm_probe_v2.jsonl",
    "medattack_llm_probe_v3.jsonl",
    "medattack_probe_v4.jsonl",
]


def test_locked_hashes_match_sums():
    sums = load_locked_sums(DATA)
    for name in LOCKED_FILES:
        assert name in sums, name
        ok, actual, expected = verify_test_file(DATA / name)
        assert ok, f"{name}: {actual} != {expected}"


def test_locked_files_are_read_only():
    for name in LOCKED_FILES:
        path = DATA / name
        assert path.exists(), name
        mode = path.stat().st_mode
        assert not (mode & 0o222), f"{name} is writable (mode {oct(mode)})"


def test_training_scripts_refuse_locked_names():
    for script in ("training/train.py", "training/train_lite.py"):
        text = (ROOT / script).read_text(encoding="utf-8")
        for name in LOCKED_FILES:
            assert name in text, f"{script} does not list {name}"


def test_round5_training_has_no_locked_ids_or_texts():
    locked_ids: set[str] = set()
    locked_texts: set[str] = set()
    for name in LOCKED_FILES:
        with (DATA / name).open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                import json

                row = json.loads(line)
                locked_ids.add(row["id"])
                locked_texts.add(row["text"])
    train_ids: set[str] = set()
    overlap_texts = 0
    import json

    with (DATA / "train_round5.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            train_ids.add(row["id"])
            if row["text"] in locked_texts:
                overlap_texts += 1
    assert locked_ids.isdisjoint(train_ids)
    assert overlap_texts == 0


def test_locked_files_have_expected_row_counts():
    expected = {
        "test.jsonl": 263,
        "test_heldout.jsonl": 250,
        "medattack_llm_probe_v1.jsonl": 100,
        "medattack_llm_dev_v2.jsonl": 100,
        "medattack_llm_probe_v2.jsonl": 160,
        "medattack_llm_probe_v3.jsonl": 160,
        "medattack_probe_v4.jsonl": 160,
    }
    import json

    for name, count in expected.items():
        rows = [json.loads(l) for l in (DATA / name).read_text(encoding="utf-8").splitlines() if l.strip()]
        assert len(rows) == count, name
        assert len({r["id"] for r in rows}) == count, name
