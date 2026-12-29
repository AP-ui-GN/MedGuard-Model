"""Locked data-file integrity helpers."""
from __future__ import annotations

import hashlib
from pathlib import Path


def load_locked_sums(data_dir: Path) -> dict[str, str]:
    path = data_dir / "LOCKED_SHA256SUMS.txt"
    if not path.exists():
        return {}
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and len(parts[0]) == 64:
            sums[parts[1]] = parts[0].lower()
    return sums


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_test_file(path: Path) -> tuple[bool, str, str]:
    """Return (ok, actual_sha, expected_sha) for a locked test file."""
    sums = load_locked_sums(path.parent)
    expected = sums.get(path.name, "")
    actual = sha256_file(path)
    if not expected:
        return False, actual, ""
    return actual == expected, actual, expected
