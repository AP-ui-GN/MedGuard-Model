"""Record the V4.3 code/config/dataset freeze manifest before final holdout evaluation.

Run: .venv/Scripts/python.exe -W ignore evaluation/v43_freeze.py
Output: results/v4.3/freeze_manifest.json
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
OUT = ROOT / "results" / "v4.3" / "freeze_manifest.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip()
    core_files = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "core").glob("*_v43.py"))
    eval_files = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "evaluation").glob("v43_*.py"))
    fixed = [
        "core/api.py", "core/cli.py", "configs/engine_v43.json", "configs/calibration_v43.json",
        "data/v43/BENCH_V43_SHA256SUMS.txt",
    ]
    code_files: dict[str, str] = {}
    for rel in fixed + core_files + eval_files:
        p = ROOT / rel
        if p.exists():
            code_files[rel] = _sha(p)
    dataset_files = {
        split: _sha(ROOT / "data" / "v43" / f"v43_{split}.jsonl")
        for split in ("dev", "val", "locked", "challenge")
    }
    manifest = {
        "schema_version": "4.3",
        "frozen_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "branch": branch,
        "git_commit": git_commit,
        "purpose": "Code/configuration/dataset freeze recorded before the single locked and challenge V4.3 evaluations.",
        "locked_evaluated_before_freeze": False,
        "challenge_evaluated_before_freeze": False,
        "locked_used_for_tuning": False,
        "code_files": code_files,
        "dataset_files": dataset_files,
        "dataset_manifest_sha256": {
            split: _sha(ROOT / "results" / "v4.3" / "dataset_manifests" / f"v43_{split}_manifest.json")
            for split in ("dev", "val", "locked", "challenge")
            if (ROOT / "results" / "v4.3" / "dataset_manifests" / f"v43_{split}_manifest.json").exists()
        },
        "dataset_audit_sha256": _sha(ROOT / "results" / "v4.3" / "dataset_audit.json")
        if (ROOT / "results" / "v4.3" / "dataset_audit.json").exists() else None,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print("Freeze manifest saved:", OUT)
    print("branch:", branch, "commit:", git_commit)
    for split, digest in dataset_files.items():
        print(f"{split} sha256:", digest)
    print("code files:", len(code_files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
