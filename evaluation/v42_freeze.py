"""Record the V4.2 code/dataset freeze manifest before the single locked evaluation.

Run: .venv/Scripts/python -W ignore evaluation/v42_freeze.py
Output: results/v4.2/freeze_manifest.json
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
OUT = ROOT / "results" / "v4.2" / "freeze_manifest.json"

CODE_FILES = [
    "configs/engine_v42.json",
    "core/context_v42.py",
    "core/policy_v42.py",
    "core/phi_v42.py",
    "core/ocr_security_v42.py",
    "core/engine_v42.py",
    "core/agent_security_v42.py",
    "core/api.py",
    "core/cli.py",
    "core/engine_v4.py",
    "evaluation/v42_build_datasets.py",
    "evaluation/v42_evaluate.py",
    "evaluation/v42_phi_evaluation.py",
    "evaluation/v42_ocr_evaluation.py",
    "evaluation/v42_agent_simulation.py",
    "evaluation/v42_stress.py",
    "evaluation/v42_make_graphs.py",
    "evaluation/v42_freeze.py",
]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip()
    manifest = {
        "schema_version": "4.2",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "branch": branch,
        "git_commit": git_commit,
        "purpose": "Code/configuration/dataset freeze recorded before the single locked V4.2 evaluation.",
        "locked_evaluated_before_freeze": False,
        "locked_used_for_tuning": False,
        "code_file_sha256": {f: _sha(ROOT / f) for f in CODE_FILES},
        "dataset_sha256": {f: _sha(ROOT / "data" / "v42" / f) for f in (
            "v42_dev.jsonl", "v42_val.jsonl", "v42_locked.jsonl", "v42_datasets_meta.json",
            "BENCH_V42_SHA256SUMS.txt")},
    }
    OUT.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print("Freeze manifest saved:", OUT)
    print("branch:", branch, "commit:", git_commit)
    print("locked jsonl sha256:", manifest["dataset_sha256"]["v42_locked.jsonl"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
