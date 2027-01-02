"""Record the MedGuard V4.5 code/config/dataset freeze manifest before final evaluations.

Run:  .venv/Scripts/python.exe -W ignore evaluation/v45_freeze.py
Out:  results/v4.5/freeze_manifest.json

The manifest is created after the pre-freeze commit and before the single locked,
authored_challenge and locked-agent final evaluations. Do not edit frozen code or
data afterwards. The final evaluators verify every listed hash before running.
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
OUT = ROOT / "results" / "v4.5" / "freeze_manifest.json"
FINAL_OUTPUTS = (
    "results/v4.5/locked_final_eval.json",
    "results/v4.5/authored_challenge_final_eval.json",
    "results/v4.5/agent_simulation_locked.json",
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    status = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
    if status:
        raise SystemExit(
            "Refusing to freeze: working tree is not clean. Commit all changes first; "
            "the freeze manifest must refer to the committed pre-freeze state.\n" + status)
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip()
    if branch != "v4.5-production-hardening":
        raise SystemExit(f"Refusing to freeze on unexpected branch: {branch}")
    existing_final = [rel for rel in FINAL_OUTPUTS if (ROOT / rel).exists()]
    if existing_final:
        raise SystemExit("Refusing to freeze after final evaluation outputs already exist: " + ", ".join(existing_final))
    core_files = sorted(p.relative_to(ROOT).as_posix()
                        for p in (ROOT / "core").glob("*_v45.py"))
    # Graph and report writers run after final evaluation; they do not affect inference or metrics.
    doc_scripts = {"v45_make_graphs.py", "v45_write_reports.py"}
    eval_files = sorted(p.relative_to(ROOT).as_posix()
                        for p in (ROOT / "evaluation").glob("v45_*.py")
                        if p.name not in doc_scripts)
    test_files = sorted(p.relative_to(ROOT).as_posix()
                        for p in (ROOT / "tests").rglob("test_v45_*.py"))
    fixed = [
        "core/api.py", "core/cli.py", "pyproject.toml",
        "requirements.txt", "requirements-dev.txt", "requirements-ocr.txt", "requirements-training.txt",
        "configs/engine_v45.json",
        "data/v45/BENCH_V45_SHA256SUMS.txt", "data/v45/v45_metadata.json", "data/v45/SOURCES.md",
        "results/v4.5/dataset_audit.json",
    ]
    files: dict[str, str] = {}
    for rel in fixed + core_files + eval_files + test_files:
        p = ROOT / rel
        if not p.exists():
            if rel in fixed:
                raise SystemExit(f"Missing required freeze file: {rel}")
            continue
        files[rel] = _sha(p)
    splits = ("dev", "val", "locked", "authored_challenge")
    for split in splits:
        data = ROOT / "data" / "v45" / f"v45_{split}.jsonl"
        if not data.exists():
            raise SystemExit(f"Missing dataset split: {data}")
        files[data.relative_to(ROOT).as_posix()] = _sha(data)
        manifest = ROOT / "results" / "v4.5" / "dataset_manifests" / f"v45_{split}_manifest.json"
        if not manifest.exists():
            raise SystemExit(f"Missing dataset manifest: {manifest}")
        files[manifest.relative_to(ROOT).as_posix()] = _sha(manifest)

    frozen_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest = {
        "schema_version": "4.5",
        "frozen_at_utc": frozen_at,
        "created_utc": frozen_at,
        "branch": branch,
        "git_commit": git_commit,
        "purpose": (
            "Code/config/data freeze recorded after the pre-freeze commit and before the "
            "single locked and authored_challenge V4.5 final evaluations and locked agent run."
        ),
        "locked_evaluated_before_freeze": False,
        "authored_challenge_evaluated_before_freeze": False,
        "agent_locked_evaluated_before_freeze": False,
        "locked_used_for_tuning": False,
        "tuning_splits": ["dev", "val"],
        "pre_freeze_exposure_note": (
            "Detector, policy, PHI, OCR, API and agent code were designed and tuned using dev/val. "
            "The dataset audit examined structural statistics (counts, duplicates, leakage markers) "
            "across all splits, including locked and authored_challenge, without model evaluation "
            "or per-row tuning. No V4.5 model or engine evaluation on locked, authored_challenge or "
            "locked agent rows ran before this freeze. V4.4 historical locked results remain in "
            "results/v4.4/ and were not modified."
        ),
        "files": files,
        "dataset_files": {
            split: files.get(f"data/v45/v45_{split}.jsonl") for split in splits
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print("Freeze manifest saved:", OUT)
    print("branch:", branch, "commit:", git_commit)
    for split in splits:
        print(f"{split} sha256:", manifest["dataset_files"][split])
    print("hashed files:", len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
