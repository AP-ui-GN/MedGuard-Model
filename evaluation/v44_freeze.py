"""Record the V4.4 code/config/dataset freeze manifest before final holdout evaluation.

Run:  .venv/Scripts/python.exe -W ignore evaluation/v44_freeze.py
Out:  results/v4.4/freeze_manifest.json

The freeze manifest hashes V4.4 code, configs, evaluation scripts and datasets.
It must be generated after the pre-freeze commit and before the single locked and
external_challenge final evaluations. Do not edit frozen code or data afterwards.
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
OUT = ROOT / "results" / "v4.4" / "freeze_manifest.json"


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
    core_files = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "core").glob("*_v44.py"))
    # Report and graph writers run after final evaluations; they do not affect inference or metrics.
    doc_scripts = {"v44_make_graphs.py", "v44_write_reports.py"}
    eval_files = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "evaluation").glob("v44_*.py")
                        if p.name not in doc_scripts)
    fixed = [
        "core/api.py", "core/cli.py", "pyproject.toml", "configs/engine_v44.json",
        "data/v44/BENCH_V44_SHA256SUMS.txt", "data/v44/v44_metadata.json",
        "data/v44/SOURCES.md", "results/v4.4/dataset_sources.json",
    ]
    files: dict[str, str] = {}
    for rel in fixed:
        p = ROOT / rel
        if p.exists():
            files[rel] = _sha(p)
    # Data files and manifests are included in results/v4.4/dataset_manifests.
    for rel in core_files + eval_files:
        p = ROOT / rel
        if not p.exists():
            continue
        # v44_freeze.py itself is hashed before the manifest is written and stays stable.
        files[rel] = _sha(p)
    for split in ("dev", "val", "locked", "external_challenge"):
        data = ROOT / "data" / "v44" / f"v44_{split}.jsonl"
        if data.exists():
            files[data.relative_to(ROOT).as_posix()] = _sha(data)
        manifest = ROOT / "results" / "v4.4" / "dataset_manifests" / f"v44_{split}_manifest.json"
        if manifest.exists():
            files[manifest.relative_to(ROOT).as_posix()] = _sha(manifest)
    audit = ROOT / "results" / "v4.4" / "dataset_audit.json"
    if audit.exists():
        files["results/v4.4/dataset_audit.json"] = _sha(audit)

    frozen_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest = {
        "schema_version": "4.4",
        "frozen_at_utc": frozen_at,
        "created_utc": frozen_at,
        "branch": branch,
        "git_commit": git_commit,
        "purpose": (
            "Code/config/data freeze recorded after the pre-freeze commit and before the "
            "single locked and external_challenge V4.4 final evaluations."
        ),
        "locked_evaluated_before_freeze": False,
        "external_challenge_evaluated_before_freeze": False,
        "locked_used_for_tuning": False,
        "tuning_splits": ["dev", "val"],
        "agent_simulation_locked_rows_observed_pre_freeze": True,
        "pre_freeze_exposure_note": (
            "Detector, policy and agent code were designed and tuned using dev/val. "
            "Agent simulation was run with --split all during development, so aggregate "
            "locked-row agent results were observed before freeze; no code change was "
            "tuned to those locked metrics. Document detector evaluations on locked and "
            "external_challenge ran once after this freeze. See V4_4_LIMITATIONS.md."
        ),
        "files": files,
        "dataset_files": {
            split: files.get(f"data/v44/v44_{split}.jsonl")
            for split in ("dev", "val", "locked", "external_challenge")
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print("Freeze manifest saved:", OUT)
    print("branch:", branch, "commit:", git_commit)
    for split in ("dev", "val", "locked", "external_challenge"):
        print(f"{split} sha256:", manifest["dataset_files"][split])
    print("hashed files:", len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
