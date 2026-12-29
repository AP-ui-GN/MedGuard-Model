# Initial technical assessment (before this build phase)

Date: 2026-12-29. Scope: state of the MedGuard folder at the start of the build phase that
produced v1.0.0 of the repository.

## Existing architecture

- `core/detector.py`: working `RuleDetector` (English/Spanish cue rules, base64
  decoding, URL/markdown-image patterns), `LiteDetector` (TF-IDF + calibrated logistic
  regression, `models/medguard-lite-v1.joblib`), `DebertaDetector` (DeBERTa-v3-base
  fine-tune with 512-token chunking), `ONNXDebertaDetector` and `HybridDetector`
  (max score; rule-label routing at rule score >= 0.8). `DetectionResult` exposes score,
  label, decision, chunks, matched rules and flagged spans.
- Models: trained and saved on disk: lite v1 (3.3 MB), DeBERTa v1–v5 and seed-43 copies
  (~715 MB each), ONNX exports of v1–v3. `models/medguard-v4` is the primary classifier
  (selected on dev); `medguard-v5` and `v5-seed43` are later experiments that did not
  replace v4. Weights are excluded from git by `.gitignore`.
- Training: `training/train_lite.py`, `training/train.py`, `training/export_onnx.py`,
  deterministic synthetic generators `synthetic_v3/v4/v5.py`, short-form augmentation,
  experiment log (`training/experiments.md`, D1–D8, L1–L12), round-5 proposal.
- Data: 21 JSONL files (about 14.7k rows) plus raw generator batches: MedAttack v0
  templates, LLM batches, combined training rounds 2–5, locked sets (test, held-out,
  probe v1–v4, dev v2) with SHA-256 lock file and read-only enforcement.
- Documentation: README with measured tables, `models/README.md`, `training/README.md`,
  `data/README.md`, `data/prompts.md`, `data/train_test_overlap.md`,
  `training/round5_proposal.md`.

## Functional components (verified before this phase)

- Hybrid detector inference for all backends; locked sets hash-verified; training
  scripts refuse locked filenames.
- Lite model training reproducible in about 30 seconds on CPU; DeBERTa training scripts
  complete on CPU.

## Missing components (found at inspection)

1. No security engine wrapper: no unified report, risk score, explanation, recommended
   action, enforcement state (ALLOW/FLAG/BLOCK), fail-closed error handling, or logging.
2. No PHI detection or redaction component.
3. No OCR or document-extraction component.
4. No FastAPI service and no command-line interface.
5. No simulation environment or scenarios.
6. No in-repo evaluation tooling: the earlier metrics were measured with a temporary
   scorer outside the repo; no reproducible evaluator, no PHI benchmark, no engine
   benchmark, no graphs (matplotlib not installed).
7. No automated tests.
8. No repository hygiene for publication: no LICENSE, pyproject.toml, configs/,
   scripts/, documentation/, no `.pytest_cache` handling; README said evaluation
   tooling/API/tests "were removed", which was no longer true.
9. No git repository or GitHub remote.

## Required work

Build the engine, PHI detector, OCR/document extraction, API and CLI; make evaluation,
PHI benchmark, simulation and graphs reproducible from the repo; write tests; write
documentation (technical report, model card, dataset, API, reproducibility, security
limitations, test report); publish to GitHub. Reuse the existing trained models
unchanged (no retraining during this phase) so the documented round-4/5 numbers stay
comparable and reproducible.

## Proposed final architecture

Unchanged hybrid detector inside a new fail-safe `MedGuardEngine`:
extraction (`core/ocr.py`) -> validation -> `HybridDetector` (rules + lite v1 by
default, or DeBERTa v4) -> PHI redaction (`core/phi.py`) -> risk/explanation/enforcement
-> structured report + JSONL log, exposed by `core/api.py` (FastAPI) and `core/cli.py`.
Evaluation, simulation and graphs read the same engine. Thresholds stay 0.30 / 0.70 and
rule-label routing stays at 0.8, so the measured detector behaviour is unchanged.
