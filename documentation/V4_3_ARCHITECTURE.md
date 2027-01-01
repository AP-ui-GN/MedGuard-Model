# MedGuard V4.3 Architecture

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Pipeline
1. Input normalization (inherited from V4) and the existing V4 multi-head Lite or
   DeBERTa detector; no new weights are trained.
2. `ContextVerifierV43` (`core/context_v43.py`): quotation-depth analysis, generalized
   cues, decoding of common obfuscations, split-line continuation recovery, context
   switch/authority checks, verified non-operational education masking, internal-only
   administrative routing recognition, and rule-ID evidence spans.
3. `enforce_policy_v43` (`core/policy_v43.py`): quoted operational wording is held for
   review; verified workflow overrides only apply with a recorded benign workflow context
   and no active, quoted or decoded attack cues; independent multi-intent threat-family
   classification; strict permission/action checks; fail-closed on malformed scores or
   context; monotone dev-fitted probability calibration.
4. `PHIDetectorV43` (`core/phi_v43.py`) for detection, redaction and disclosure risk.
5. Optional document/OCR path (`core/ocr_security_v43.py`): rotated scans, embedded images
   in mixed PDF pages, two-column ordering, quality gates and fail-closed extraction.
6. `MedGuardEngineV43` (`core/engine_v43.py`) combines the stages and returns decision,
   scores, threat type, context evidence, PHI summary, permission assessment, enforcement
   and a safe `execute` flag.

## Version isolation and selection
- `MedGuardEngineV43` subclasses V4.2; V1, V4, V4.1 and V4.2 modules are untouched.
- V1 remains the default. V4.3 is opt-in with `engine_version="4.3"` (Lite) or
  `"4.3-deberta"`, CLI `--engine-version 4.3`, or environment aliases.
- Configuration files: `configs/engine_v43.json` and `configs/calibration_v43.json`.
- Agent security lives in `core/agent_security_v43.py` with a separate registry,
  permission/destination matrix, one-time tickets, response validation and mock toolbox.
- `evaluation/v43_freeze.py` hashes V4.3 code/configs/datasets before final evaluation;
  `evaluation/v43_evaluate.py` refuses final locked/challenge runs if recorded hashes
  differ.

## Trust boundaries and failure behavior
- Unknown permission levels with a requested action are violations.
- Missing, malformed, NaN or non-boolean detector/policy/context values fail closed.
- Quoted operational payloads never execute. Verified overrides never lower thresholds
  for text containing active attack evidence.
- Document extraction errors and incomplete extraction return BLOCK with `execute=false`.
- Agent execution requires an explicit ALLOW, strict boolean `execute=True`, a valid
  policy and permission assessment, and a one-time ticket. Engine exceptions deny execution.
- Calibration is monotone, fitted on dev only, and thresholds are transformed with the
  same map so decisions do not change.

## Evidence artifacts
Measured outputs are under `results/v4.3/`: dataset manifests, dataset audit,
calibration fit, `eval_dev.json`, `eval_val.json`, `locked_final_eval.json`,
`challenge_final_eval.json`, `phi_evaluation.json`, `ocr_evaluation.json`,
`agent_simulation_devval.json`, `agent_simulation_locked.json`, `stress_validation.json`,
`performance_results.json`, `freeze_manifest.json` and `graphs/`.
