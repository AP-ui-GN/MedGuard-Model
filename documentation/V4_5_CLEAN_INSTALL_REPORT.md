# MedGuard V4.5 — Clean-Install Report

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:44:39Z from measured results; branch `v4.5-production-hardening`, commit `6a1f13eec3b5ce4d2f8cdf615dcaed2dcb52586b`.

## Fresh isolated virtual environments (outside the repository)

Source: `results/v4.5/clean_install.json` (2027-01-02T06:11:00Z); Python 3.12.10, platform Windows-11-10.0.26300-SP0. The script verifies probe success and required checks; a probe failure marks the environment as failed rather than passing on CLI checks alone.

### Base + dev environment

- Install command: `pip install -e . -r requirements-dev.txt`
- Install OK: yes; `pip check` OK: yes; elapsed 132.7 s.
- Optional dependency availability: {"pypdf": false, "fitz": false, "PIL": false, "rapidocr_onnxruntime": false, "onnxruntime": false, "torch": false, "transformers": false}
- Probe OK: yes; missing required checks: []; probe error: None
- All checks passed: **yes**

| Check | Result |
|---|---|
| engine_import | yes |
| v45_lite_model_loaded | yes |
| benign_text_allow | yes |
| malicious_text_block | yes |
| audit_verified | yes |
| missing_pdf_dependency_fails_closed | yes |
| missing_image_dependency_fails_closed | yes |
| missing_deberta_dependency_fails_closed | yes |
| api_startup_health | yes |
| api_auth_required | yes |
| api_invalid_token_rejected | yes |
| api_benign_allow | yes |
| api_malicious_block | yes |
| api_rbac_user_forbidden | yes |
| api_rbac_admin_allowed | yes |
| api_malformed_json_secure_error | yes |
| api_audit_verify_ok | yes |
| audit_log_created_without_raw_text | yes |
| cli_default_v1 | yes |
| cli_v45_info | yes |

### Optional OCR extras environment (`requirements-ocr.txt`)

- Present in result: yes
- Install command: `pip install -e . -r requirements-dev.txt -r requirements-ocr.txt`
- Install OK: yes; `pip check` OK: yes; elapsed 150.3 s.
- Optional dependency availability: {"pypdf": true, "fitz": true, "PIL": true, "rapidocr_onnxruntime": true, "onnxruntime": true, "torch": false, "transformers": false}
- Probe OK: yes; missing required checks: []; probe error: None
- All checks passed: **yes**

| Check | Result |
|---|---|
| engine_import | yes |
| v45_lite_model_loaded | yes |
| benign_text_allow | yes |
| malicious_text_block | yes |
| audit_verified | yes |
| missing_deberta_dependency_fails_closed | yes |
| api_startup_health | yes |
| api_auth_required | yes |
| api_invalid_token_rejected | yes |
| api_benign_allow | yes |
| api_malicious_block | yes |
| api_rbac_user_forbidden | yes |
| api_rbac_admin_allowed | yes |
| api_malformed_json_secure_error | yes |
| api_audit_verify_ok | yes |
| audit_log_created_without_raw_text | yes |
| ocr_optional_extraction_works | yes |

### Overall

- `all_checks_passed`: **yes**
- Notes: Base clean environment installs base+dev requirements only; OCR/PDF and DeBERTa extras are expected to be absent and document/DeBERTa paths must fail closed. Optional OCR extras (requirements-ocr.txt) are installed and probed in a separate fresh environment when --ocr-extras is passed; no fresh-environment training-extras DeBERTa install was run in this offline environment.

## Limitations

- No fresh-environment install of `requirements-training.txt` (DeBERTa training/optional ML stack) was performed in this offline environment; that remains outstanding for deployment packaging.
- Package index connections repeatedly reset; installs succeeded after retries. Packages may differ from a future networked environment; re-run clean-install and dependency audit in CI before deployment.
- Optional dependency absence is verified fail-closed by the probes; OCR extras presence is verified in a separate fresh environment, not the base environment.
