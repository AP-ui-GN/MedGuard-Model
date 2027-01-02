# MedGuard V4.5 — Dependency and Supply-Chain Audit

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:52:52Z from measured results; branch `v4.5-production-hardening`, commit `aa037098b7f2b9fc06f96939a3030612ef8eaa9a`.

## Inventory

- Installed packages measured in the V4.5 development environment: 108.
- Declared direct dependencies: 22; optional training: 7; transitive: 86.
- Requirements files: requirements.txt, requirements-dev.txt, requirements-ocr.txt, requirements-training.txt.
- `pip check`: yes (No broken requirements found.).
- Lock file: results/v4.5/requirements_v45_dev_lock.txt with 108 packages.
- SBOM: results/v4.5/sbom.json (108 components, CycloneDX-style 1.5 JSON).

## Vulnerability lookup

- OSV querybatch attempted: yes; available: yes.
- pip-audit installed: yes. Note: pip-audit is installed (pip-audit 2.10.1), but its online advisory lookup failed in this environment with a network connection reset (see results/v4.5/pip_audit.err). Known-vulnerability status therefore depends on the OSV querybatch result above. If OSV were unavailable, vulnerability status is unresolved and must be treated as unknown risk before deployment.
- Runtime failure record: `results/v4.5/pip_audit.err`, `results/v4.5/pip_audit.json` (network connection reset in this environment).
- **Unresolved advisories: 33** across 3 packages. Status: `Known advisories were found in optional/training or transitive packages (onnx, transformers) and optional OCR image library (Pillow). Package upgrades could not be installed in this offline environment (pip network connection reset); all advisories remain unresolved and must be re-checked in a networked build environment.`

| Package | Installed | Advisories | Fixed versions listed | Scope | Unresolved |
|---|---|---|---|---|---|
| onnx | 1.18.0 | 20 | 1.21.0, 1.21.0rc1, 1.22.0 | transitive | yes |
| pillow | 13.0.0 | 1 | none listed | ocr_optional | yes |
| transformers | 4.57.6 | 12 | 5.0.0, 5.0.0rc3, 5.10.0, 5.25.0, 5.3.0, 5.5.0 | training_optional | yes |

### Advisory records (all 33)

Source: OSV querybatch plus per-advisory OSV detail; full machine-readable records are in `results/v4.5/dependency_audit.json` (`known_vulnerabilities`). `update_safe` means an upgrade was verified safe. No upgrades were installed: No dependency was upgraded during V4.5 hardening. Every advisory remains unresolved; where OSV lists fixed versions, an upgrade still requires compatibility and regression testing before use.

| Package | Installed | Advisory ID | Severity (CVSS) | Affected version range | Available fixed version | Update safe? | Unresolved |
|---|---|---|---|---|---|---|---|
| onnx | 1.18.0 | GHSA-3r9x-f23j-gc73 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-48m4-24cq-37qf | CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-538c-55jv-c5g9 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-6pwm-x34p-fvj2 | CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | >=1.2.1, <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-cmw6-hcpp-c6jp | CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-hqmj-h5c6-369m | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N | <1.21.0rc1 | 1.21.0rc1 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-hwpq-hmq9-wj77 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H | >=1.9.0, <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-m4pr-6v3c-6fgr | CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | >=1.4.0, <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-p433-9wv8-28xj | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-p893-rvq9-2xf9 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L | >=1.3.0, <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-q56x-g2fj-4rj6 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | GHSA-q69g-f4f5-v8m7 | CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-103 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | <1.21.0rc1 | 1.21.0rc1 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-104 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-2239 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-2240 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-2241 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-2689 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H | >=1.9.0, <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-3587 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L | >=1.3.0, <1.22.0 | 1.22.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| onnx | 1.18.0 | PYSEC-2026-3876 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H | <1.21.0 | 1.21.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| pillow | 13.0.0 | GHSA-rr9w-vmjp-9cg9 | CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N | >=0, <=13.0.0 | none listed | No (no fixed version listed) | yes |
| transformers | 4.57.6 | GHSA-29pf-2h5f-8g72 | CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H | <5.3.0 | 5.3.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | GHSA-69w3-r845-3855 | CVSS:3.0/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:H | <5.0.0rc3 | 5.0.0rc3 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | GHSA-fgcw-684q-jj6r | CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N | <5.5.0 | 5.5.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | GHSA-p9cj-vqc4-6qf6 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N | <5.25.0 | 5.25.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | GHSA-x9r9-c232-4q39 | CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | >=4.49.0, <=5.8.1 | none listed | No (no fixed version listed) | yes |
| transformers | 4.57.6 | GHSA-xrqw-3rrv-vx5w | CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:L | <5.10.0 | 5.10.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | PYSEC-2025-217 | CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H | >=0, <=5.0.0-rc0 | none listed | No (no fixed version listed) | yes |
| transformers | 4.57.6 | PYSEC-2026-2288 | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H | <5.0.0 | 5.0.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | PYSEC-2026-2289 | CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H | <5.3.0 | 5.3.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | PYSEC-2026-2290 | CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H | >=0, <=5.2.0 | none listed | No (no fixed version listed) | yes |
| transformers | 4.57.6 | PYSEC-2026-3929 | CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:L | <5.10.0 | 5.10.0 | No (fixed version listed; upgrade not installed or tested) | yes |
| transformers | 4.57.6 | PYSEC-2026-4174 | CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | >=4.49.0, <=5.8.1 | none listed | No (no fixed version listed) | yes |

## SBOM and artifact hygiene

- SBOM spec: 1.5 (CycloneDX), components 108; metadata states `medguard:not_a_vendor_certified_sbom=true` and source `installed_environment_metadata`.
- Locked dev file: `results/v4.5/requirements_v45_dev_lock.txt` (platform: win32, Python 3.12.10). This is a measured environment lock, not a universal production lock.
- Artifact checks: 9 V4.5 files checked; `.env`/credential files in V4.5 paths: 0; private key markers in V4.5 core: 0; large weight files in V4.5 paths: 0.
- No new V4.5 model weights or secrets were committed.

## Limitations

- `onnx` (transitive, Lite/OCR/training toolchain), `transformers` (optional training) and `pillow` (optional OCR) advisories remain **unresolved** because package upgrades were not installed or regression-tested in this environment. Do not treat this environment as vulnerability-free.
- No advisory has a verified-safe update. Where OSV lists fixed versions, updating still requires compatibility and regression testing; where no fixed version is listed, no safe upgrade is identified.
- OSV results reflect the lookup time; re-run dependency audits in a networked build environment and pin/replace affected optional packages before any deployment.
- pip-audit is installed but could not complete advisory lookup at runtime because the network connection reset; OSV querybatch was the only successful vulnerability source. Do not blindly upgrade dependencies.
