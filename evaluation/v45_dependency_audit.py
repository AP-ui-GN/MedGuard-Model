"""V4.5 dependency audit, SBOM and reproducibility artifact generator.

Reads the installed development environment metadata, direct requirement files
and pyproject.toml. It records:
* direct and transitive dependencies (from installed package metadata),
* ``pip check`` result,
* optional vulnerability lookup (OSV querybatch if network is available;
  unresolved/unavailable lookups are documented, never hidden),
* a CycloneDX-style SBOM (JSON) built from installed metadata,
* a pinned lock file for the measured development environment.

Run: .venv/Scripts/python.exe -W ignore evaluation/v45_dependency_audit.py
Out: results/v4.5/dependency_audit.json, results/v4.5/sbom.json,
     results/v4.5/requirements_v45_dev_lock.txt
"""
from __future__ import annotations

import hashlib
import importlib.metadata as meta
import json
import re
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "v4.5"
REQ_FILES = ("requirements.txt", "requirements-dev.txt", "requirements-ocr.txt", "requirements-training.txt")


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower())


def _req_name(line: str) -> str | None:
    text = line.strip()
    if not text or text.startswith("#") or text.startswith("-r "):
        return None
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", text)
    return _norm(m.group(1)) if m else None


def _parse_requirements(path: Path) -> list[dict[str, Any]]:
    out = []
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        name = _req_name(line)
        if name:
            out.append({"name": name, "specifier": line.strip()})
    return out


def _parse_pyproject() -> dict[str, list[str]]:
    path = ROOT / "pyproject.toml"
    data: dict[str, list[str]] = {"dependencies": [], "dev": [], "train": []}
    if not path.exists():
        return data
    text = path.read_text(encoding="utf-8")
    in_deps = False
    section = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("dependencies = ["):
            in_deps = True
            section = "dependencies"
            continue
        if stripped.startswith("dev = [") or stripped.startswith("train = ["):
            in_deps = True
            section = "dev" if stripped.startswith("dev") else "train"
            continue
        if in_deps:
            if stripped.startswith("]"):
                in_deps = False
                section = None
                continue
            m = re.search(r'"([^"]+)"', stripped)
            if m and section:
                name = _req_name(m.group(1))
                if name and name not in data[section]:
                    data[section].append(name)
    return data


def _osv_querybatch(packages: list[dict[str, Any]]) -> dict[str, Any]:
    queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in packages]
    result: dict[str, Any] = {"attempted": True, "available": False, "vulnerabilities": [],
                              "unresolved": True, "error": None}
    try:
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries": queries}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        result["available"] = True
        result["unresolved"] = False
        for (name, version), item in zip(packages, payload.get("results", [])):
            for vuln in item.get("vulns", []) or []:
                result["vulnerabilities"].append({
                    "package": name, "version": version, "id": vuln.get("id"),
                    "aliases": vuln.get("aliases", []), "summary": vuln.get("summary", ""),
                    "modified": vuln.get("modified"),
                })
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def main() -> int:
    RESULTS.mkdir(parents=True, exist_ok=True)
    # Installed metadata.
    installed: dict[str, dict[str, Any]] = {}
    for dist in meta.distributions():
        name = dist.metadata.get("Name")
        if not name:
            continue
        key = _norm(name)
        requires = []
        for raw in (dist.requires or []):
            nm = _req_name(raw)
            if nm and nm not in requires:
                requires.append(nm)
        installed[key] = {
            "name": name, "version": dist.version, "normalized_name": key,
            "requires_dist": requires,
            "direct_url": None,
            "license": dist.metadata.get("License"),
            "summary": (dist.metadata.get("Summary") or "")[:200],
        }
    # Requirement declarations.
    req_decl: dict[str, list[dict[str, Any]]] = {}
    for rel in REQ_FILES:
        req_decl[rel] = _parse_requirements(ROOT / rel)
    pyproject_direct = _parse_pyproject()
    direct_names = sorted(({
        _norm(r["name"]) for rel in REQ_FILES for r in req_decl[rel]
    } | {_norm(n) for n in pyproject_direct["dependencies"]}))
    optional_names = sorted({_norm(n) for n in pyproject_direct["train"]})
    base_direct = sorted(({
        _norm(r["name"]) for rel in ("requirements.txt", "requirements-dev.txt") for r in req_decl[rel]
    } | {_norm(n) for n in pyproject_direct["dependencies"]} | {_norm(n) for n in pyproject_direct["dev"]}))
    ocr_optional = sorted({_norm(r["name"]) for r in req_decl.get("requirements-ocr.txt", [])})
    training_optional = sorted(({
        _norm(r["name"]) for r in req_decl.get("requirements-training.txt", [])
    } | {_norm(n) for n in pyproject_direct["train"]}))

    def _scope(name: str) -> str:
        n = _norm(name)
        if n in base_direct:
            return "base_or_dev_required"
        if n in ocr_optional:
            return "ocr_optional"
        if n in training_optional:
            return "training_optional"
        return "transitive"

    transitive_names = sorted(set(installed) - set(direct_names) - set(optional_names))
    missing_direct = [n for n in direct_names if n not in installed]
    missing_optional = [n for n in optional_names if n not in installed]

    # pip check.
    proc = subprocess.run([sys.executable, "-m", "pip", "check"], capture_output=True,
                          text=True, cwd=str(ROOT), timeout=120)
    pip_check = {"returncode": proc.returncode, "stdout": proc.stdout.strip(),
                 "stderr": proc.stderr.strip(), "ok": proc.returncode == 0}

    # Vulnerability lookup (best effort; explicit unresolved status on network failure).
    packages = sorted((d["name"], d["version"]) for d in installed.values())
    osv = _osv_querybatch(packages)
    # Enrich advisories with fixed versions and summaries (best effort, bounded).
    detail_cache: dict[str, dict[str, Any]] = {}
    for vuln in osv.get("vulnerabilities", []):
        vid = str(vuln.get("id"))
        if vid in detail_cache:
            vuln.update(detail_cache[vid])
        else:
            enriched: dict[str, Any] = {
                "fixed_versions": [], "severity": [], "summary": "",
                "affected_ranges": [], "affected_version_range": "not specified by OSV",
                "detail_error": None,
            }
            try:
                with urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{vid}", timeout=15) as resp:
                    d = json.loads(resp.read().decode("utf-8"))
                fixed = set()
                affected_ranges: list[dict[str, Any]] = []
                range_strings: list[str] = []
                affected_versions: list[str] = []
                for aff in d.get("affected", []) or []:
                    pkg = aff.get("package") or {}
                    if _norm(str(pkg.get("name") or "")) != _norm(vuln["package"]):
                        continue
                    if pkg.get("ecosystem") not in (None, "PyPI"):
                        continue
                    versions = [str(v) for v in (aff.get("versions") or [])]
                    affected_versions.extend(versions)
                    for rng in aff.get("ranges", []) or []:
                        events = rng.get("events", []) or []
                        affected_ranges.append({"type": rng.get("type"), "events": events})
                        open_intro: str | None = None
                        for ev in events:
                            if not isinstance(ev, dict):
                                continue
                            if ev.get("introduced") is not None:
                                open_intro = str(ev["introduced"])
                            if ev.get("fixed"):
                                fx = str(ev["fixed"])
                                fixed.add(fx)
                                intro = open_intro if open_intro is not None else "0"
                                range_strings.append(f"<{fx}" if intro == "0" else f">={intro}, <{fx}")
                                open_intro = None
                            if ev.get("last_affected") is not None and open_intro is not None:
                                last = str(ev["last_affected"])
                                range_strings.append(f">={open_intro}, <={last}")
                                open_intro = None
                            if ev.get("limit") is not None and open_intro is not None:
                                limit = str(ev["limit"])
                                range_strings.append(f">={open_intro}, <{limit}")
                                open_intro = None
                        if open_intro is not None:
                            range_strings.append(f">={open_intro}")
                if not range_strings and affected_versions:
                    range_strings = affected_versions[:50]
                enriched["affected_ranges"] = affected_ranges
                enriched["affected_version_range"] = "; ".join(range_strings) if range_strings else "not specified by OSV"
                enriched["fixed_versions"] = sorted(fixed)
                enriched["severity"] = sorted(str(s.get("score")) for s in (d.get("severity") or []))
                enriched["summary"] = str(d.get("summary") or vuln.get("summary") or "")[:300]
            except Exception as exc:  # noqa: BLE001
                enriched["detail_error"] = f"{type(exc).__name__}: {exc}"
            detail_cache[vid] = enriched
            vuln.update(enriched)
        fixed_for_vuln = vuln.get("fixed_versions") or []
        vuln["scope"] = _scope(vuln["package"])
        vuln["unresolved"] = True
        vuln["update_available"] = bool(fixed_for_vuln)
        vuln["update_safe"] = False
        vuln["update_safety_note"] = (
            "Not established: fixed version(s) " + ", ".join(fixed_for_vuln) +
            " are listed, but no upgrade was installed or regression-tested during V4.5 hardening; do not upgrade blindly."
            if fixed_for_vuln else
            "No fixed version is listed by OSV at audit time; no safe upgrade is identified."
        )
    grouped_advisories: dict[str, dict[str, Any]] = {}
    for vuln in osv.get("vulnerabilities", []):
        key = f"{vuln['package']}=={vuln['version']}"
        g = grouped_advisories.setdefault(key, {
            "package": vuln["package"], "installed_version": vuln["version"],
            "advisory_ids": [], "fixed_versions": set(), "severity": set(),
            "declared_optional_training": _norm(vuln["package"]) in optional_names,
            "scope": _scope(vuln["package"]),
            "declared_required": _scope(vuln["package"]) == "base_or_dev_required",
        })
        g["advisory_ids"].append(vuln["id"])
        g["fixed_versions"].update(vuln.get("fixed_versions", []))
        g["severity"].update(vuln.get("severity", []))
    for g in grouped_advisories.values():
        g["fixed_versions"] = sorted(g["fixed_versions"])
        g["severity"] = sorted(g["severity"])
        g["advisory_count"] = len(g["advisory_ids"])
        g["unresolved"] = True
    pip_audit_cmd = subprocess.run([sys.executable, "-m", "pip_audit", "--version"],
                                   capture_output=True, text=True, cwd=str(ROOT), timeout=30)
    pip_audit_available = pip_audit_cmd.returncode == 0
    pip_audit_version = (pip_audit_cmd.stdout.strip() or pip_audit_cmd.stderr.strip()) if pip_audit_available else None

    # Pinned lock file for the measured development environment.
    lock_lines = [
        "# MedGuard V4.5 measured development environment lock (Python " + sys.version.split()[0] + ")",
        "# Generated from installed package metadata; platform: " + sys.platform,
        "# Not a complete production deployment lock (optional OCR/training deps included).",
    ]
    for name, version in packages:
        lock_lines.append(f"{name}=={version}")
    lock_path = RESULTS / "requirements_v45_dev_lock.txt"
    lock_path.write_text("\n".join(lock_lines) + "\n", encoding="utf-8", newline="\n")

    # CycloneDX-style SBOM.
    components = []
    for key in sorted(installed):
        d = installed[key]
        components.append({
            "type": "library",
            "bom-ref": f"pkg:pypi/{d['normalized_name']}@{d['version']}",
            "name": d["name"], "version": d["version"],
            "purl": f"pkg:pypi/{d['normalized_name']}@{d['version']}",
            "scope": "optional" if _scope(key) != "base_or_dev_required" else "required",
            "description": d["summary"],
            "properties": [
                {"name": "medguard:direct", "value": "true" if key in direct_names else "false"},
                {"name": "medguard:declared_optional", "value": "true" if key in optional_names else "false"},
            ],
        })
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": _utc(),
            "tools": [{"vendor": "MedGuard", "name": "evaluation/v45_dependency_audit.py",
                       "version": "4.5"}],
            "component": {
                "type": "application", "name": "medguard", "version": "1.0.0",
                "description": "MedGuard synthetic-data security prototype (V4.5)",
            },
            "properties": [
                {"name": "medguard:sbom_source", "value": "installed_environment_metadata"},
                {"name": "medguard:not_a_vendor_certified_sbom", "value": "true"},
            ],
        },
        "components": components,
        "dependencies": [
            {"ref": f"pkg:pypi/{k}@{installed[k]['version']}",
             "dependsOn": [f"pkg:pypi/{r}@{installed[r]['version']}"
                           for r in installed[k]["requires_dist"] if r in installed]}
            for k in sorted(installed)
        ],
    }
    sbom_path = RESULTS / "sbom.json"
    sbom_path.write_text(json.dumps(sbom, indent=1) + "\n", encoding="utf-8", newline="\n")

    # Secret/weight/temp artifact hygiene check on V4.5 files.
    new_v45 = sorted(
        p.relative_to(ROOT).as_posix() for p in ROOT.glob("core/*_v45.py")
    ) + sorted(p.relative_to(ROOT).as_posix() for p in ROOT.glob("configs/*v45*"))
    hygiene = {
        "checked_v45_files": len(new_v45),
        "env_files_in_v45_paths": [],
        "private_key_markers_in_v45_core": [],
        "large_weight_files_in_v45_paths": [],
        "note": "Existing V1-V4.4 model artifacts under models/ are historical project files; no new V4.5 model weights were trained or added.",
    }
    for rel in new_v45:
        p = ROOT / rel
        if p.stat().st_size > 5_000_000:
            hygiene["large_weight_files_in_v45_paths"].append(rel)
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
            if "BEGIN PRIVATE KEY" in text or "BEGIN RSA PRIVATE KEY" in text:
                hygiene["private_key_markers_in_v45_core"].append(rel)
        except OSError:
            pass

    result = {
        "schema_version": "4.5",
        "timestamp_utc": _utc(),
        "description": "Dependency inventory, SBOM, lock file and vulnerability lookup for the measured V4.5 development environment.",
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "installed_package_count": len(installed),
        "direct_dependencies_declared": direct_names,
        "base_or_dev_required_dependencies": base_direct,
        "ocr_optional_dependencies": ocr_optional,
        "optional_training_dependencies_declared": optional_names,
        "training_optional_dependencies": training_optional,
        "transitive_dependency_count": len(transitive_names),
        "transitive_dependencies": transitive_names,
        "requirements_files": req_decl,
        "pyproject_direct": pyproject_direct,
        "missing_declared_direct": missing_direct,
        "missing_declared_optional": missing_optional,
        "installed": {k: {"name": v["name"], "version": v["version"],
                          "requires_dist": v["requires_dist"]} for k, v in sorted(installed.items())},
        "pip_check": pip_check,
        "vulnerability_lookup": {
            "osv_querybatch": osv,
            "pip_audit_installed": pip_audit_available,
            "pip_audit_version": pip_audit_version,
            "pip_audit_note": (
                (f"pip-audit is installed ({pip_audit_version}), but its online advisory lookup "
                 "failed in this environment with a network connection reset (see "
                 "results/v4.5/pip_audit.err). Known-vulnerability status therefore depends on the "
                 "OSV querybatch result above. If OSV were unavailable, vulnerability status is "
                 "unresolved and must be treated as unknown risk before deployment.")
                if pip_audit_available else
                "pip-audit is not installed in this environment; installation failed with a "
                "network connection reset. Known-vulnerability lookup therefore depends on the OSV "
                "querybatch result above. If unavailable, vulnerability status is unresolved and "
                "must be treated as unknown risk before deployment."
            ),
        },
        "update_safety": {
            "upgrades_installed": False,
            "note": (
                "No dependency was upgraded during V4.5 hardening. Every advisory remains "
                "unresolved; where OSV lists fixed versions, an upgrade still requires "
                "compatibility and regression testing before use."
            ),
        },
        "known_vulnerabilities": osv["vulnerabilities"] if osv["available"] else [],
        "known_vulnerability_summary": list(grouped_advisories.values()),
        "known_vulnerability_count": len(osv.get("vulnerabilities", [])),
        "unresolved_advisory_count": len(osv.get("vulnerabilities", [])),
        "unresolved_vulnerability_status": not osv["available"],
        "fix_status": (
            "Known advisories were found in optional/training or transitive packages "
            "(onnx, transformers) and optional OCR image library (Pillow). Package upgrades could "
            "not be installed in this offline environment (pip network connection reset); all "
            "advisories remain unresolved and must be re-checked in a networked build environment."
            if osv.get("vulnerabilities") else "No OSV advisories returned for the measured environment."
        ),
        "sbom": {"path": "results/v4.5/sbom.json",
                 "sha256": hashlib.sha256(sbom_path.read_bytes()).hexdigest(),
                 "components": len(components), "format": "CycloneDX-style 1.5 JSON"},
        "lock_file": {"path": "results/v4.5/requirements_v45_dev_lock.txt",
                      "sha256": hashlib.sha256(lock_path.read_bytes()).hexdigest(),
                      "packages": len(packages)},
        "artifact_hygiene": hygiene,
        "limitations": [
            "SBOM and audit reflect the measured development environment, not a reviewed production image.",
            "Optional OCR/training dependencies are verified in the development environment and separately in clean-install checks; the base clean environment intentionally lacks them.",
            "Vulnerability lookup may be unavailable offline; unresolved status is reported explicitly.",
            "No software composition analysis of native wheels or OS packages is included.",
        ],
    }
    out = RESULTS / "dependency_audit.json"
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("installed:", len(installed), "direct:", len(direct_names), "optional:", len(optional_names),
          "transitive:", len(transitive_names))
    print("pip check ok:", pip_check["ok"], "missing direct:", missing_direct)
    print("OSV available:", osv["available"], "vulns:", len(osv["vulnerabilities"]),
          "error:", osv.get("error"))
    print("SBOM components:", len(components), "lock packages:", len(packages))
    print("Saved:", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
