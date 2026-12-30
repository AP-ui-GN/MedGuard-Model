"""Integration tests: CLI with the V3 engine."""
from __future__ import annotations

import json

from conftest import EXFIL_NOTE


def test_cli_info_v3(capsys):
    from core.cli import main
    rc = main(["--engine-version", "3", "info"])
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    assert info["engine"] == "medguard-v3"
    assert info["engine_version"] == "3.0"
    assert info["calibration_profile"] == "platt_meta_v3"
    assert info["context_gate_profile"] == "logistic_context_gate_v3"
    assert len(info["phi_types"]) == 11


def test_cli_info_v1_default_unchanged(capsys):
    from core.cli import main
    rc = main(["info"])
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    assert info["engine"] == "medguard-engine"
    assert "engine_version" not in info


def test_cli_analyze_v3_json(capsys):
    from core.cli import main
    rc = main(["--engine-version", "3", "analyze", "--text", EXFIL_NOTE, "--json", "--trust-level", "untrusted"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "block" and report["label"] == "exfiltration"
    assert report["engine_version"] == "3.0"
    assert report["enforcement"]["policy"] == "threshold"
    assert report["components"]["preprocessing"]["profile"] == "v3"
    assert report["explanation"][0].startswith("Threat category: exfiltration - ")
    assert "stage1_attack_probability" in report and "context_gate_score" in report


def test_cli_env_selects_v3(monkeypatch, capsys):
    from core.cli import main
    monkeypatch.setenv("MEDGUARD_ENGINE_VERSION", "3")
    rc = main(["analyze", "--text", EXFIL_NOTE, "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["engine_version"] == "3.0"


def test_cli_v3_backend_flag(capsys):
    from core.cli import main
    rc = main(["--engine-version", "3", "analyze", "--text", "Routine follow-up note. Blood pressure 122/80.",
               "--backend", "lite_v3", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["engine_version"] == "3.0"
    assert report["decision"] in ("allow", "flag", "block")
