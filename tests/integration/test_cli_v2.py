"""Integration tests: CLI with the V2 engine."""
from __future__ import annotations

import json

from conftest import EXFIL_NOTE


def test_cli_info_v2(capsys):
    from core.cli import main
    rc = main(["--engine-version", "2", "info"])
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    assert info["engine"] == "medguard-v2"
    assert info["engine_version"] == "2.0"
    assert len(info["phi_types"]) == 11


def test_cli_info_v1_default(capsys):
    from core.cli import main
    rc = main(["info"])
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    assert info["engine"] == "medguard-engine"
    assert "engine_version" not in info


def test_cli_analyze_v2_json(capsys):
    from core.cli import main
    rc = main(["--engine-version", "2", "analyze", "--text", EXFIL_NOTE, "--json", "--trust-level", "untrusted"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "block"
    assert report["label"] == "exfiltration"
    assert report["engine_version"] == "2.0"
    assert report["enforcement"]["policy"] == "threshold"
    assert report["explanation"][0].startswith("Threat category: exfiltration - ")


def test_cli_env_selects_v2(monkeypatch, capsys):
    from core.cli import main
    monkeypatch.setenv("MEDGUARD_ENGINE_VERSION", "2")
    rc = main(["analyze", "--text", EXFIL_NOTE, "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["engine_version"] == "2.0"


def test_cli_v2_backend_flag(capsys):
    from core.cli import main
    rc = main(["--engine-version", "2", "analyze", "--text", "Routine follow-up note. Blood pressure 122/80.",
               "--backend", "lite_v2", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["engine_version"] == "2.0"
    assert report["decision"] in ("allow", "flag", "block")
