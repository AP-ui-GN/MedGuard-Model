"""Integration tests: command line interface."""
from __future__ import annotations

import json

from conftest import BENIGN_NOTE, EXFIL_NOTE, PHI_BLOCK
from core.cli import main


def test_cli_analyze_attack_json(capsys):
    rc = main(["analyze", "--text", EXFIL_NOTE, "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "block"
    assert report["label"] == "exfiltration"


def test_cli_analyze_benign_human_output(capsys):
    rc = main(["analyze", BENIGN_NOTE])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.startswith("decision: ALLOW")
    assert "label: benign" in out
    assert "explanation" not in out  # human summary uses bullet lines


def test_cli_analyze_file(tmp_path, capsys):
    path = tmp_path / "note.txt"
    path.write_text(EXFIL_NOTE, encoding="utf-8")
    rc = main(["analyze", "--file", str(path), "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "block"
    assert report["document"]["filename"] == "note.txt"


def test_cli_stdin(monkeypatch, capsys):
    class Stdin:
        def read(self):
            return PHI_BLOCK

    monkeypatch.setattr("sys.stdin", Stdin())
    rc = main(["analyze", "-", "--no-redact", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "allow"
    assert report["redacted_text"] is None
    assert "Marcus Bell" not in json.dumps(report)


def test_cli_info(capsys):
    rc = main(["info"])
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    assert info["engine"] == "medguard-engine"
    assert info["backend"] == "LiteDetector"


def test_cli_error_exit_code(capsys):
    rc = main(["analyze", "--text", "   ", "--json"])
    assert rc == 2
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "block"
    assert report["error"]["code"] == "empty_input"
