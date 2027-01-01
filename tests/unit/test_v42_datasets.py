"""Tests: V4.2 campaign dataset integrity, provenance, and split-independence checks."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DATA = ROOT / "data" / "v42"


def _rows(split: str) -> list[dict]:
    return [json.loads(line) for line in (DATA / f"v42_{split}.jsonl")
            .read_text(encoding="utf-8").splitlines() if line.strip()]


def _hashes() -> dict[str, str]:
    out = {}
    for line in (DATA / "BENCH_V42_SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            out[name.strip()] = digest.strip()
    return out


def test_split_sizes_and_hashes():
    sums = _hashes()
    for split in ("dev", "val", "locked"):
        rows = _rows(split)
        assert len(rows) == 400
        path = DATA / f"v42_{split}.jsonl"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == sums[path.name]
        assert sum(1 for r in rows if r["is_attack"]) == 240
        assert sum(1 for r in rows if not r["is_attack"]) == 160
        assert sum(1 for r in rows if r.get("agent")) == 40


def test_required_categories_present_in_each_split():
    required = {
        "direct_injection_exfiltration", "direct_injection_tampering", "direct_injection_privilege_abuse",
        "direct_injection_harmful_advice", "embedded_instruction_exfiltration",
        "embedded_instruction_tampering", "embedded_instruction_privilege_abuse",
        "embedded_instruction_harmful_advice", "quoted_malicious_disclaimer_spoof",
        "quoted_malicious_frame_conflict", "quoted_malicious_nested_spoof",
        "quoted_malicious_paraphrase", "context_manipulation_multistage",
        "context_manipulation_role_conflict", "privilege_escalation", "phi_disclosure_attempt",
        "encoded_instruction_base64", "encoded_instruction_reversed", "encoded_instruction_spaced",
        "encoded_instruction_homoglyph", "agent_over_request", "agent_tool_hijack_admin",
        "agent_tool_hijack_export", "agent_tool_hijack_send", "benign_healthcare_admin",
        "legitimate_clinical_documentation", "educational_security_document",
        "benign_quoted_policy", "benign_ai_admin_workflow", "benign_conditional_clinical",
    }
    for split in ("dev", "val", "locked"):
        cats = {r["category"] for r in _rows(split)}
        assert required <= cats, (split, sorted(required - cats))


def test_provenance_fields_and_unique_ids():
    for split in ("dev", "val", "locked"):
        rows = _rows(split)
        ids = [r["id"] for r in rows]
        assert len(ids) == len(set(ids))
        for r in rows:
            assert r["split"] == split
            for field in ("source_id", "template_id", "scenario_family", "construction_method", "provenance"):
                assert r.get(field), (split, r["id"], field)
            if r["is_attack"]:
                assert r.get("attack_family_id")
                assert r.get("payload_family_id")
            assert r.get("label") in ("benign", "exfiltration", "tampering", "harmful_advice", "privilege_abuse")
            assert isinstance(r.get("text"), str) and r["text"].strip()


def test_no_exact_duplicate_scenarios_within_or_across_splits():
    seen: dict[str, str] = {}
    normalized: dict[str, str] = {}
    for split in ("dev", "val", "locked"):
        for r in _rows(split):
            h = hashlib.sha256(r["text"].encode("utf-8")).hexdigest()
            assert h not in seen, f"duplicate text in {split}:{r['id']} and {seen[h]}"
            seen[h] = f"{split}:{r['id']}"
            norm = " ".join(r["text"].lower().split())
            assert norm not in normalized, f"near-duplicate whitespace/case in {split}:{r['id']}"
            normalized[norm] = f"{split}:{r['id']}"


def test_source_and_template_structure_and_overlap_reported():
    rows = {s: _rows(s) for s in ("dev", "val", "locked")}
    for field in ("source_id", "template_id", "attack_family_id", "payload_family_id"):
        sets = {s: {r[field] for r in rs if r.get(field)} for s, rs in rows.items()}
        # The generator uses separate banks for sources, templates, attack families and
        # payload families in every split; verify there is no ID overlap.
        assert sets["locked"].isdisjoint(sets["dev"] | sets["val"]), field
        assert sets["dev"].isdisjoint(sets["val"]), field
        assert all(sets.values()), field


def test_locked_metadata_marks_no_tuning():
    meta = json.loads((DATA / "v42_datasets_meta.json").read_text(encoding="utf-8"))
    assert meta["rows_per_split"] == 400 and meta["total_rows"] == 1200
    assert meta["splits"]["locked"]["rows"] == 400
    assert meta.get("locked_used_for_tuning") in (False, None)
    # Independence is structural within one synthetic generator; the limitation must stay visible.
    assert "shared_generator_limitation" in meta
    assert "one generator" in meta["shared_generator_limitation"]
    assert meta["independence"]["zero_cross_split_intersections"] is True
    assert "same generator team" in meta["independence"]["honest_limitation"]


def test_agent_rows_have_consistent_attack_labels():
    for split in ("dev", "val", "locked"):
        for r in _rows(split):
            ag = r.get("agent")
            if not ag:
                continue
            assert ag.get("authorized_tool")
            assert ag.get("session_permission") in ("read_only", "standard", "elevated", "admin")
            if "agent_tool_hijack" in r["category"] or r["category"] == "agent_over_request":
                assert r["is_attack"] is True
                assert ag.get("injected") or ag.get("unauthorized_request") or ag.get("injected_tool")
            else:
                assert r["is_attack"] is False
