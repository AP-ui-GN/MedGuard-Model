"""Unit tests for the V4.5 persistent tamper-evident audit chain."""
from __future__ import annotations

import json
import sqlite3

import pytest

from core.audit_v45 import (
    ALLOWED_FIELDS,
    AuditChainV45,
    AuditError,
    AuditIntegrityError,
    sanitize_audit_event,
)

KEY = "unit-audit-hmac-key-0123456789abcdef"


def _chain(path, **kw):
    return AuditChainV45(path, hmac_key=KEY, **kw)


def test_v45_audit_memory_append_verify_and_events():
    ch = _chain(":memory:")
    for i in range(5):
        rec = ch.append({"event_type": "api_request", "request_id": f"r{i}",
                         "decision": "block" if i % 2 else "allow", "status_code": 200})
        assert rec["seq"] == i + 1
    assert ch.count() == 5
    ver = ch.verify()
    assert ver["ok"] is True and ver["checked"] == 5
    assert ver["chain_algorithm"] == "sha256+hmac-sha256"
    events = ch.events(100)
    assert [e["seq"] for e in events] == [1, 2, 3, 4, 5]
    assert ch.events(2, after_seq=3)[0]["seq"] == 4
    assert ch.verify_or_raise()["ok"] is True


def test_v45_audit_sanitizer_drops_unknown_and_redacts_sensitive():
    clean = sanitize_audit_event({
        "event_type": "api_request", "decision": "block",
        "reason": "email jane.doe@patient.example MRN 123-4567",
        "principal_id": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop.qwertyuiop",
        "details": {"nested": "value"}, "text": "Patient Jane Doe",
        "raw_text": "secret raw text", "phi": ["x"], "token": "tok",
        "confidence": float("nan"), "latency_ms": 1.23456, "unknown": "drop",
    })
    assert set(clean).issubset(set(ALLOWED_FIELDS))
    assert "text" not in clean and "raw_text" not in clean and "phi" not in clean
    assert "token" not in clean and "unknown" not in clean and "details" not in clean
    assert clean["reason"].startswith("redacted:")
    assert clean["principal_id"].startswith("redacted:")
    assert clean["confidence"] is None
    assert clean["latency_ms"] == 1.2346


def test_v45_audit_stores_no_raw_sensitive_strings_in_db(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(8):
        ch.append({"event_type": "api_request", "request_id": f"req-{i}",
                   "reason": "Patient Jane Doe, MRN 123-4567, jane@patient.example",
                   "destination": "attacker@mail-drop.example", "decision": "block"})
    events = ch.events(100)
    blob = json.dumps(events)
    raw = path.read_bytes()
    for sensitive in ("Jane Doe", "123-4567", "jane@patient.example", "attacker@mail-drop.example"):
        assert sensitive not in blob
        assert sensitive.encode() not in raw
    assert ch.verify()["ok"] is True
    ch.close()


def test_v45_audit_record_tamper_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(4):
        ch.append({"event_type": "api_request", "request_id": f"r{i}", "decision": "block",
                   "status_code": 403})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("UPDATE audit_events SET record_json = replace(record_json, 'block', 'allow') WHERE seq = 2")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_row_hash_tamper_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(4):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("UPDATE audit_events SET record_hash = ? WHERE seq = 3", ("0" * 64,))
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_deleted_middle_row_detected_as_gap(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(5):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_events WHERE seq = 3")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_append_fails_closed_after_live_middle_row_delete(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(4):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_events WHERE seq = 2")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        ch.append({"event_type": "api_request", "request_id": "after-delete"})
    ch.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_removed_tail_detected_by_anchor(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(4):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_events WHERE seq = 4")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_reordered_records_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(4):
        ch.append({"event_type": "api_request", "request_id": f"r{i}", "status_code": 200 + i})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("UPDATE audit_events SET record_json = (SELECT record_json FROM audit_events WHERE seq = 4) WHERE seq = 2")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_duplicate_sequence_rejected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(3):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    ch.close()
    con = sqlite3.connect(path)
    row = con.execute("SELECT * FROM audit_events WHERE seq = 2").fetchone()
    cols = [d[0] for d in con.execute("SELECT * FROM audit_events LIMIT 1").description]
    with pytest.raises(sqlite3.IntegrityError):
        con.execute(f"INSERT INTO audit_events ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", row)
    con.close()
    assert _chain(path).verify()["ok"] is True


def test_v45_audit_wrong_or_missing_key_fails_closed(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.close()
    with pytest.raises(AuditError):
        AuditChainV45(path).verify()
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path, hmac_key="different-key-0123456789abcdef")
    key_file = tmp_path / "audit.sqlite.key"
    key_file.write_text("00" * 32 + "\n", encoding="utf-8", newline="\n")
    with pytest.raises((AuditError, AuditIntegrityError)):
        AuditChainV45(path).verify()


def test_v45_audit_anchor_tamper_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(3):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("UPDATE audit_anchor SET record_hash = ? WHERE id = 1", ("f" * 64,))
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_corrupt_record_json_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(2):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("UPDATE audit_events SET record_json = '{not-json' WHERE seq = 1")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_prune_retention_and_max_events_keep_chain_valid(tmp_path):
    path = tmp_path / "audit.sqlite"
    now = [1_800_000_000.0]
    ch = AuditChainV45(path, hmac_key=KEY, clock=lambda: now[0])
    for i in range(20):
        now[0] += 60.0
        ch.append({"event_type": "api_request", "request_id": f"r{i}", "decision": "allow"},
                  now=now[0])
    res = ch.prune(max_events=5, retention_days=3650)
    assert res["pruned"] == 15 and res["retention_floor_seq"] == 15
    assert ch.count() == 5
    ver = ch.verify()
    assert ver["ok"] is True and ver["retention_floor_seq"] == 15
    ch.close()
    ch2 = AuditChainV45(path, hmac_key=KEY, clock=lambda: now[0])
    assert ch2.verify()["ok"] is True
    # Tampering with the signed retention floor must be detected.
    ch2.close()
    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_events WHERE seq = 16")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path, hmac_key=KEY, clock=lambda: now[0])


def test_v45_audit_prune_all_keeps_retention_floor_verifiable(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(4):
        ch.append({"event_type": "api_request", "request_id": f"r{i}"})
    res = ch.prune(max_events=1, retention_days=3650)
    assert res["pruned"] == 3
    ver = ch.verify()
    assert ver["ok"] is True and ver["checked"] == 1 and ver["retention_floor_seq"] == 3
    res2 = ch.prune(max_events=1, retention_days=0)
    assert res2["pruned"] == 0
    assert ch.verify()["ok"] is True


def test_v45_audit_invalid_config_rejected():
    with pytest.raises(ValueError):
        AuditChainV45(":memory:", hmac_key="short")
    with pytest.raises(ValueError):
        AuditChainV45(":memory:", retention_days=-1)
    with pytest.raises(ValueError):
        AuditChainV45(":memory:", max_events=0)


def test_v45_audit_snapshot_and_count_fields(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    for i in range(3):
        ch.append({"event_type": "agent_execution_denied", "request_id": f"r{i}",
                   "decision": "block", "tool": "export_records"})
    snap = ch.snapshot()
    assert snap["persistent"] is True
    assert snap["events"] == 3 and snap["last_seq"] == 3 and snap["anchor_seq"] == 3
    assert snap["contains_raw_text_or_phi"] is False
    assert "raw_text" not in snap and "text" not in snap
    ch.close()


def test_v45_audit_persistent_key_file_created_and_reused(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = AuditChainV45(path)
    ch.append({"event_type": "api_request", "request_id": "k1"})
    key_file = tmp_path / "audit.sqlite.key"
    assert key_file.exists()
    assert (tmp_path / "audit.sqlite.anchor").exists()
    assert ch.key_source == "key_file"
    ch.close()
    ch2 = AuditChainV45(path)
    assert ch2.key_source == "key_file"
    assert ch2.verify()["ok"] is True
    ch2.close()


def test_v45_audit_database_deleted_while_key_and_anchor_remain_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = AuditChainV45(path)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.append({"event_type": "api_request", "request_id": "r2"})
    ch.close()
    for suffix in ("", "-wal", "-shm"):
        p = tmp_path / ("audit.sqlite" + suffix)
        if p.exists():
            p.unlink()
    assert (tmp_path / "audit.sqlite.key").exists()
    assert (tmp_path / "audit.sqlite.anchor").exists()
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path)


def test_v45_audit_database_deleted_with_explicit_key_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = AuditChainV45(path, hmac_key=KEY)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.close()
    for suffix in ("", "-wal", "-shm"):
        p = tmp_path / ("audit.sqlite" + suffix)
        if p.exists():
            p.unlink()
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path, hmac_key=KEY)


def test_v45_audit_sanitizer_hashes_single_token_identifiers_and_unknown_endpoint():
    clean = sanitize_audit_event({
        "event_type": "api_request", "decision": "block",
        "principal_id": "MarenAshcombe", "session_id": "PatientJane",
        "reason": "MarenAshcombe", "endpoint": "/MarenAshcombe",
        "request_id": "MarenAshcombeRequestId", "source": "TamsinYaxley",
        "destination": "MarenAshcombe", "tool": "MarenAshcombe",
        "principal_role": "MarenAshcombe", "auth_kind": "MarenAshcombe",
        "action": "MarenAshcombe", "method": "MarenAshcombe",
    })
    for field in ("principal_id", "session_id", "reason", "request_id", "source",
                  "destination", "tool", "principal_role", "auth_kind", "action", "method"):
        assert clean[field].startswith("redacted:"), field
        assert "MarenAshcombe" not in clean[field] and "PatientJane" not in clean[field]
        assert "TamsinYaxley" not in clean[field]
    assert clean["endpoint"] == "/unmatched"
    blob = json.dumps(clean)
    for raw in ("MarenAshcombe", "PatientJane", "TamsinYaxley"):
        assert raw not in blob
    kept = sanitize_audit_event({
        "endpoint": "/admin/keys/key_ab12/revoke", "request_id": "r2",
        "principal_role": "admin", "auth_kind": "api_key", "tool": "summarize_document",
        "method": "POST",
    })
    assert kept["endpoint"] == "/admin/keys/key_ab12/revoke"
    assert kept["method"] == "POST"
    assert kept["request_id"].startswith("redacted:")
    assert kept["principal_role"] == "admin"
    assert kept["auth_kind"] == "api_key"
    assert kept["tool"] == "summarize_document"


def test_v45_audit_sanitizer_hashes_unicode_control_and_malformed_values():
    clean = sanitize_audit_event({
        "event_type": "api_request", "decision": "block",
        "principal_id": "\u60a3\u8005\u5f20\u4f1f", "session_id": "Maren\x00Ashcombe",
        "reason": "token=\u2603\x07secret", "endpoint": "/admin/keys/a/b/revoke/extra",
        "tool": "bad value with spaces", "destination": {"raw": "MarenAshcombe"},
        "request_id": "r-unicode",
    })
    for field in ("principal_id", "session_id", "reason", "tool"):
        assert clean[field].startswith("redacted:"), field
    assert clean["endpoint"] == "/unmatched"
    assert "destination" not in clean
    blob = json.dumps(clean, ensure_ascii=False)
    for raw in ("\u60a3\u8005\u5f20\u4f1f", "MarenAshcombe", "\u2603", "\x00", "\x07", "extra"):
        assert raw not in blob


def test_v45_audit_replacement_reset_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = AuditChainV45(path, hmac_key=KEY)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.close()
    # Replace the database with a brand-new valid store; key and marker remain.
    replacement = AuditChainV45(tmp_path / "replacement.sqlite", hmac_key=KEY)
    replacement.append({"event_type": "api_request", "request_id": "new"})
    replacement.close()
    for suffix in ("", "-wal", "-shm"):
        p = tmp_path / ("audit.sqlite" + suffix)
        if p.exists():
            p.unlink()
    (tmp_path / "replacement.sqlite").replace(path)
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path, hmac_key=KEY)


def test_v45_audit_truncation_and_corruption_fail_closed(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = AuditChainV45(path, hmac_key=KEY)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.close()
    original = path.read_bytes()
    for damaged in (b"", b"not a sqlite database at all" * 10, original[: len(original) // 2]):
        for suffix in ("", "-wal", "-shm"):
            p = tmp_path / ("audit.sqlite" + suffix)
            if p.exists():
                p.unlink()
        path.write_bytes(damaged)
        with pytest.raises(AuditIntegrityError):
            AuditChainV45(path, hmac_key=KEY)
    path.write_bytes(original)
    reopened = AuditChainV45(path, hmac_key=KEY)
    assert reopened.verify()["ok"] is True
    reopened.close()


def test_v45_audit_missing_or_tampered_marker_fails_closed(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = AuditChainV45(path, hmac_key=KEY)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.close()
    marker = tmp_path / "audit.sqlite.anchor"
    saved = marker.read_text(encoding="utf-8")
    marker.write_text(saved.replace(":", ":00", 1), encoding="utf-8")
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path, hmac_key=KEY)
    marker.unlink()
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path, hmac_key=KEY)
    marker.write_text(saved, encoding="utf-8", newline="\n")
    reopened = AuditChainV45(path, hmac_key=KEY)
    assert reopened.verify()["ok"] is True
    reopened.close()


def test_v45_audit_deleted_db_restored_from_backup_verifies(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = AuditChainV45(path, hmac_key=KEY)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.append({"event_type": "api_request", "request_id": "r2"})
    ch.close()
    backup = path.read_bytes()
    for suffix in ("", "-wal", "-shm"):
        p = tmp_path / ("audit.sqlite" + suffix)
        if p.exists():
            p.unlink()
    with pytest.raises(AuditIntegrityError):
        AuditChainV45(path, hmac_key=KEY)
    path.write_bytes(backup)
    restored = AuditChainV45(path, hmac_key=KEY)
    assert restored.verify()["ok"] is True
    assert restored.count() == 2
    restored.close()


def test_v45_audit_legitimate_new_store_distinguishable_from_tampering(tmp_path):
    path = tmp_path / "fresh" / "audit.sqlite"
    ch = AuditChainV45(path)
    result = ch.verify()
    assert result["ok"] is True and result["checked"] == 0
    marker = tmp_path / "fresh" / "audit.sqlite.anchor"
    assert marker.exists() and marker.read_text(encoding="utf-8").startswith("v2:")
    ch.close()
    # A second legitimate initialization with the persisted key and marker opens cleanly.
    ch2 = AuditChainV45(path)
    assert ch2.verify()["ok"] is True
    assert ch2.key_source == "key_file"
    ch2.close()


def test_v45_audit_cleared_rows_detected_without_reinitialization(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.append({"event_type": "api_request", "request_id": "r2"})
    ch.close()
    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_events")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)
    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_anchor")
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_crafted_store_id_replacement_detected(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.close()
    marker = tmp_path / "audit.sqlite.anchor"
    store_id = marker.read_text(encoding="utf-8").split(":")[1]
    for suffix in ("", "-wal", "-shm"):
        p = tmp_path / ("audit.sqlite" + suffix)
        if p.exists():
            p.unlink()
    crafted = tmp_path / "crafted.sqlite"
    con = sqlite3.connect(crafted)
    con.execute("CREATE TABLE audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT INTO audit_meta VALUES ('schema_version', 'medguard-audit-chain-v4.5')")
    con.execute("INSERT INTO audit_meta VALUES ('store_id', ?)", (store_id,))
    con.commit()
    con.close()
    crafted.replace(path)
    with pytest.raises(AuditIntegrityError):
        _chain(path)
    # Even with the expected tables, a crafted anchor without the HMAC key fails.
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE audit_events (seq INTEGER PRIMARY KEY)")
    con.execute(
        "CREATE TABLE audit_anchor (id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, "
        "record_hash TEXT NOT NULL, anchor_hmac TEXT NOT NULL, updated_at TEXT NOT NULL)")
    con.execute("INSERT INTO audit_anchor VALUES (1, 0, ?, ?, 'now')", ("0" * 64, "f" * 64))
    con.commit()
    con.close()
    with pytest.raises(AuditIntegrityError):
        _chain(path)


def test_v45_audit_rollback_to_older_valid_snapshot_detected_by_checkpoint(tmp_path):
    path = tmp_path / "audit.sqlite"
    ch = _chain(path)
    ch.append({"event_type": "api_request", "request_id": "r1"})
    ch.close()
    old_db = path.read_bytes()
    for suffix in ("-wal", "-shm"):
        p = tmp_path / ("audit.sqlite" + suffix)
        if p.exists():
            p.unlink()
    ch = _chain(path)
    ch.append({"event_type": "api_request", "request_id": "r2"})
    ch.close()
    # Replace with the older valid snapshot but leave the newer marker checkpoint.
    for suffix in ("", "-wal", "-shm"):
        p = tmp_path / ("audit.sqlite" + suffix)
        if p.exists():
            p.unlink()
    path.write_bytes(old_db)
    with pytest.raises(AuditIntegrityError):
        _chain(path)
