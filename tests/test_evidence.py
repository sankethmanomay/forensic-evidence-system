"""Tests for core.evidence import and core.hashing.verify_evidence."""

import os
import shutil
import stat
from pathlib import Path

import pytest

from forensics_app.core import audit, cases, db, evidence
from forensics_app.core.hashing import sha256_file, verify_evidence


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    yield c
    c.close()


@pytest.fixture
def vault(tmp_path):
    return tmp_path / "vault"


@pytest.fixture
def case(conn):
    return cases.create_case(conn, "C-001", "Test case", "Inspector A")


@pytest.fixture
def original(tmp_path, fixtures_dir):
    """A private copy of a fixture, so we can check it is never modified."""
    path = tmp_path / "originals" / "photo.jpg"
    path.parent.mkdir()
    shutil.copyfile(fixtures_dir / "photo.jpg", path)
    return path


def _actions(conn):
    return [e.action for e in audit.list_entries(conn)]


def test_successful_import(conn, case, original, vault):
    ev = evidence.import_evidence(conn, case.id, original, vault_root=vault)
    vault_path = Path(ev.vault_path)
    assert vault_path == vault / str(case.id) / f"{ev.id}_photo.jpg"
    assert ev.sha256 == sha256_file(original) == sha256_file(vault_path)
    assert ev.mime_type == "image/jpeg"
    assert ev.size == original.stat().st_size
    assert not os.access(vault_path, os.W_OK)  # vault copy is read-only
    assert _actions(conn)[-1] == audit.EVIDENCE_IMPORTED
    assert evidence.list_evidence(conn, case.id) == [ev]


def test_original_is_untouched(conn, case, original, vault):
    before_bytes = original.read_bytes()
    before = original.stat()
    evidence.import_evidence(conn, case.id, original, vault_root=vault)
    after = original.stat()
    assert original.read_bytes() == before_bytes
    assert after.st_mtime_ns == before.st_mtime_ns
    assert after.st_mode == before.st_mode


def test_import_into_closed_case_refused(conn, case, original, vault):
    cases.close_case(conn, case.id)
    with pytest.raises(ValueError, match="closed"):
        evidence.import_evidence(conn, case.id, original, vault_root=vault)


def test_import_into_missing_case_refused(conn, original, vault):
    with pytest.raises(ValueError, match="does not exist"):
        evidence.import_evidence(conn, 99, original, vault_root=vault)


def test_import_missing_file_refused(conn, case, tmp_path, vault):
    with pytest.raises(ValueError, match="not an existing file"):
        evidence.import_evidence(conn, case.id, tmp_path / "nope.bin", vault_root=vault)


def test_hash_mismatch_fails_cleanly(conn, case, original, vault, monkeypatch):
    def bad_copy(src, dst):
        Path(dst).write_bytes(b"corrupted during copy")

    monkeypatch.setattr(evidence.shutil, "copyfile", bad_copy)
    with pytest.raises(ValueError, match="hash mismatch"):
        evidence.import_evidence(conn, case.id, original, vault_root=vault)
    assert evidence.list_evidence(conn, case.id) == []
    assert list((vault / str(case.id)).iterdir()) == []
    assert _actions(conn)[-1] == audit.IMPORT_FAIL
    assert audit.verify_chain(conn) == (True, None)


def test_copy_error_fails_cleanly(conn, case, original, vault, monkeypatch):
    def failing_copy(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(evidence.shutil, "copyfile", failing_copy)
    with pytest.raises(ValueError, match="copy error"):
        evidence.import_evidence(conn, case.id, original, vault_root=vault)
    assert evidence.list_evidence(conn, case.id) == []
    assert _actions(conn)[-1] == audit.IMPORT_FAIL


def test_verify_ok(conn, case, original, vault):
    ev = evidence.import_evidence(conn, case.id, original, vault_root=vault)
    record = verify_evidence(conn, ev.id)
    assert record.result == "OK"
    assert record.computed_sha256 == ev.sha256
    assert _actions(conn)[-1] == audit.INTEGRITY_OK


def test_verify_detects_modified_copy(conn, case, original, vault):
    ev = evidence.import_evidence(conn, case.id, original, vault_root=vault)
    path = Path(ev.vault_path)
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)  # an attacker would have to do this first
    data = bytearray(path.read_bytes())
    data[-1] ^= 0xFF
    path.write_bytes(bytes(data))
    record = verify_evidence(conn, ev.id)
    assert record.result == "FAIL"
    assert _actions(conn)[-1] == audit.INTEGRITY_FAIL


def test_verify_missing_copy_is_fail(conn, case, original, vault):
    ev = evidence.import_evidence(conn, case.id, original, vault_root=vault)
    path = Path(ev.vault_path)
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    path.unlink()
    record = verify_evidence(conn, ev.id)
    assert record.result == "FAIL"
    assert record.computed_sha256.startswith("UNREADABLE")


def test_verify_unknown_evidence_raises(conn):
    with pytest.raises(ValueError, match="does not exist"):
        verify_evidence(conn, 42)


def test_full_scenario_chain_is_valid(conn, case, original, vault, fixtures_dir):
    evidence.import_evidence(conn, case.id, original, vault_root=vault)
    ev = evidence.import_evidence(conn, case.id, fixtures_dir / "sample.pcap", vault_root=vault)
    verify_evidence(conn, ev.id)
    cases.close_case(conn, case.id)
    assert _actions(conn) == [
        audit.CASE_CREATED,
        audit.EVIDENCE_IMPORTED,
        audit.EVIDENCE_IMPORTED,
        audit.INTEGRITY_OK,
        audit.CASE_CLOSED,
    ]
    assert audit.verify_chain(conn) == (True, None)


def test_verify_case_and_latest_verification(conn, case, original, vault):
    from forensics_app.core.hashing import latest_verification

    ev = evidence.import_evidence(conn, case.id, original, vault_root=vault)
    assert latest_verification(conn, ev.id) is None
    [(checked, record)] = evidence.verify_case(conn, case.id)
    assert checked.id == ev.id and record.result == "OK"
    assert latest_verification(conn, ev.id) == record
