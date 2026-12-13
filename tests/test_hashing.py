"""SHA-256 (5.4) and integrity verification (5.5, rule 6.5)."""

import hashlib
import os
import stat
from pathlib import Path

import pytest

from forensics_app.core import audit, cases, evidence, hashing
from forensics_app.core.errors import EvidenceNotFoundError

ACTOR = "Investigator A"


def test_sha256_matches_hashlib_across_chunks(tmp_path):
    data = os.urandom(3 * 1024 + 7)
    f = tmp_path / "f.bin"
    f.write_bytes(data)
    assert hashing.sha256_file(f, chunk_size=1024) == hashlib.sha256(data).hexdigest()


def test_progress_reaches_100(tmp_path, fixtures_dir):
    seen = []
    hashing.sha256_file(fixtures_dir / "traffic.pcap", chunk_size=1000, progress_cb=seen.append)
    assert seen == sorted(seen) and seen[-1] == 100
    empty = []
    hashing.sha256_file(fixtures_dir / "empty.bin", progress_cb=empty.append)
    assert empty == [100]


def test_empty_file_hash(fixtures_dir):
    assert hashing.sha256_file(fixtures_dir / "empty.bin") == hashlib.sha256(b"").hexdigest()


@pytest.fixture
def item(conn, fixtures_dir):
    case = cases.create_case(conn, "CASE-T-1", "Test", "", ACTOR)
    return evidence.import_evidence(conn, case.id, fixtures_dir / "sample.txt", ACTOR)


def _make_writable(path):
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


def test_verify_pass(conn, item):
    v = hashing.verify_evidence(conn, item.id, ACTOR)
    assert (v.result, v.computed_sha256, v.verified_by) == ("pass", item.sha256, ACTOR)
    assert audit.get_log(conn)[-1].action == audit.INTEGRITY_PASS
    assert hashing.latest_verification(conn, item.id) == v


def test_tampered_copy_fails(conn, item):
    vault = Path(item.vault_path)
    _make_writable(vault)
    vault.write_bytes(b"tampered")
    v = hashing.verify_evidence(conn, item.id, ACTOR)
    assert v.result == "fail" and v.computed_sha256 != item.sha256
    entry = audit.get_log(conn)[-1]
    assert entry.action == audit.INTEGRITY_FAIL and entry.details_dict()["result"] == "fail"


def test_deleted_copy_is_missing(conn, item):
    vault = Path(item.vault_path)
    _make_writable(vault)
    vault.unlink()
    v = hashing.verify_evidence(conn, item.id, ACTOR)
    assert v.result == "missing" and v.computed_sha256 is None
    assert audit.get_log(conn)[-1].action == audit.INTEGRITY_FAIL


def test_verify_allowed_on_closed_case_and_all_attempts_stored(conn, item):
    cases.close_case(conn, item.case_id, ACTOR)
    results = hashing.verify_case(conn, item.case_id, ACTOR)
    hashing.verify_case(conn, item.case_id, ACTOR)
    assert [v.result for v in results] == ["pass"]
    assert conn.execute("SELECT COUNT(*) FROM verifications").fetchone()[0] == 2
    assert audit.verify_chain(conn) == (True, None)


def test_unknown_evidence(conn):
    with pytest.raises(EvidenceNotFoundError):
        hashing.verify_evidence(conn, 42, ACTOR)
    assert hashing.latest_verification(conn, 42) is None
