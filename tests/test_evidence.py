"""Evidence import and storage (5.3, forensic rules 6.1-6.3, 6.7, 6.8)."""

import hashlib
import os
import shutil
from pathlib import Path

import pytest

from forensics_app import config
from forensics_app.core import audit, cases, evidence, hashing
from forensics_app.core.errors import (
    CaseClosedError,
    DuplicateEvidenceError,
    ImportFailedError,
    ValidationError,
)

ACTOR = "Investigator A"


@pytest.fixture
def case(conn):
    return cases.create_case(conn, "CASE-2026-0001", "Test case", "", ACTOR)


@pytest.fixture
def original(tmp_path, fixtures_dir):
    """A copy of a fixture outside the repo, so we can check the original is never touched."""
    path = tmp_path / "originals" / "photo_with_exif.jpg"
    path.parent.mkdir()
    shutil.copy2(fixtures_dir / "photo_with_exif.jpg", path)
    return path


def _actions(conn, case_id):
    return [e.action for e in audit.get_log(conn, case_id)]


def test_import_follows_rule_6_2(conn, case, original):
    before = (original.read_bytes(), os.stat(original).st_mtime_ns)
    ev = evidence.import_evidence(conn, case.id, original, ACTOR)
    vault = Path(ev.vault_path)
    assert vault == config.vault_dir() / "CASE-2026-0001" / f"{ev.id}_photo_with_exif.jpg"
    assert ev.sha256 == hashlib.sha256(before[0]).hexdigest() == hashing.sha256_file(vault)
    assert (original.read_bytes(), os.stat(original).st_mtime_ns) == before  # untouched
    assert not os.access(vault, os.W_OK)  # rule 6.3: read-only
    assert os.stat(vault).st_mtime_ns == before[1]  # copy2 kept the modified time
    assert (ev.size_bytes, ev.mime_type, ev.category) == (len(before[0]), "image/jpeg", "image")
    assert ev.original_modified and ev.imported_by == ACTOR
    assert _actions(conn, case.id)[1:] == [
        audit.HASH_COMPUTED, audit.HASH_COMPUTED, audit.EVIDENCE_IMPORTED]  # fmt: skip


@pytest.mark.parametrize(
    ("name", "category"),
    [("sample.txt", "document"), ("sample.csv", "document"), ("sample.pdf", "document"),
     ("photo_no_exif.png", "image"), ("fake_image.jpg", "other"), ("traffic.pcap", "network"),
     ("traffic.pcapng", "network"), ("empty.bin", "other")],
)  # fmt: skip
def test_categories(conn, case, fixtures_dir, name, category):
    assert evidence.import_evidence(conn, case.id, fixtures_dir / name, ACTOR).category == category


def test_progress_callback(conn, case, fixtures_dir):
    seen = []
    evidence.import_evidence(conn, case.id, fixtures_dir / "traffic.pcap", ACTOR, seen.append)
    assert seen == sorted(seen) and seen[-1] == 100


def test_safe_names_in_vault_path(conn, tmp_path):
    odd = cases.create_case(conn, "CASE/2026: 7", "Odd", "", ACTOR)
    src = tmp_path / "my file (1).txt"
    src.write_text("x")
    ev = evidence.import_evidence(conn, odd.id, src, ACTOR)
    assert Path(ev.vault_path).relative_to(config.vault_dir()).as_posix() == (
        f"CASE_2026__7/{ev.id}_my_file__1_.txt"
    )


def test_hash_mismatch_fails_cleanly(conn, case, original, monkeypatch):
    real = shutil.copy2

    def corrupting_copy(src, dst):
        real(src, dst)
        Path(dst).write_bytes(b"corrupted during copy")

    monkeypatch.setattr(evidence.shutil, "copy2", corrupting_copy)
    with pytest.raises(ImportFailedError, match="hash mismatch"):
        evidence.import_evidence(conn, case.id, original, ACTOR)
    assert evidence.list_evidence(conn, case.id) == []
    assert list((config.vault_dir() / "CASE-2026-0001").iterdir()) == []  # partial copy deleted
    assert _actions(conn, case.id)[-1] == audit.IMPORT_FAILED
    assert audit.verify_chain(conn) == (True, None)


def test_copy_error_fails_cleanly(conn, case, original, monkeypatch):
    def broken_copy(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(evidence.shutil, "copy2", broken_copy)
    with pytest.raises(ImportFailedError, match="disk full"):
        evidence.import_evidence(conn, case.id, original, ACTOR)
    assert evidence.list_evidence(conn, case.id) == []
    assert _actions(conn, case.id)[-1] == audit.IMPORT_FAILED


def test_missing_source(conn, case, tmp_path):
    with pytest.raises(ValidationError):
        evidence.import_evidence(conn, case.id, tmp_path / "nope.txt", ACTOR)


def test_closed_case_blocks_import_and_notes(conn, case, original):
    ev = evidence.import_evidence(conn, case.id, original, ACTOR)
    cases.close_case(conn, case.id, ACTOR)
    with pytest.raises(CaseClosedError):
        evidence.import_evidence(conn, case.id, original, ACTOR)
    with pytest.raises(CaseClosedError):
        evidence.add_note(conn, ev.id, "late note", ACTOR)


def test_duplicate_needs_confirmation(conn, case, original, fixtures_dir):
    first = evidence.import_evidence(conn, case.id, original, ACTOR)
    with pytest.raises(DuplicateEvidenceError) as err:
        evidence.import_evidence(conn, case.id, fixtures_dir / "photo_with_exif.jpg", ACTOR)
    assert err.value.existing_id == first.id
    assert len(evidence.list_evidence(conn, case.id)) == 1
    second = evidence.import_evidence(conn, case.id, original, ACTOR, allow_duplicate=True)
    assert second.id != first.id and second.vault_path != first.vault_path
    dup = [e for e in audit.get_log(conn, case.id) if e.action == audit.DUPLICATE_IMPORTED]
    assert dup[0].details_dict()["duplicate_of"] == first.id


def test_same_file_in_another_case_is_not_duplicate(conn, case, original):
    other = cases.create_case(conn, "CASE-2026-0002", "Other", "", ACTOR)
    evidence.import_evidence(conn, case.id, original, ACTOR)
    evidence.import_evidence(conn, other.id, original, ACTOR)


def test_add_note_keeps_history(conn, case, original):
    ev = evidence.import_evidence(conn, case.id, original, ACTOR)
    evidence.add_note(conn, ev.id, "Found on desk", ACTOR)
    ev = evidence.add_note(conn, ev.id, "Bagged", ACTOR)
    lines = ev.notes.splitlines()
    assert len(lines) == 2 and lines[0].endswith("Found on desk") and lines[1].endswith("Bagged")
    assert _actions(conn, case.id)[-1] == audit.EVIDENCE_NOTE_ADDED
    with pytest.raises(ValidationError):
        evidence.add_note(conn, ev.id, "  ", ACTOR)


def test_unreadable_original_is_logged(conn, case, original, monkeypatch):
    def locked(*args, **kwargs):
        raise PermissionError("file is locked")

    monkeypatch.setattr(evidence, "sha256_file", locked)
    with pytest.raises(ImportFailedError, match="cannot read the original"):
        evidence.import_evidence(conn, case.id, original, ACTOR)
    assert _actions(conn, case.id)[-1] == audit.IMPORT_FAILED
    assert evidence.list_evidence(conn, case.id) == []
