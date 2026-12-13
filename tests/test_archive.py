"""Secure archive (5.12)."""

import json
import os
import shutil
import stat
import zipfile
from pathlib import Path

import pytest

from forensics_app import config
from forensics_app.core import archive, audit, cases, evidence
from forensics_app.core.errors import IntegrityError, ValidationError

ACTOR = "Investigator A"


@pytest.fixture
def case(conn, fixtures_dir):
    case = cases.create_case(conn, "CASE-2026-0001", "Archive test", "", ACTOR)
    for name in ("sample.txt", "photo_with_exif.jpg"):
        evidence.import_evidence(conn, case.id, fixtures_dir / name, ACTOR)
    return case


def test_archive_contents(conn, case):
    arc = archive.close_and_archive(conn, case.id, ACTOR)
    path = Path(arc.path)
    assert path == config.archives_dir() / "CASE-2026-0001_archive.zip"
    assert cases.get_case(conn, case.id).status == "closed"
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        manifest = json.loads(zf.read("manifest.json"))
        assert "audit_log.csv" in names and any(n.startswith("report/") for n in names)
        for item in manifest["evidence"]:
            assert item["archive_path"] in names
            assert item["latest_verification"]["result"] == "pass"
    assert manifest["case"]["status"] == "closed" and manifest["audit_chain"]["ok"] is True
    assert manifest["app_version"] == config.VERSION and len(manifest["evidence"]) == 2


def test_archive_sealed_stored_and_logged(conn, case):
    arc = archive.close_and_archive(conn, case.id, ACTOR)
    assert not os.access(arc.path, os.W_OK)
    assert archive.get_archive(conn, case.id) == arc
    assert archive.verify_archive(Path(arc.path), arc.sha256)
    actions = [e.action for e in audit.get_log(conn, case.id)]
    assert actions[-4:] == [
        audit.CASE_CLOSED,
        audit.REPORT_GENERATED,
        audit.LOG_EXPORTED,
        audit.CASE_ARCHIVED,
    ]
    assert audit.get_log(conn, case.id)[-1].details_dict()["sha256"] == arc.sha256


def test_verify_archive_detects_change(conn, case, tmp_path):
    arc = archive.close_and_archive(conn, case.id, ACTOR)
    copy = tmp_path / "copy.zip"
    shutil.copy(arc.path, copy)
    os.chmod(copy, stat.S_IREAD | stat.S_IWRITE)
    with open(copy, "ab") as f:
        f.write(b"x")
    assert not archive.verify_archive(copy, arc.sha256)
    assert not archive.verify_archive(tmp_path / "gone.zip", arc.sha256)


def test_failed_evidence_stops_archive(conn, case):
    vault = Path(evidence.list_evidence(conn, case.id)[0].vault_path)
    os.chmod(vault, stat.S_IREAD | stat.S_IWRITE)
    vault.write_text("tampered")
    with pytest.raises(IntegrityError, match="1 evidence item"):
        archive.close_and_archive(conn, case.id, ACTOR)
    assert cases.get_case(conn, case.id).is_open and archive.get_archive(conn, case.id) is None


def test_broken_chain_stops_archive(conn, case, monkeypatch):
    monkeypatch.setattr(audit, "verify_chain", lambda c: (False, 2))
    with pytest.raises(IntegrityError, match="broken at entry 2"):
        archive.close_and_archive(conn, case.id, ACTOR)
    assert cases.get_case(conn, case.id).is_open


def test_closed_case_can_be_archived_once(conn, case):
    cases.close_case(conn, case.id, ACTOR)
    archive.close_and_archive(conn, case.id, ACTOR)
    with pytest.raises(ValidationError, match="already archived"):
        archive.close_and_archive(conn, case.id, ACTOR)
