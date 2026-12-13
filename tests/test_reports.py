"""Tests for core.reports: PDF generation, re-verification and the logged report hash."""

import base64
import os
import re
import stat
import zlib
from pathlib import Path

import pytest

from forensics_app.core import analysis, audit, cases, db, evidence, reports
from forensics_app.core.hashing import sha256_file


def pdf_text(path: Path) -> str:
    """Decode the PDF's content streams (ASCII85 + Flate, as ReportLab writes them).

    shortcut: searches raw drawing operators, not a real PDF text extractor; enough for tests.
    """
    data = path.read_bytes()
    chunks = []
    for raw in re.findall(rb"stream\r?\n(.*?)endstream", data, re.S):
        try:
            chunks.append(zlib.decompress(base64.a85decode(raw.strip(), adobe=True)))
        except ValueError:  # e.g. an unencoded stream
            chunks.append(raw)
    text = b"".join(chunks).decode("latin-1")
    return text.replace("\\(", "(").replace("\\)", ")")  # PDF strings escape parentheses


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    yield c
    c.close()


@pytest.fixture
def make_case(conn, tmp_path, fixtures_dir):
    """Create a case, import the given fixtures and run every applicable analyzer."""

    def _make(names, number="C-001", name="Test case"):
        case = cases.create_case(conn, number, name, "Inspector A")
        for fixture in names:
            ev = evidence.import_evidence(
                conn, case.id, fixtures_dir / fixture, vault_root=tmp_path / "vault"
            )
            for analyzer in analysis.applicable_analyzers(ev):
                analysis.run_analysis(conn, ev.id, analyzer)
        return case

    return _make


def _report(conn, case, tmp_path):
    return reports.generate_case_report(conn, case.id, out_dir=tmp_path / "reports")


def test_full_report(conn, make_case, tmp_path):
    case = make_case(["photo.jpg", "disguised.pdf", "sample.pcap"])
    path = _report(conn, case, tmp_path)
    assert path.read_bytes().startswith(b"%PDF")
    text = pdf_text(path)
    for expected in ["C-001", "FakeCam", "12.9716", "YES: content does not match", "TCP (10)"]:
        assert expected in text, expected
    assert "All 3 item(s) verified OK" in text
    assert "INTACT" in text

    last = audit.list_entries(conn)[-1]
    assert last.action == audit.REPORT_GENERATED
    assert f"sha256={sha256_file(path)}" in last.details
    assert audit.verify_chain(conn) == (True, None)


def test_report_reverifies_evidence(conn, make_case, tmp_path):
    case = make_case(["photo.jpg"])
    before = len(audit.list_entries(conn))
    _report(conn, case, tmp_path)
    actions = [e.action for e in audit.list_entries(conn)[before:]]
    assert actions == [audit.INTEGRITY_OK, audit.REPORT_GENERATED]


def test_tampered_evidence_shows_fail(conn, make_case, tmp_path):
    case = make_case(["photo.jpg"])
    ev = evidence.list_evidence(conn, case.id)[0]
    vault_copy = Path(ev.vault_path)
    os.chmod(vault_copy, stat.S_IREAD | stat.S_IWRITE)
    vault_copy.write_bytes(b"altered")
    text = pdf_text(_report(conn, case, tmp_path))
    assert "FAIL" in text
    assert "WARNING: 1 item(s) failed verification" in text


def test_empty_case(conn, make_case, tmp_path):
    case = make_case([])
    text = pdf_text(_report(conn, case, tmp_path))
    assert "No evidence has been imported" in text


def test_awkward_case_number_and_name(conn, make_case, tmp_path):
    case = make_case(["notes.txt"], number="CR/2026:01", name="A&B <x>")
    path = _report(conn, case, tmp_path)
    assert path.name.startswith("CR_2026_01_")
    assert path.parent == tmp_path / "reports"


def test_two_reports_do_not_overwrite(conn, make_case, tmp_path):
    case = make_case([])
    first, second = _report(conn, case, tmp_path), _report(conn, case, tmp_path)
    assert first != second and first.exists() and second.exists()


def test_closed_case_report(conn, make_case, tmp_path):
    case = make_case(["notes.txt"])
    cases.close_case(conn, case.id)
    assert "CLOSED" in pdf_text(_report(conn, case, tmp_path))


def test_missing_case(conn, tmp_path):
    with pytest.raises(ValueError, match="does not exist"):
        reports.generate_case_report(conn, 99, out_dir=tmp_path)
