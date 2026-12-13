"""PDF reports (5.10)."""

import base64
import os
import re
import stat
import zlib
from pathlib import Path

import pytest

from forensics_app import config
from forensics_app.core import analyzers, audit, cases, hashing, reports

ACTOR = "Investigator A"


def pdf_text(path: Path) -> str:
    """Decode the PDF's content streams (ASCII85 + Flate, as ReportLab writes them).

    shortcut: searches raw drawing operators, not a real PDF text extractor; enough for tests.
    """
    chunks = []
    for raw in re.findall(rb"stream\r?\n(.*?)endstream", path.read_bytes(), re.S):
        try:
            chunks.append(zlib.decompress(base64.a85decode(raw.strip(), adobe=True)))
        except ValueError:
            chunks.append(raw)
    text = b"".join(chunks).decode("latin-1")
    return text.replace("\\(", "(").replace("\\)", ")")  # PDF strings escape parentheses


@pytest.fixture
def full_case(conn, fixtures_dir):
    case = cases.create_case(conn, "CASE-2026-0001", "Office <laptop> & phone", "Synthetic", ACTOR)
    for name in ("sample.txt", "photo_with_exif.jpg", "traffic.pcap", "fake_image.jpg"):
        analyzers.import_and_analyze(conn, case.id, fixtures_dir / name, ACTOR)
    hashing.verify_case(conn, case.id, ACTOR)
    return case


def test_report_has_all_sections(conn, full_case):
    report = reports.generate_report(conn, full_case.id, ACTOR)
    path = Path(report.path)
    assert path.parent == config.reports_dir() / "CASE-2026-0001"
    assert re.fullmatch(r"CASE-2026-0001_report_\d{8}_\d{6}\.pdf", path.name)
    text = pdf_text(path)
    for expected in [
        "Digital Forensic Evidence Report",
        "1. Case details",
        "2. Evidence summary",
        "3. Integrity verification",
        "4. Analysis results",
        "5. Activity log",
        "Audit log integrity: VERIFIED",
        "(Office <) Tj (laptop) Tj (> & phone)",  # escaped; drawn as 3 text runs
        "PASS",
        "FakeCam",
        "13.34, 77.1",
        "example.com",
        "Protocol",
        "10.0.0.5 (120)",
        "Extension mismatch",
        "Investigator A",
    ]:
        assert expected in text, expected
    pages = len(re.findall(rb"/Type /Page\b", path.read_bytes()))
    assert pages >= 3 and f"Page 1 of {pages}" in text and f"Page {pages} of {pages}" in text


def test_hash_stored_and_logged(conn, full_case):
    report = reports.generate_report(conn, full_case.id, ACTOR)
    assert report.sha256 == hashing.sha256_file(Path(report.path))
    assert reports.list_reports(conn, full_case.id) == [report]
    entry = audit.get_log(conn, full_case.id)[-1]
    assert (
        entry.action == audit.REPORT_GENERATED and entry.details_dict()["sha256"] == report.sha256
    )


def test_failed_integrity_shows_red(conn, full_case):
    from forensics_app.core import evidence

    ev = evidence.list_evidence(conn, full_case.id)[0]
    vault = Path(ev.vault_path)
    os.chmod(vault, stat.S_IREAD | stat.S_IWRITE)
    vault.unlink()
    hashing.verify_evidence(conn, ev.id, ACTOR)
    text = pdf_text(Path(reports.generate_report(conn, full_case.id, ACTOR).path))
    assert "MISSING" in text and "WARNING: 1 item(s) failed their latest check." in text


def test_empty_and_closed_case(conn):
    case = cases.create_case(conn, "CASE-2026-0002", "Empty", "", ACTOR)
    cases.close_case(conn, case.id, ACTOR)
    text = pdf_text(Path(reports.generate_report(conn, case.id, ACTOR).path))
    assert "No evidence has been imported" in text and "CLOSED" in text


def test_two_reports_same_second_do_not_overwrite(conn, full_case, tmp_path):
    a = reports.generate_report(conn, full_case.id, ACTOR, tmp_path)
    b = reports.generate_report(conn, full_case.id, ACTOR, tmp_path)
    assert a.path != b.path and Path(a.path).exists() and Path(b.path).exists()
    assert audit.verify_chain(conn) == (True, None)
