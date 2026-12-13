"""run_analysis: picks analyzers, verifies first, saves and logs (spec 8.7)."""

import os
import stat
from pathlib import Path

import pytest

from forensics_app.core import analyzers, audit, cases, evidence
from forensics_app.core.analyzers import summary
from forensics_app.core.errors import CaseClosedError

ACTOR = "Investigator A"


@pytest.fixture
def case(conn):
    return cases.create_case(conn, "CASE-2026-0001", "Test", "", ACTOR)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("sample.txt", ["file_meta"]),
        ("photo_with_exif.jpg", ["file_meta", "image_meta"]),
        ("photo_no_exif.png", ["file_meta", "image_meta"]),
        ("fake_image.jpg", ["file_meta"]),
        ("traffic.pcapng", ["file_meta", "pcap"]),
        ("corrupt.pcap", ["file_meta", "pcap"]),
        ("empty.bin", ["file_meta"]),
    ],
)
def test_every_fixture(conn, case, fixtures_dir, name, expected):
    ev, results = analyzers.import_and_analyze(conn, case.id, fixtures_dir / name, ACTOR)
    assert list(results) == expected
    assert all(r["integrity"] == "pass" for r in results.values())
    assert set(analyzers.latest_results(conn, ev.id)) == set(expected)
    runs = [e for e in audit.get_log(conn, case.id) if e.action == audit.ANALYSIS_RUN]
    assert [e.details_dict()["analyzer"] for e in runs] == expected
    for analyzer, result in results.items():
        assert summary.summary_rows(analyzer, result)  # every result can be shown


def test_corrupt_pcap_is_saved_as_failed_not_crash(conn, case, fixtures_dir):
    _, results = analyzers.import_and_analyze(conn, case.id, fixtures_dir / "corrupt.pcap", ACTOR)
    assert results["pcap"]["ok"] is False
    assert summary.summary_rows("pcap", results["pcap"])[0][2] is True  # shown in red


def test_reads_vault_copy_not_original(conn, case, fixtures_dir, tmp_path):
    src = tmp_path / "notes.txt"
    src.write_text("hello")
    ev = evidence.import_evidence(conn, case.id, src, ACTOR)
    src.unlink()  # the original is gone; analysis still works on the vault copy
    assert analyzers.run_analysis(conn, ev.id, ACTOR)["file_meta"]["ok"] is True


def test_integrity_failure_is_flagged(conn, case, fixtures_dir):
    ev = evidence.import_evidence(conn, case.id, fixtures_dir / "sample.txt", ACTOR)
    vault = Path(ev.vault_path)
    os.chmod(vault, stat.S_IREAD | stat.S_IWRITE)
    vault.write_text("tampered")
    result = analyzers.run_analysis(conn, ev.id, ACTOR)["file_meta"]
    assert result["ok"] and result["integrity"] == "fail"
    assert summary.summary_rows("file_meta", result)[0] == (
        "Integrity",
        summary.INTEGRITY_TEXT["fail"],
        True,
    )


def test_closed_case_refused(conn, case, fixtures_dir):
    ev = evidence.import_evidence(conn, case.id, fixtures_dir / "sample.txt", ACTOR)
    cases.close_case(conn, case.id, ACTOR)
    with pytest.raises(CaseClosedError):
        analyzers.run_analysis(conn, ev.id, ACTOR)


def test_summary_formats():
    assert summary.exif_value("ExposureTime", 0.008) == "1/125 s"
    assert summary.exif_value("FNumber", 2.8) == "f/2.8"
    assert summary.counts({"a": 3, "b": 1}) == "a (3), b (1)"
