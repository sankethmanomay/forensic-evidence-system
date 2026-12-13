"""Tests for core.analysis: running analyzers on vault copies and saving results."""

import pytest

from forensics_app.core import analysis, audit, cases, db, evidence


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    yield c
    c.close()


@pytest.fixture
def case(conn):
    return cases.create_case(conn, "C-001", "Test case", "Inspector A")


@pytest.fixture
def importer(conn, case, tmp_path, fixtures_dir):
    def _import(name):
        return evidence.import_evidence(
            conn, case.id, fixtures_dir / name, vault_root=tmp_path / "vault"
        )

    return _import


@pytest.mark.parametrize(
    "name, expected",
    [
        ("photo.jpg", ["file_meta", "image_meta"]),
        ("sample.pcap", ["file_meta", "pcap"]),
        ("sample.pcapng", ["file_meta", "pcap"]),
        ("notes.txt", ["file_meta"]),
    ],
)
def test_applicable_analyzers(importer, name, expected):
    assert analysis.applicable_analyzers(importer(name)) == expected


def test_full_flow_saves_and_logs(conn, importer):
    ev = importer("photo.jpg")
    for name in analysis.applicable_analyzers(ev):
        assert analysis.run_analysis(conn, ev.id, name)["ok"]
    results = analysis.list_results(conn, ev.id)
    assert [r.analyzer for r in results] == ["file_meta", "image_meta"]
    assert results[1].result["exif"]["make"] == "FakeCam"
    actions = [e.action for e in audit.list_entries(conn)]
    assert actions[-2:] == [audit.ANALYSIS_RUN, audit.ANALYSIS_RUN]
    assert audit.verify_chain(conn) == (True, None)


def test_file_meta_reports_original_times(conn, importer, fixtures_dir):
    ev = importer("photo.jpg")
    assert ev.original_modified is not None
    result = analysis.run_analysis(conn, ev.id, "file_meta")
    assert result["times"] == ev.original_times()


def test_failed_analysis_is_still_saved(conn, importer):
    ev = importer("notes.txt")
    result = analysis.run_analysis(conn, ev.id, "image_meta")
    assert result["ok"] is False
    assert analysis.list_results(conn, ev.id)[0].result == result
    assert "failed" in audit.list_entries(conn)[-1].details


def test_closed_case_refused(conn, case, importer):
    ev = importer("photo.jpg")
    cases.close_case(conn, case.id)
    with pytest.raises(ValueError, match="closed"):
        analysis.run_analysis(conn, ev.id, "file_meta")


def test_unknown_analyzer_and_evidence_refused(conn, importer):
    ev = importer("photo.jpg")
    with pytest.raises(ValueError, match="Unknown analyzer"):
        analysis.run_analysis(conn, ev.id, "virus_scan")
    with pytest.raises(ValueError, match="does not exist"):
        analysis.run_analysis(conn, 999, "file_meta")


def test_summary_rows_flag_problems(fixtures_dir):
    from forensics_app.core.analyzers import file_meta, pcap

    rows = analysis.summary_rows("file_meta", file_meta.analyze(fixtures_dir / "disguised.pdf"))
    assert ("Type mismatch", "YES: content does not match extension", True) in rows

    rows = analysis.summary_rows("pcap", pcap.analyze(fixtures_dir / "truncated.pcap"))
    assert rows[-1][0] == "Warning" and rows[-1][2] is True

    rows = analysis.summary_rows("image_meta", {"ok": False, "error": "bad file"})
    assert rows == [("Result", "Analysis failed: bad file", True)]


def test_summary_rows_are_plain_strings(conn, importer):
    ev = importer("photo.jpg")
    for name in analysis.applicable_analyzers(ev):
        analysis.run_analysis(conn, ev.id, name)
    for name, res in analysis.latest_results(conn, ev.id).items():
        for label, value, alert in analysis.summary_rows(name, res.result):
            assert isinstance(label, str) and isinstance(value, str) and isinstance(alert, bool)


def test_import_and_analyze_continues_past_errors(conn, case, tmp_path, fixtures_dir):
    paths = [fixtures_dir / "photo.jpg", tmp_path / "missing.bin", fixtures_dir / "sample.pcap"]
    imported, errors = analysis.import_and_analyze(
        conn, case.id, paths, vault_root=tmp_path / "vault"
    )
    assert [ev.original_name for ev in imported] == ["photo.jpg", "sample.pcap"]
    assert len(errors) == 1 and "missing.bin" in errors[0]
    assert set(analysis.latest_results(conn, imported[1].id)) == {"file_meta", "pcap"}
