"""Tests for analyzers.file_meta."""

import json

from forensics_app.core.analyzers import file_meta


def test_detects_disguised_file(fixtures_dir):
    r = file_meta.analyze(fixtures_dir / "disguised.pdf")
    assert r["ok"] and r["mime_mismatch"]
    assert r["mime_magic"] == "image/png"
    assert r["mime_extension"] == "application/pdf"
    json.dumps(r)


def test_matching_file_not_flagged(fixtures_dir):
    r = file_meta.analyze(fixtures_dir / "photo.jpg")
    assert r["ok"] and not r["mime_mismatch"]
    assert r["name"] == "photo.jpg" and r["extension"] == ".jpg"
    assert r["size"] == (fixtures_dir / "photo.jpg").stat().st_size


def test_text_file_not_flagged(fixtures_dir):
    """Text has no magic bytes, so there is nothing to compare."""
    r = file_meta.analyze(fixtures_dir / "notes.txt")
    assert r["mime_magic"] is None and not r["mime_mismatch"]


def test_uses_given_times(fixtures_dir):
    times = {"created": "2020-01-01T00:00:00+00:00", "modified": None, "accessed": None}
    assert file_meta.analyze(fixtures_dir / "photo.jpg", times=times)["times"] == times


def test_own_times_are_utc_iso(fixtures_dir):
    times = file_meta.analyze(fixtures_dir / "photo.jpg")["times"]
    assert times["modified"].endswith("+00:00")


def test_missing_file_returns_error(tmp_path):
    r = file_meta.analyze(tmp_path / "nope.bin")
    assert r["ok"] is False and "error" in r
