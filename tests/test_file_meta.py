"""File metadata analyzer (5.6)."""

import json
import os

import pytest

from forensics_app.core.analyzers import file_meta

FIELDS = {
    "file_name",
    "extension",
    "size_bytes",
    "size_human",
    "mime_detected",
    "mime_by_extension",
    "extension_mismatch",
    "created",
    "modified",
    "accessed",
    "is_read_only",
    "original",
}


def test_fields_and_json_safe(fixtures_dir):
    r = file_meta.analyze(fixtures_dir / "sample.pdf")
    assert r["ok"] and FIELDS <= set(r)
    json.dumps(r)
    assert (r["file_name"], r["extension"]) == ("sample.pdf", ".pdf")
    assert r["mime_detected"] == r["mime_by_extension"] == "application/pdf"
    assert r["extension_mismatch"] is False


def test_fake_image_is_flagged(fixtures_dir):
    r = file_meta.analyze(fixtures_dir / "fake_image.jpg")
    assert (r["mime_detected"], r["mime_by_extension"]) == ("application/zip", "image/jpeg")
    assert r["extension_mismatch"] is True


def test_text_file_has_no_magic_and_no_false_mismatch(fixtures_dir):
    r = file_meta.analyze(fixtures_dir / "sample.csv")
    assert r["mime_detected"] is None and r["extension_mismatch"] is False


def test_empty_file(fixtures_dir):
    r = file_meta.analyze(fixtures_dir / "empty.bin")
    assert r["ok"] and r["size_bytes"] == 0 and r["size_human"] == "0 B"


def test_created_time_rule(fixtures_dir):
    r = file_meta.analyze(fixtures_dir / "sample.txt")
    has_birth = hasattr(os.stat(fixtures_dir / "sample.txt"), "st_birthtime") or os.name == "nt"
    assert (r["created"] != "not available") == has_birth


def test_original_times_reported(fixtures_dir):
    original = {"created": None, "modified": "2026-01-01T00:00:00+00:00", "accessed": None}
    r = file_meta.analyze(fixtures_dir / "sample.txt", original)
    assert r["original"] == {
        "created": "not available",
        "modified": original["modified"],
        "accessed": "not available",
    }


def test_read_only_flag(tmp_path):
    f = tmp_path / "f.txt"
    f.write_text("x")
    assert file_meta.analyze(f)["is_read_only"] is False
    os.chmod(f, 0o444)
    assert file_meta.analyze(f)["is_read_only"] is True
    os.chmod(f, 0o666)


def test_missing_file_does_not_raise(tmp_path):
    r = file_meta.analyze(tmp_path / "gone.txt")
    assert r["ok"] is False and "error" in r


@pytest.mark.parametrize(
    ("size", "text"),
    [(1023, "1023 B"), (1536, "1.5 KB"), (5 * 1024**2, "5.0 MB"), (3 * 1024**3, "3.0 GB")],
)
def test_size_human(size, text):
    assert file_meta.size_human(size) == text
