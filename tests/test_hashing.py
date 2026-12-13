"""Tests for core.hashing.sha256_file (verify_evidence is covered in test_evidence.py)."""

import hashlib

import pytest

from forensics_app.core.hashing import CHUNK_SIZE, sha256_file


@pytest.mark.parametrize("data", [b"", b"hello", bytes(range(256)) * (CHUNK_SIZE // 100)])
def test_matches_hashlib(tmp_path, data):
    """Includes an empty file and one larger than 1 MB so chunking is exercised."""
    path = tmp_path / "f.bin"
    path.write_bytes(data)
    assert sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_fixture_file(fixtures_dir):
    path = fixtures_dir / "photo.jpg"
    assert sha256_file(path) == hashlib.sha256(path.read_bytes()).hexdigest()


def test_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        sha256_file(tmp_path / "nope")
