"""Tests for analyzers.image_meta."""

import json

import pytest

from forensics_app.core.analyzers import image_meta


def test_reads_exif_and_gps(fixtures_dir):
    r = image_meta.analyze(fixtures_dir / "photo.jpg")
    assert r["ok"]
    assert (r["format"], r["width"], r["height"], r["mode"]) == ("JPEG", 64, 48, "RGB")
    exif = r["exif"]
    assert exif["make"] == "FakeCam"
    assert exif["model"] == "Model X1"
    assert exif["software"] == "SyntheticGen 1.0"
    assert exif["datetime"] == "2025:01:15 10:30:00"
    assert exif["gps"] == {"latitude": pytest.approx(12.9716), "longitude": pytest.approx(77.5946)}
    json.dumps(r)


@pytest.mark.parametrize("ref, expected", [("N", 10.5), ("E", 10.5), ("S", -10.5), ("W", -10.5)])
def test_dms_to_decimal(ref, expected):
    assert image_meta.dms_to_decimal((10, 30, 0), ref) == expected


def test_image_without_exif(fixtures_dir):
    r = image_meta.analyze(fixtures_dir / "plain.png")
    assert r["ok"] and r["format"] == "PNG" and r["exif"] == {}


@pytest.mark.parametrize("name", ["corrupt.jpg", "notes.txt", "sample.pcap"])
def test_non_images_return_error(fixtures_dir, name):
    r = image_meta.analyze(fixtures_dir / name)
    assert r["ok"] is False and "error" in r
