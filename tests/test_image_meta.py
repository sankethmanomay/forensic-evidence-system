"""Image analyzer (5.7)."""

import json

import pytest

from forensics_app.core.analyzers import image_meta


def test_exif_and_gps(fixtures_dir):
    r = image_meta.analyze(fixtures_dir / "photo_with_exif.jpg")
    json.dumps(r)
    assert r["ok"] and r["has_exif"]
    assert (r["format"], r["width"], r["height"], r["mode"]) == ("JPEG", 120, 80, "RGB")
    exif = r["exif"]
    assert exif["Make"] == "FakeCam" and exif["Model"] == "Model X1"
    assert exif["Software"] == "SyntheticGen 1.0" and exif["Orientation"] == 1
    assert exif["DateTimeOriginal"] == "2026:01:15 10:29:58"
    assert exif["ExposureTime"] == pytest.approx(1 / 125) and exif["FNumber"] == 2.8
    assert exif["ISO"] == 200 and exif["LensModel"] == "Synthetic 35mm"
    assert "MakerNote" not in exif and "GPSInfo" not in exif
    assert r["gps"] == {"lat": pytest.approx(13.34), "lon": pytest.approx(77.1)}


def test_no_exif_is_valid(fixtures_dir):
    r = image_meta.analyze(fixtures_dir / "photo_no_exif.png")
    assert r["ok"] and r["has_exif"] is False and r["exif"] == {} and r["gps"] is None


@pytest.mark.parametrize("name", ["fake_image.jpg", "empty.bin", "sample.txt"])
def test_not_an_image_does_not_raise(fixtures_dir, name):
    r = image_meta.analyze(fixtures_dir / name)
    assert r["ok"] is False and r["error"]


def test_truncated_jpeg(fixtures_dir, tmp_path):
    data = (fixtures_dir / "photo_with_exif.jpg").read_bytes()
    cut = tmp_path / "cut.jpg"
    cut.write_bytes(data[: len(data) // 2])
    assert image_meta.analyze(cut)["ok"] is False


def test_dms_and_json_safe():
    assert image_meta.dms_to_decimal((13, 20, 24), "N") == pytest.approx(13.34)
    assert image_meta.dms_to_decimal((77, 6, 0), "W") == pytest.approx(-77.1)
    assert image_meta.json_safe(b"abc\x00") == "abc"
    assert image_meta.json_safe(b"\x01\x02") == "0102"
    assert image_meta.json_safe((1, 2.5)) == [1, 2.5]
    assert image_meta.json_safe(float("nan")) is None
