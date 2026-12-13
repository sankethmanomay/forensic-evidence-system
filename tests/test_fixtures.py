"""The committed fixtures are what make_fixtures.py says they are."""

import filetype
import make_fixtures
from PIL import Image
from scapy.utils import PcapNgReader, PcapReader

EXPECTED = [
    "sample.txt", "sample.csv", "sample.pdf", "photo_with_exif.jpg", "photo_no_exif.png",
    "fake_image.jpg", "empty.bin", "corrupt.pcap", "traffic.pcap", "traffic.pcapng",
]  # fmt: skip


def test_all_fixtures_exist(fixtures_dir):
    for name in EXPECTED:
        assert (fixtures_dir / name).is_file(), name


def test_committed_fixtures_match_generator(tmp_path, monkeypatch, fixtures_dir):
    """Regenerating gives identical bytes, so the committed files are trustworthy."""
    monkeypatch.setattr(make_fixtures, "FIXTURES", tmp_path)
    make_fixtures.main()
    for name in EXPECTED:
        assert (tmp_path / name).read_bytes() == (fixtures_dir / name).read_bytes(), name


def test_photo_has_exif_and_gps(fixtures_dir):
    with Image.open(fixtures_dir / "photo_with_exif.jpg") as img:
        exif = img.getexif()
        assert exif[0x010F] == "FakeCam"
        assert exif.get_ifd(0x8769)[0x9003] == "2026:01:15 10:29:58"
        assert exif.get_ifd(0x8825)[1] == "N"


def test_fake_image_is_really_zip(fixtures_dir):
    assert filetype.guess(fixtures_dir / "fake_image.jpg").mime == "application/zip"


def test_traffic_has_200_packets_in_both_formats(fixtures_dir):
    with PcapReader(str(fixtures_dir / "traffic.pcap")) as r:
        assert sum(1 for _ in r) == 200
    with PcapNgReader(str(fixtures_dir / "traffic.pcapng")) as r:
        assert sum(1 for _ in r) == 200


def test_empty_file_is_empty(fixtures_dir):
    assert (fixtures_dir / "empty.bin").stat().st_size == 0
