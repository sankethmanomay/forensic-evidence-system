"""Phase 0 smoke tests: fixtures exist and are what they claim to be."""

import filetype
from PIL import Image
from scapy.utils import PcapReader


def test_jpeg_has_exif(fixtures_dir):
    with Image.open(fixtures_dir / "photo.jpg") as img:
        exif = img.getexif()
        assert exif[0x010F] == "FakeCam"
        assert exif.get_ifd(0x8825)[1] == "N"


def test_disguised_file_is_really_png(fixtures_dir):
    assert filetype.guess(fixtures_dir / "disguised.pdf").mime == "image/png"


def test_pcap_packet_count(fixtures_dir):
    with PcapReader(str(fixtures_dir / "sample.pcap")) as reader:
        assert sum(1 for _ in reader) == 15


def test_core_has_no_qt_imports():
    """Architecture rule: core/ must never import PyQt6."""
    from pathlib import Path

    core = Path(__file__).parent.parent / "forensics_app" / "core"
    offenders = [p for p in core.rglob("*.py") if "PyQt6" in p.read_text(encoding="utf-8")]
    assert offenders == []
