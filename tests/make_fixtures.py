"""Generate synthetic test fixtures. No real evidence or personal data.

Run: python tests/make_fixtures.py
"""

from pathlib import Path

from PIL import Image
from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, IPv6, wrpcap, wrpcapng

# Locally administered fake MACs; also stops Scapy trying to resolve real ones.
ETH = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}

FIXTURES = Path(__file__).parent / "fixtures"

# A fixed made-up GPS point (approx. 12.9716 N, 77.5946 E) stored as EXIF rationals.
GPS_INFO = {
    1: "N",
    2: (12.0, 58.0, 17.76),
    3: "E",
    4: (77.0, 35.0, 40.56),
}


def make_text() -> Path:
    """Plain text file with a matching extension."""
    path = FIXTURES / "notes.txt"
    path.write_text("Synthetic case notes.\nNothing real here.\n", encoding="utf-8")
    return path


def make_jpeg_with_exif() -> Path:
    """Small JPEG carrying make/model/datetime/software and GPS EXIF tags."""
    path = FIXTURES / "photo.jpg"
    img = Image.new("RGB", (64, 48), color=(200, 30, 30))
    exif = Image.Exif()
    exif[0x010F] = "FakeCam"  # Make
    exif[0x0110] = "Model X1"  # Model
    exif[0x0132] = "2025:01:15 10:30:00"  # DateTime
    exif[0x0131] = "SyntheticGen 1.0"  # Software
    exif[0x8825] = GPS_INFO  # GPSInfo IFD
    img.save(path, "JPEG", exif=exif)
    return path


def make_png_no_exif() -> Path:
    """PNG without EXIF, to test the 'no metadata' path."""
    path = FIXTURES / "plain.png"
    Image.new("L", (10, 10), color=128).save(path, "PNG")
    return path


def make_mismatched_extension() -> Path:
    """PNG bytes saved as .pdf, so MIME-vs-extension mismatch is detected."""
    path = FIXTURES / "disguised.pdf"
    Image.new("RGB", (8, 8)).save(path, "PNG")
    return path


def make_corrupt_image() -> Path:
    """File named .jpg that is not an image, so analyzers must fail gracefully."""
    path = FIXTURES / "corrupt.jpg"
    path.write_bytes(b"\xff\xd8\xff not really a jpeg")
    return path


def make_pcap() -> Path:
    """Small capture: TCP and UDP between private test IPs with known counts."""
    path = FIXTURES / "sample.pcap"
    packets = []
    base = 1_700_000_000.0
    for i in range(10):  # 10 TCP packets 10.0.0.1 -> 10.0.0.2:80
        p = Ether(**ETH) / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000 + i, dport=80)
        p.time = base + i
        packets.append(p)
    for i in range(5):  # 5 UDP packets 10.0.0.3 -> 10.0.0.4:53
        p = Ether(**ETH) / IP(src="10.0.0.3", dst="10.0.0.4") / UDP(sport=50000, dport=53)
        p.time = base + 10 + i
        packets.append(p)
    wrpcap(str(path), packets)
    return path


def make_pcapng() -> Path:
    """PCAPNG with one of each protocol bucket: 2 ICMP, 2 IPv6/UDP, 1 ARP, 1 TCP."""
    path = FIXTURES / "sample.pcapng"
    packets = [
        Ether(**ETH) / IP(src="192.168.1.10", dst="192.168.1.1") / ICMP(),
        Ether(**ETH) / IP(src="192.168.1.1", dst="192.168.1.10") / ICMP(type=0),
        Ether(**ETH) / IPv6(src="fd00::1", dst="fd00::2") / UDP(sport=5000, dport=5353),
        Ether(**ETH) / IPv6(src="fd00::2", dst="fd00::1") / UDP(sport=5353, dport=5000),
        Ether(**ETH) / ARP(psrc="192.168.1.10", pdst="192.168.1.1"),
        Ether(**ETH) / IP(src="192.168.1.10", dst="192.168.1.20") / TCP(sport=40000, dport=443),
    ]
    for i, p in enumerate(packets):
        p.time = 1_700_000_100.0 + i
    wrpcapng(str(path), packets)
    return path


def make_truncated_pcap() -> Path:
    """sample.pcap with its last 20 bytes cut off, as from an interrupted capture."""
    path = FIXTURES / "truncated.pcap"
    path.write_bytes((FIXTURES / "sample.pcap").read_bytes()[:-20])
    return path


def make_big_pcap() -> Path:
    """600 small UDP packets, more than the 500-row cap."""
    path = FIXTURES / "big.pcap"
    packets = []
    for i in range(600):
        p = Ether(**ETH) / IP(src="10.1.0.1", dst="10.1.0.2") / UDP(sport=6000, dport=7000)
        p.time = 1_700_001_000.0 + i
        packets.append(p)
    wrpcap(str(path), packets)
    return path


def main() -> list[Path]:
    """Create every fixture and return their paths."""
    FIXTURES.mkdir(parents=True, exist_ok=True)
    makers = [
        make_text,
        make_jpeg_with_exif,
        make_png_no_exif,
        make_mismatched_extension,
        make_corrupt_image,
        make_pcap,
        make_pcapng,
        make_truncated_pcap,  # must run after make_pcap
        make_big_pcap,
    ]
    paths = [make() for make in makers]
    for p in paths:
        print(f"wrote {p.relative_to(FIXTURES.parent.parent)} ({p.stat().st_size} bytes)")
    return paths


if __name__ == "__main__":
    main()
