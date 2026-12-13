"""Generate synthetic test evidence. No real personal data; output is deterministic.

Run: python tests/make_fixtures.py   (the files are committed in tests/fixtures/)
"""

import io
import logging
import random
import zipfile
from pathlib import Path

from PIL import Image
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

logging.getLogger("scapy").setLevel(logging.ERROR)  # no libpcap warnings: we only write files
from scapy.all import (  # noqa: E402
    ARP,
    DNS,
    DNSQR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPv6,
    wrpcap,
    wrpcapng,
)

FIXTURES = Path(__file__).parent / "fixtures"
ETH = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}  # locally administered, fake
BASE_TIME = 1_767_225_600.0  # 2026-01-01 00:00:00 UTC
# Tumakuru, Karnataka: 13.34 N, 77.10 E, written as EXIF degrees/minutes/seconds.
GPS_INFO = {1: "N", 2: (13.0, 20.0, 24.0), 3: "E", 4: (77.0, 6.0, 0.0)}
DNS_NAMES = ["example.com", "ssit.example.edu", "updates.example.org", "cdn.example.net"]


def make_documents() -> list[Path]:
    """sample.txt, sample.csv and a one-page sample.pdf."""
    txt = FIXTURES / "sample.txt"
    txt.write_text("Synthetic case notes for testing.\nNothing real here.\n", encoding="utf-8")
    csv = FIXTURES / "sample.csv"
    csv.write_text("id,item,location\n1,laptop,lab\n2,usb drive,locker\n", encoding="utf-8")
    pdf = FIXTURES / "sample.pdf"
    c = canvas.Canvas(str(pdf), pagesize=A4, invariant=1)  # invariant: same bytes every run
    c.drawString(72, 760, "Synthetic test document.")
    c.save()
    return [txt, csv, pdf]


def make_photo_with_exif() -> Path:
    """JPEG with camera tags in the main IFD, shot details in the Exif IFD, and GPS."""
    path = FIXTURES / "photo_with_exif.jpg"
    exif = Image.Exif()
    exif[0x010F] = "FakeCam"  # Make
    exif[0x0110] = "Model X1"  # Model
    exif[0x0131] = "SyntheticGen 1.0"  # Software
    exif[0x0112] = 1  # Orientation
    exif[0x0132] = "2026:01:15 10:30:00"  # DateTime
    exif[0x8825] = GPS_INFO
    exif[0x8769] = {
        0x9003: "2026:01:15 10:29:58",  # DateTimeOriginal
        0x829A: 1 / 125,  # ExposureTime
        0x829D: 2.8,  # FNumber
        0x8827: 200,  # ISOSpeedRatings
        0xA434: "Synthetic 35mm",  # LensModel
    }
    Image.new("RGB", (120, 80), color=(40, 90, 160)).save(path, "JPEG", exif=exif)
    return path


def make_other_files() -> list[Path]:
    """photo_no_exif.png, fake_image.jpg (really a ZIP), empty.bin and corrupt.pcap."""
    png = FIXTURES / "photo_no_exif.png"
    Image.new("L", (32, 32), color=128).save(png, "PNG")
    fake = FIXTURES / "fake_image.jpg"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        info = zipfile.ZipInfo("hidden.txt", date_time=(2026, 1, 1, 0, 0, 0))
        zf.writestr(info, "Not a picture.")
    fake.write_bytes(buffer.getvalue())
    empty = FIXTURES / "empty.bin"
    empty.write_bytes(b"")
    corrupt = FIXTURES / "corrupt.pcap"
    corrupt.write_bytes(random.Random(42).randbytes(512))
    return [png, fake, empty, corrupt]


def _ipv4(src: str, dst: str):
    """Ethernet + IPv4 header between two fake hosts."""
    return Ether(**ETH) / IP(src=src, dst=dst)


def traffic_packets() -> list:
    """About 200 packets: HTTP, TLS, DNS, other UDP, ICMP, ARP and one IPv6 packet."""
    packets = []
    for i in range(60):  # HTTP: 10.0.0.5 -> 10.0.0.80:80
        packets.append(_ipv4("10.0.0.5", "10.0.0.80") / TCP(sport=40000 + i, dport=80))
    for i in range(50):  # TLS: 10.0.0.5 -> 10.0.0.43:443
        packets.append(_ipv4("10.0.0.5", "10.0.0.43") / TCP(sport=41000 + i, dport=443))
    for i in range(40):  # DNS queries: 10.0.0.6 -> 10.0.0.53
        query = DNS(rd=1, qd=DNSQR(qname=DNS_NAMES[i % len(DNS_NAMES)]))
        packets.append(_ipv4("10.0.0.6", "10.0.0.53") / UDP(sport=50000 + i, dport=53) / query)
    for _ in range(30):  # other UDP: 10.0.0.7 -> 10.0.0.9:5000
        packets.append(_ipv4("10.0.0.7", "10.0.0.9") / UDP(sport=6000, dport=5000))
    for i in range(10):  # ICMP echo
        packets.append(_ipv4("10.0.0.5", "10.0.0.1") / ICMP(seq=i))
    for _ in range(9):  # ARP (non-IP: shown by MAC address)
        packets.append(Ether(**ETH) / ARP(psrc="10.0.0.5", pdst="10.0.0.1"))
    packets.append(Ether(**ETH) / IPv6(src="fd00::5", dst="fd00::80") / TCP(sport=42000, dport=80))
    for n, p in enumerate(packets):
        p.time = BASE_TIME + n * 0.5
    return packets


def make_traffic() -> list[Path]:
    """traffic.pcap and traffic.pcapng with the same packets."""
    packets = traffic_packets()
    pcap, pcapng = FIXTURES / "traffic.pcap", FIXTURES / "traffic.pcapng"
    wrpcap(str(pcap), packets)
    wrpcapng(str(pcapng), packets)
    return [pcap, pcapng]


def main() -> list[Path]:
    """Create every fixture and return their paths."""
    FIXTURES.mkdir(parents=True, exist_ok=True)
    paths = make_documents() + [make_photo_with_exif()] + make_other_files() + make_traffic()
    for p in paths:
        print(f"wrote {p.name} ({p.stat().st_size} bytes)")
    return paths


if __name__ == "__main__":
    main()
