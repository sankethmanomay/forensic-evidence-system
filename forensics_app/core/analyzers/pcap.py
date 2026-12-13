"""Network capture analyzer (synopsis 5.8): streams PCAP/PCAPNG and summarises the traffic.

Packets are read one at a time (never the whole file), so large captures don't fill memory.
"""

import logging
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

# Scapy warns about missing libpcap/Npcap on import; reading files doesn't need them.
logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.layers.dns import DNS  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402
from scapy.utils import PcapNgReader, PcapReader  # noqa: E402

MAX_ROWS = 500
TOP_N = 10
MAX_DNS = 100
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",  # little-endian
    b"\xa1\xb2\xc3\xd4",  # big-endian
    b"\x4d\x3c\xb2\xa1",  # nanosecond timestamps, little-endian
    b"\xa1\xb2\x3c\x4d",  # nanosecond timestamps, big-endian
}
PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "TLS", "Other")


def _magic(path: Path) -> bytes:
    """The first four bytes of the file."""
    with open(path, "rb") as f:
        return f.read(4)


def is_pcap(path: Path) -> bool:
    """True if the file starts with a pcap or pcapng magic number."""
    try:
        return _magic(path) in PCAP_MAGICS | {PCAPNG_MAGIC}
    except OSError:
        return False


def _iso(ts: float) -> str:
    """Packet time as UTC ISO-8601 with microseconds."""
    return datetime.fromtimestamp(float(ts), UTC).isoformat(timespec="microseconds")


def _ports(pkt: object) -> tuple[int | None, int | None]:
    """(sport, dport) of the TCP or UDP layer, else (None, None)."""
    for layer in (TCP, UDP):
        if layer in pkt:
            return pkt[layer].sport, pkt[layer].dport
    return None, None


def protocols_of(pkt: object) -> list[str]:
    """Every protocol name this packet counts towards (TCP and HTTP, UDP and DNS, ...)."""
    sport, dport = _ports(pkt)
    names = []
    for layer, name in ((TCP, "TCP"), (UDP, "UDP"), (ICMP, "ICMP"), (ARP, "ARP")):
        if layer in pkt:
            names.append(name)
    if DNS in pkt or 53 in (sport, dport):
        names.append("DNS")
    if TCP in pkt and 80 in (sport, dport):
        names.append("HTTP")
    if TCP in pkt and 443 in (sport, dport):
        names.append("TLS")
    return names or ["Other"]


def _addresses(pkt: object) -> tuple[str | None, str | None, bool]:
    """(src, dst, is_ip): IP addresses, or MAC addresses for non-IP packets such as ARP."""
    for layer in (IP, IPv6):
        if layer in pkt:
            return pkt[layer].src, pkt[layer].dst, True
    if Ether in pkt:
        return pkt[Ether].src, pkt[Ether].dst, False
    return None, None, False


def packet_row(no: int, pkt: object) -> dict:
    """One row of the packet table; protocol is the most specific name."""
    src, dst, _ = _addresses(pkt)
    sport, dport = _ports(pkt)
    protocol = protocols_of(pkt)[-1]
    return {
        "no": no,
        "time": _iso(pkt.time),
        "src": src,
        "dst": dst,
        "protocol": protocol,
        "sport": sport,
        "dport": dport,
        "length": len(pkt),
    }


def dns_names(pkt: object) -> list[str]:
    """Names asked for in a DNS query packet (answers are ignored)."""
    if DNS not in pkt or pkt[DNS].qr != 0:
        return []
    names = []
    for q in pkt[DNS].qd or []:
        name = q.qname.decode(errors="replace") if isinstance(q.qname, bytes) else str(q.qname)
        names.append(name.rstrip("."))
    return names


class _Summary:
    """Running totals while packets stream past."""

    def __init__(self, max_rows: int):
        self.max_rows, self.count, self.total_bytes, self.short = max_rows, 0, 0, 0
        self.first = self.last = None
        self.protocols, self.src, self.dst = Counter(), Counter(), Counter()
        self.conversations, self.ports = Counter(), Counter()
        self.rows, self.dns = [], {}

    def add(self, pkt: object) -> None:
        """Count one packet."""
        self.count += 1
        self.total_bytes += len(pkt)
        if pkt.wirelen and len(pkt) < pkt.wirelen:  # Scapy gives a cut-off packet, no error
            self.short += 1
        self.first = self.first if self.first is not None else float(pkt.time)
        self.last = float(pkt.time)
        self.protocols.update(protocols_of(pkt))
        src, dst, is_ip = _addresses(pkt)
        if is_ip:
            self.src[src] += 1
            self.dst[dst] += 1
            self.conversations[" ↔ ".join(sorted((src, dst)))] += 1
        dport = _ports(pkt)[1]
        if dport is not None:
            self.ports[dport] += 1
        if len(self.rows) < self.max_rows:
            self.rows.append(packet_row(self.count, pkt))
        for name in dns_names(pkt):
            if len(self.dns) < MAX_DNS:
                self.dns.setdefault(name, None)

    def result(self) -> dict:
        """The analyzer result dict (spec 8.6)."""
        first, last = self.first, self.last
        return {
            "ok": True,
            "packet_count": self.count,
            "first_packet_time": _iso(first) if first is not None else None,
            "last_packet_time": _iso(last) if last is not None else None,
            "duration_s": round(last - first, 6) if first is not None else 0.0,
            "total_bytes": self.total_bytes,
            "protocol_counts": {p: self.protocols.get(p, 0) for p in PROTOCOLS},
            "top_src_ips": self.src.most_common(TOP_N),
            "top_dst_ips": self.dst.most_common(TOP_N),
            "top_conversations": self.conversations.most_common(TOP_N),
            "top_dst_ports": self.ports.most_common(TOP_N),
            "packets": self.rows,
            "dns_queries": list(self.dns),
            "truncated": self.count > self.max_rows,
            "short_packets": self.short,
        }


def _open_reader(path: Path) -> PcapReader | PcapNgReader:
    """Pick the reader by magic bytes, not by extension (the extension can lie)."""
    magic = _magic(path)
    if magic == PCAPNG_MAGIC:
        return PcapNgReader(str(path))
    if magic in PCAP_MAGICS:
        return PcapReader(str(path))
    raise ValueError("not a pcap or pcapng file (unknown magic bytes)")


def analyze(path: Path, max_rows: int = MAX_ROWS) -> dict:
    """Summarise a capture. Never raises.

    An unreadable file gives ok=False. A damaged or truncated capture gives ok=True with what
    was read plus a 'warning', because a partial capture is still evidence.
    """
    try:
        reader = _open_reader(Path(path))
    except Exception as exc:
        return {"ok": False, "error": f"Not a readable capture: {exc}"}
    summary, warnings = _Summary(max_rows), []
    with reader:
        try:
            for pkt in reader:
                summary.add(pkt)
        except Exception as exc:
            warnings.append(f"Stopped after {summary.count} packets: {type(exc).__name__}: {exc}")
    if summary.short:
        warnings.append(
            f"{summary.short} packet(s) shorter than their original length"
            " (capture truncated or limited by snap length)"
        )
    result = summary.result()
    if warnings:
        result["warning"] = "; ".join(warnings)
    return result
