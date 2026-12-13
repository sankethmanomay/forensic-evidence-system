"""PCAP / PCAPNG analyzer: streams packets and summarises protocols, talkers and ports."""

import logging
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

# Scapy prints warnings about missing libpcap/Npcap on import; they don't matter for reading files.
logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.l2 import ARP  # noqa: E402
from scapy.utils import PcapReader  # noqa: E402  (also opens pcapng: it checks the magic)

MAX_ROWS = 500
TOP_N = 10
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",  # pcap, little-endian
    b"\xa1\xb2\xc3\xd4",  # pcap, big-endian
    b"\x4d\x3c\xb2\xa1",  # pcap with nanosecond timestamps, little-endian
    b"\xa1\xb2\x3c\x4d",  # pcap with nanosecond timestamps, big-endian
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
}


def is_pcap(path: Path) -> bool:
    """True if the file starts with a pcap or pcapng magic number."""
    try:
        with open(path, "rb") as f:
            return f.read(4) in PCAP_MAGICS
    except OSError:
        return False


def _iso(ts) -> str:
    return datetime.fromtimestamp(float(ts), UTC).isoformat(timespec="microseconds")


def packet_row(pkt) -> dict:
    """Flatten one packet into time, src, dst, proto, sport, dport, length."""
    row = {
        "time": _iso(pkt.time),
        "src": None,
        "dst": None,
        "proto": "Other",
        "sport": None,
        "dport": None,
        "length": len(pkt),
    }
    if ARP in pkt:
        row.update(src=pkt[ARP].psrc, dst=pkt[ARP].pdst, proto="ARP")
        return row
    ip = pkt[IP] if IP in pkt else pkt[IPv6] if IPv6 in pkt else None
    if ip is None:
        return row
    row.update(src=ip.src, dst=ip.dst, proto="IP" if IP in pkt else "IPv6")
    for layer in (TCP, UDP):
        if layer in pkt:
            row.update(proto=layer.__name__, sport=pkt[layer].sport, dport=pkt[layer].dport)
    if ICMP in pkt:
        row["proto"] = "ICMP"
    return row


def analyze(path: Path, max_rows: int = MAX_ROWS) -> dict:
    """Summarise a capture. Never raises.

    A file that cannot be opened returns ok=False. A damaged or truncated file returns
    ok=True with what was read plus a 'warning', since a partial capture is still evidence.
    """
    protocols, sources, destinations, ports = Counter(), Counter(), Counter(), Counter()
    rows, count, short, first, last, warnings = [], 0, 0, None, None, []
    try:
        reader = PcapReader(str(path))
    except Exception as exc:
        return {"ok": False, "error": f"Not a readable pcap/pcapng file: {exc}"}
    with reader:
        try:
            for pkt in reader:  # streams one packet at a time, never the whole file
                row = packet_row(pkt)
                count += 1
                # Scapy returns a cut-off final packet without an error; spot it by length.
                if pkt.wirelen and len(pkt) < pkt.wirelen:
                    short += 1
                first = first or row["time"]
                last = row["time"]
                protocols[row["proto"]] += 1
                if row["src"]:
                    sources[row["src"]] += 1
                    destinations[row["dst"]] += 1
                if row["dport"] is not None:
                    ports[row["dport"]] += 1
                if len(rows) < max_rows:
                    rows.append(row)
        except Exception as exc:
            warnings.append(f"Stopped after {count} packets: {type(exc).__name__}: {exc}")
    if short:
        warnings.append(
            f"{short} packet(s) shorter than their original length"
            " (capture truncated or limited by snap length)"
        )
    result = {
        "ok": True,
        "packet_count": count,
        "start_time": first,
        "end_time": last,
        "protocols": dict(protocols),
        "top_sources": sources.most_common(TOP_N),
        "top_destinations": destinations.most_common(TOP_N),
        "top_ports": ports.most_common(TOP_N),
        "rows": rows,
        "rows_truncated": count > max_rows,
        "short_packets": short,
    }
    if warnings:
        result["warning"] = "; ".join(warnings)
    return result
