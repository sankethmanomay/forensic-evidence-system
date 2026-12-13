"""Network capture analyzer (5.8)."""

import json

import pytest

from forensics_app.core.analyzers import pcap


@pytest.fixture(params=["traffic.pcap", "traffic.pcapng"])
def result(request, fixtures_dir):
    return pcap.analyze(fixtures_dir / request.param)


def test_summary(result):
    json.dumps(result)
    assert result["ok"] and result["packet_count"] == 200
    assert result["first_packet_time"] == "2026-01-01T00:00:00.000000+00:00"
    assert result["duration_s"] == pytest.approx(99.5)
    assert result["total_bytes"] > 0 and result["truncated"] is False
    assert result["protocol_counts"] == {
        "TCP": 111,
        "UDP": 70,
        "ICMP": 10,
        "ARP": 9,
        "DNS": 40,
        "HTTP": 61,
        "TLS": 50,
        "Other": 0,
    }


def test_tops(result):
    assert result["top_src_ips"][0] == ["10.0.0.5", 120] or result["top_src_ips"][0] == (
        "10.0.0.5",
        120,
    )
    assert dict(result["top_dst_ports"]) == {80: 61, 443: 50, 53: 40, 5000: 30}
    convs = dict(result["top_conversations"])
    assert convs["10.0.0.5 ↔ 10.0.0.80"] == 60
    assert "fd00::5 ↔ fd00::80" in convs  # IPv6 handled
    assert len(result["top_src_ips"]) <= 10


def test_packets_and_dns(result):
    rows = result["packets"]
    assert len(rows) == 200 and rows[0]["no"] == 1
    assert set(rows[0]) == {"no", "time", "src", "dst", "protocol", "sport", "dport", "length"}
    assert rows[0]["protocol"] == "HTTP" and rows[0]["dport"] == 80
    arp = next(r for r in rows if r["protocol"] == "ARP")
    assert arp["src"] == "02:00:00:00:00:01"  # non-IP: MAC addresses
    assert result["dns_queries"] == [
        "example.com",
        "ssit.example.edu",
        "updates.example.org",
        "cdn.example.net",
    ]


def test_row_cap(fixtures_dir):
    r = pcap.analyze(fixtures_dir / "traffic.pcap", max_rows=50)
    assert len(r["packets"]) == 50 and r["truncated"] is True and r["packet_count"] == 200


@pytest.mark.parametrize("name", ["corrupt.pcap", "empty.bin", "sample.txt", "fake_image.jpg"])
def test_not_a_capture(fixtures_dir, name):
    r = pcap.analyze(fixtures_dir / name)
    assert r["ok"] is False and r["error"]


def test_truncated_capture_gives_partial_result(fixtures_dir, tmp_path):
    data = (fixtures_dir / "traffic.pcap").read_bytes()
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(data[: len(data) // 2 + 7])
    r = pcap.analyze(cut)
    assert r["ok"] and 0 < r["packet_count"] < 200 and "warning" in r


def test_is_pcap(fixtures_dir):
    assert pcap.is_pcap(fixtures_dir / "traffic.pcap") and pcap.is_pcap(
        fixtures_dir / "traffic.pcapng"
    )
    assert not pcap.is_pcap(fixtures_dir / "corrupt.pcap")
