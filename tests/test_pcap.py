"""Tests for analyzers.pcap."""

import json

import pytest

from forensics_app.core.analyzers import pcap


def test_sample_pcap_summary(fixtures_dir):
    r = pcap.analyze(fixtures_dir / "sample.pcap")
    assert r["ok"] and "warning" not in r
    assert r["packet_count"] == 15
    assert r["protocols"] == {"TCP": 10, "UDP": 5}
    assert r["top_sources"][0] == ("10.0.0.1", 10)
    assert r["top_destinations"][0] == ("10.0.0.2", 10)
    assert r["top_ports"][0] == (80, 10)
    assert r["start_time"].startswith("2023-11-14T22:13:20")
    assert r["end_time"].startswith("2023-11-14T22:13:34")
    first = r["rows"][0]
    assert (first["src"], first["dst"], first["proto"], first["dport"]) == (
        "10.0.0.1",
        "10.0.0.2",
        "TCP",
        80,
    )
    json.dumps(r)


def test_pcapng_protocol_buckets(fixtures_dir):
    r = pcap.analyze(fixtures_dir / "sample.pcapng")
    assert r["ok"] and r["packet_count"] == 6
    assert r["protocols"] == {"ICMP": 2, "UDP": 2, "ARP": 1, "TCP": 1}
    assert ("fd00::1", 1) in r["top_sources"]


def test_truncated_capture_warns(fixtures_dir):
    r = pcap.analyze(fixtures_dir / "truncated.pcap")
    assert r["ok"]
    assert r["short_packets"] == 1
    assert "shorter than their original length" in r["warning"]


def test_rows_are_capped(fixtures_dir):
    r = pcap.analyze(fixtures_dir / "big.pcap")
    assert r["packet_count"] == 600
    assert len(r["rows"]) == pcap.MAX_ROWS
    assert r["rows_truncated"] is True


@pytest.mark.parametrize(
    "name, expected",
    [("sample.pcap", True), ("sample.pcapng", True), ("photo.jpg", False), ("nope", False)],
)
def test_is_pcap(fixtures_dir, name, expected):
    assert pcap.is_pcap(fixtures_dir / name) is expected


@pytest.mark.parametrize("name", ["photo.jpg", "notes.txt"])
def test_non_capture_returns_error(fixtures_dir, name):
    r = pcap.analyze(fixtures_dir / name)
    assert r["ok"] is False and "error" in r
