"""Label/value rows describing analysis results, shared by the PDF report and the UI.

Keeping them in one place means the report and the screen always show the same facts.
"""

from forensics_app.core.db import local_display

TITLES = {"file_meta": "File metadata", "image_meta": "Image metadata", "pcap": "Network capture"}
Row = tuple[str, str, bool]  # (label, value, highlight in red)
INTEGRITY_TEXT = {
    "pass": "PASS: vault copy matches the import hash",
    "fail": "FAIL: vault copy does NOT match the import hash",
    "missing": "MISSING: vault copy not found or unreadable",
}


def counts(pairs: dict | list) -> str:
    """[(value, count), ...] or {value: count} as 'a (3), b (1)'."""
    items = pairs.items() if isinstance(pairs, dict) else pairs
    return ", ".join(f"{k} ({n})" for k, n in items) or "—"


def _time(value: str | None) -> str:
    """Stored UTC time for people; keeps 'not available' as it is."""
    return local_display(value) if value and value[0].isdigit() else (value or "—")


def _file_meta_rows(r: dict) -> list[Row]:
    mismatch, o = r["extension_mismatch"], r["original"]
    return [
        ("Size", f"{r['size_human']} ({r['size_bytes']} bytes)", False),
        ("Type from content", r["mime_detected"] or "unknown", False),
        ("Type from extension", r["mime_by_extension"] or "unknown", False),
        ("Extension mismatch", "YES: content does not match extension" if mismatch else "No",
         mismatch),
        ("Original created", _time(o["created"]), False),
        ("Original modified", _time(o["modified"]), False),
        ("Original accessed", _time(o["accessed"]), False),
        ("Vault copy created", _time(r["created"]), False),
        ("Vault copy read-only", "Yes" if r["is_read_only"] else "NO", not r["is_read_only"]),
    ]  # fmt: skip


def exif_value(name: str, value: object) -> str:
    """One EXIF value for people, e.g. ExposureTime 0.008 -> '1/125 s'."""
    if name == "ExposureTime" and isinstance(value, float) and 0 < value < 1:
        return f"1/{round(1 / value)} s"
    if name == "FNumber" and isinstance(value, float):
        return f"f/{value:g}"
    return ", ".join(map(str, value)) if isinstance(value, list) else str(value)


def _image_meta_rows(r: dict) -> list[Row]:
    rows = [("Image", f"{r['format']}, {r['width']} x {r['height']} px, mode {r['mode']}", False)]
    if not r["has_exif"]:
        return rows + [("EXIF", "No EXIF metadata present", False)]
    rows += [(k, exif_value(k, v), False) for k, v in r["exif"].items()]
    gps = r["gps"]
    return rows + [("GPS position", f"{gps['lat']}, {gps['lon']}" if gps else "No GPS data", False)]


def _pcap_rows(r: dict) -> list[Row]:
    rows = [
        ("Packets", str(r["packet_count"]), False),
        ("Total bytes", str(r["total_bytes"]), False),
        ("First packet", _time(r["first_packet_time"]), False),
        ("Last packet", _time(r["last_packet_time"]), False),
        ("Duration", f"{r['duration_s']:g} s", False),
        ("Protocols", counts({k: v for k, v in r["protocol_counts"].items() if v}), False),
        ("Top source IPs", counts(r["top_src_ips"]), False),
        ("Top destination IPs", counts(r["top_dst_ips"]), False),
        ("Top conversations", counts(r["top_conversations"]), False),
        ("Top destination ports", counts(r["top_dst_ports"]), False),
        ("DNS names queried", ", ".join(r["dns_queries"]) or "—", False),
    ]
    if r.get("warning"):
        rows.append(("Warning", r["warning"], True))
    return rows


_ROW_BUILDERS = {"file_meta": _file_meta_rows, "image_meta": _image_meta_rows, "pcap": _pcap_rows}


def summary_rows(analyzer: str, result: dict) -> list[Row]:
    """Rows describing one result; a failed integrity check comes first, in red."""
    rows = []
    if result.get("integrity") not in (None, "pass"):
        rows.append(("Integrity", INTEGRITY_TEXT[result["integrity"]], True))
    if not result.get("ok"):
        return rows + [("Result", f"Analysis failed: {result.get('error')}", True)]
    return rows + _ROW_BUILDERS[analyzer](result)
