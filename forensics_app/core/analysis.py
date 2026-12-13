"""Run analyzers on evidence (always the vault copy), save the results and log the run."""

import json
import sqlite3
from pathlib import Path

from forensics_app.core import audit
from forensics_app.core.analyzers import file_meta, image_meta, pcap
from forensics_app.core.cases import get_case
from forensics_app.core.db import local_display, utc_now
from forensics_app.core.evidence import DEFAULT_VAULT, get_evidence, import_evidence
from forensics_app.core.models import AnalysisResult, Evidence

ANALYZERS = {
    "file_meta": file_meta.analyze,
    "image_meta": image_meta.analyze,
    "pcap": pcap.analyze,
}


def applicable_analyzers(ev: Evidence) -> list[str]:
    """Names of the analyzers that make sense for this evidence item."""
    names = ["file_meta"]
    if (ev.mime_type or "").startswith("image/"):
        names.append("image_meta")
    if pcap.is_pcap(Path(ev.vault_path)):
        names.append("pcap")
    return names


def _run_analyzer(name: str, ev: Evidence) -> dict:
    """Call one analyzer on the vault copy (evidence rule 4: never the original)."""
    vault_path = Path(ev.vault_path)
    if name == "file_meta":
        # The vault copy's own times only say when it was imported; report the original's.
        return file_meta.analyze(vault_path, times=ev.original_times())
    return ANALYZERS[name](vault_path)


def run_analysis(
    conn: sqlite3.Connection, evidence_id: int, analyzer: str, actor: str | None = None
) -> dict:
    """Run an analyzer, store its result (even a failed one) and log ANALYSIS_RUN."""
    if analyzer not in ANALYZERS:
        raise ValueError(f"Unknown analyzer {analyzer!r}")
    ev = get_evidence(conn, evidence_id)
    if ev is None:
        raise ValueError(f"Evidence {evidence_id} does not exist")
    if get_case(conn, ev.case_id).status == "closed":
        raise ValueError("The case is closed; no new analysis can be added")

    result = _run_analyzer(analyzer, ev)
    conn.execute(
        "INSERT INTO analysis_results (evidence_id, analyzer, result_json, created_at)"
        " VALUES (?, ?, ?, ?)",
        (evidence_id, analyzer, json.dumps(result), utc_now()),
    )
    outcome = "ok" if result.get("ok") else f"failed: {result.get('error')}"
    details = f"{analyzer} on evidence {evidence_id} ({ev.original_name}): {outcome}"
    audit.log(conn, audit.ANALYSIS_RUN, details, case_id=ev.case_id, actor=actor)
    conn.commit()
    return result


def analyze_evidence(
    conn: sqlite3.Connection, evidence_id: int, actor: str | None = None
) -> dict[str, dict]:
    """Run every applicable analyzer on one evidence item; returns {analyzer: result}."""
    ev = get_evidence(conn, evidence_id)
    if ev is None:
        raise ValueError(f"Evidence {evidence_id} does not exist")
    return {name: run_analysis(conn, evidence_id, name, actor) for name in applicable_analyzers(ev)}


def import_and_analyze(
    conn: sqlite3.Connection,
    case_id: int,
    paths: list[Path],
    *,
    vault_root: Path = DEFAULT_VAULT,
    actor: str | None = None,
) -> tuple[list[Evidence], list[str]]:
    """Import several files and analyse each. One bad file does not stop the others.

    Returns (imported evidence, error messages).
    """
    imported, errors = [], []
    for path in paths:
        try:
            ev = import_evidence(conn, case_id, Path(path), vault_root=vault_root, actor=actor)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        analyze_evidence(conn, ev.id, actor)
        imported.append(ev)
    return imported, errors


def list_results(conn: sqlite3.Connection, evidence_id: int) -> list[AnalysisResult]:
    """All saved analysis results for one evidence item, oldest first."""
    rows = conn.execute(
        "SELECT * FROM analysis_results WHERE evidence_id = ? ORDER BY id", (evidence_id,)
    )
    return [AnalysisResult.from_row(r) for r in rows]


def latest_results(conn: sqlite3.Connection, evidence_id: int) -> dict[str, AnalysisResult]:
    """The newest result of each analyzer that has run on this evidence item."""
    return {res.analyzer: res for res in list_results(conn, evidence_id)}  # later rows win


# ------------------------------------------------- human-readable summaries (PDF and UI)

TITLES = {"file_meta": "File metadata", "image_meta": "Image metadata", "pcap": "Network capture"}
Row = tuple[str, str, bool]  # (label, value, highlight in red)


def _counts(pairs) -> str:
    """Format [(value, count), ...] or a {value: count} dict as 'a (3), b (1)'."""
    items = pairs.items() if isinstance(pairs, dict) else pairs
    return ", ".join(f"{k} ({n})" for k, n in items) or "—"


def _file_meta_rows(r: dict) -> list[Row]:
    t = r["times"]
    mismatch = r["mime_mismatch"]
    return [
        ("Type from content", r["mime_magic"] or "unknown", False),
        ("Type from extension", r["mime_extension"] or "unknown", False),
        ("Type mismatch", "YES: content does not match extension" if mismatch else "No", mismatch),
        ("Original created", local_display(t.get("created")), False),
        ("Original modified", local_display(t.get("modified")), False),
        ("Original accessed", local_display(t.get("accessed")), False),
    ]


def _image_meta_rows(r: dict) -> list[Row]:
    exif = r["exif"]
    rows = [("Image", f"{r['format']}, {r['width']} x {r['height']} px, mode {r['mode']}", False)]
    if not exif:
        return rows + [("EXIF", "No EXIF metadata present", False)]
    gps = exif.get("gps")
    fields = [
        ("Camera make", exif.get("make")),
        ("Camera model", exif.get("model")),
        ("Software", exif.get("software")),
        ("Date taken", exif.get("datetime")),
        ("GPS", f"{gps['latitude']}, {gps['longitude']}" if gps else "No GPS data"),
    ]
    return rows + [(label, value or "—", False) for label, value in fields]


def _pcap_rows(r: dict) -> list[Row]:
    rows = [
        ("Packets", str(r["packet_count"]), False),
        ("First packet", local_display(r["start_time"]), False),
        ("Last packet", local_display(r["end_time"]), False),
        ("Protocols", _counts(r["protocols"]), False),
        ("Top sources", _counts(r["top_sources"]), False),
        ("Top destinations", _counts(r["top_destinations"]), False),
        ("Top destination ports", _counts(r["top_ports"]), False),
    ]
    if r.get("warning"):
        rows.append(("Warning", r["warning"], True))
    return rows


_ROW_BUILDERS = {"file_meta": _file_meta_rows, "image_meta": _image_meta_rows, "pcap": _pcap_rows}


def summary_rows(analyzer: str, result: dict) -> list[Row]:
    """Label/value rows describing one result, shared by the PDF report and the UI."""
    if not result.get("ok"):
        return [("Result", f"Analysis failed: {result.get('error')}", True)]
    return _ROW_BUILDERS[analyzer](result)
