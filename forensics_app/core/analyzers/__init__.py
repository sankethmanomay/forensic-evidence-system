"""Run the right analyzers on an evidence item's vault copy and save the results (spec 8.7).

file_meta always runs; image_meta for images; pcap for network captures. Integrity is verified
first, and the result is stored in every analysis result so a failed check can't go unnoticed.
"""

import json
import sqlite3
from collections.abc import Callable
from pathlib import Path

# Module imports (not names): evidence.py imports file_meta from this package, so names
# would not exist yet while the two modules load each other.
from forensics_app.core import audit, cases, evidence, hashing
from forensics_app.core.analyzers import file_meta, image_meta, pcap
from forensics_app.core.db import utc_now
from forensics_app.core.models import AnalysisResult, Evidence

ANALYZERS: dict[str, Callable[[Evidence], dict]] = {
    "file_meta": lambda ev: file_meta.analyze(Path(ev.vault_path), ev.original_times()),
    "image_meta": lambda ev: image_meta.analyze(Path(ev.vault_path)),
    "pcap": lambda ev: pcap.analyze(Path(ev.vault_path)),
}


def applicable_analyzers(ev: Evidence) -> list[str]:
    """Which analyzers fit this item: always file_meta, plus image_meta or pcap by category."""
    names = ["file_meta"]
    if ev.category == "image":
        names.append("image_meta")
    if ev.category == "network":
        names.append("pcap")
    return names


def _save(conn: sqlite3.Connection, ev: Evidence, name: str, result: dict, actor: str) -> None:
    """Store one result and log ANALYSIS_RUN (not committed)."""
    conn.execute(
        "INSERT INTO analysis_results (evidence_id, analyzer, result_json, created_at)"
        " VALUES (?, ?, ?, ?)",
        (ev.id, name, json.dumps(result, ensure_ascii=False), utc_now()),
    )
    details = {
        "evidence_id": ev.id,
        "analyzer": name,
        "ok": result.get("ok", False),
        "integrity": result["integrity"],
    }
    audit.log_action(conn, audit.ANALYSIS_RUN, actor, ev.case_id, details)


def run_analysis(conn: sqlite3.Connection, evidence_id: int, actor: str) -> dict[str, dict]:
    """Verify, then analyse the vault copy (rule 6.4) with every applicable analyzer.

    A failed integrity check doesn't stop the analysis, but every result carries
    "integrity": "fail"/"missing" so the UI and report can flag it. Closed cases are frozen.
    """
    ev = evidence.get_evidence(conn, evidence_id)
    cases.require_open(conn, ev.case_id)
    check = hashing.verify_evidence(conn, evidence_id, actor)
    results = {}
    for name in applicable_analyzers(ev):
        result = ANALYZERS[name](ev)
        result["integrity"] = check.result
        _save(conn, ev, name, result, actor)
        results[name] = result
    conn.commit()
    return results


def import_and_analyze(
    conn: sqlite3.Connection,
    case_id: int,
    source_path: Path,
    actor: str,
    progress_cb: hashing.ProgressCallback | None = None,
    allow_duplicate: bool = False,
) -> tuple[Evidence, dict[str, dict]]:
    """Import a file, then analyse it straight away (the UI's Import button)."""
    ev = evidence.import_evidence(conn, case_id, source_path, actor, progress_cb, allow_duplicate)
    return ev, run_analysis(conn, ev.id, actor)


def list_results(conn: sqlite3.Connection, evidence_id: int) -> list[AnalysisResult]:
    """Every saved analysis of an item, oldest first."""
    rows = conn.execute(
        "SELECT * FROM analysis_results WHERE evidence_id = ? ORDER BY id", (evidence_id,)
    )
    return [AnalysisResult.from_row(r) for r in rows]


def latest_results(conn: sqlite3.Connection, evidence_id: int) -> dict[str, AnalysisResult]:
    """The newest result per analyzer for an item."""
    return {r.analyzer: r for r in list_results(conn, evidence_id)}
