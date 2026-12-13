"""Run analyzers on evidence (always the vault copy), save the results and log the run."""

import json
import sqlite3
from pathlib import Path

from forensics_app.core import audit
from forensics_app.core.analyzers import file_meta, image_meta, pcap
from forensics_app.core.cases import get_case
from forensics_app.core.db import utc_now
from forensics_app.core.evidence import get_evidence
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


def list_results(conn: sqlite3.Connection, evidence_id: int) -> list[AnalysisResult]:
    """All saved analysis results for one evidence item, oldest first."""
    rows = conn.execute(
        "SELECT * FROM analysis_results WHERE evidence_id = ? ORDER BY id", (evidence_id,)
    )
    return [AnalysisResult.from_row(r) for r in rows]
