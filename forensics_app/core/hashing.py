"""SHA-256 calculation (synopsis 5.4) and integrity verification (5.5, forensic rule 6.5)."""

import hashlib
import sqlite3
from collections.abc import Callable
from pathlib import Path

from forensics_app.core import audit
from forensics_app.core.db import utc_now
from forensics_app.core.errors import EvidenceNotFoundError
from forensics_app.core.models import Evidence, Verification

CHUNK_SIZE = 1_048_576  # 1 MB: large files never have to fit in memory

ProgressCallback = Callable[[int], None]


def sha256_file(
    path: Path, chunk_size: int = CHUNK_SIZE, progress_cb: ProgressCallback | None = None
) -> str:
    """SHA-256 hex digest of a file, streamed in chunks. Opened with "rb" only (rule 6.1).

    progress_cb, if given, receives the percentage read so far (0-100).
    """
    digest = hashlib.sha256()
    total, done = Path(path).stat().st_size, 0
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            digest.update(chunk)
            done += len(chunk)
            if progress_cb:
                progress_cb(done * 100 // total)
    if progress_cb and total == 0:
        progress_cb(100)
    return digest.hexdigest()


def _load_evidence(conn: sqlite3.Connection, evidence_id: int) -> Evidence:
    """The evidence row, or EvidenceNotFoundError."""
    row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if row is None:
        raise EvidenceNotFoundError(f"Evidence {evidence_id} does not exist")
    return Evidence.from_row(row)


def _rehash(ev: Evidence) -> tuple[str, str | None, str | None]:
    """Re-hash the vault copy: (result, computed hash or None, error text or None)."""
    try:
        computed = sha256_file(Path(ev.vault_path))
    except OSError as exc:  # deleted, moved or unreadable: the evidence can't be confirmed
        return "missing", None, exc.strerror or str(exc)
    return ("pass" if computed == ev.sha256 else "fail"), computed, None


def verify_evidence(conn: sqlite3.Connection, evidence_id: int, actor: str) -> Verification:
    """Re-hash the vault copy and compare it with the hash taken at import.

    Every attempt is stored, pass or not, so the record shows when integrity was last confirmed.
    Allowed on closed cases too (rule 6.7).
    """
    ev = _load_evidence(conn, evidence_id)
    result, computed, error = _rehash(ev)
    verified_at = utc_now()
    cur = conn.execute(
        "INSERT INTO verifications (evidence_id, computed_sha256, result, verified_at,"
        " verified_by) VALUES (?, ?, ?, ?, ?)",
        (ev.id, computed, result, verified_at, actor),
    )
    details = {
        "evidence_id": ev.id,
        "file": ev.original_name,
        "result": result,
        "expected": ev.sha256,
        "computed": computed,
    }
    if error:
        details["error"] = error
    action = audit.INTEGRITY_PASS if result == "pass" else audit.INTEGRITY_FAIL
    audit.log_action(conn, action, actor, ev.case_id, details)
    conn.commit()
    return Verification(cur.lastrowid, ev.id, computed, result, verified_at, actor)


def verify_case(conn: sqlite3.Connection, case_id: int, actor: str) -> list[Verification]:
    """Verify every evidence item in a case (the Verify All button)."""
    ids = [
        r[0]
        for r in conn.execute("SELECT id FROM evidence WHERE case_id = ? ORDER BY id", (case_id,))
    ]
    return [verify_evidence(conn, evidence_id, actor) for evidence_id in ids]


def latest_verification(conn: sqlite3.Connection, evidence_id: int) -> Verification | None:
    """The most recent integrity check of an evidence item, or None if never verified."""
    row = conn.execute(
        "SELECT * FROM verifications WHERE evidence_id = ? ORDER BY id DESC LIMIT 1",
        (evidence_id,),
    ).fetchone()
    return Verification.from_row(row) if row else None
