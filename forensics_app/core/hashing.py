"""SHA-256 hashing and evidence integrity verification."""

import hashlib
import sqlite3
from pathlib import Path

from forensics_app.core import audit
from forensics_app.core.db import utc_now
from forensics_app.core.models import Evidence, HashRecord

CHUNK_SIZE = 1024 * 1024  # 1 MB, so large files never load into memory at once


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file, read read-only in 1 MB chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def verify_evidence(
    conn: sqlite3.Connection, evidence_id: int, actor: str | None = None
) -> HashRecord:
    """Re-hash the vault copy, compare with the import hash, and record + log the result.

    A missing vault file is reported as FAIL rather than raising.
    """
    row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if row is None:
        raise ValueError(f"Evidence {evidence_id} does not exist")
    ev = Evidence.from_row(row)

    try:
        computed = sha256_file(Path(ev.vault_path))
    except OSError as exc:
        computed = f"UNREADABLE: {exc.strerror or exc}"
    result = "OK" if computed == ev.sha256 else "FAIL"

    verified_at = utc_now()
    cur = conn.execute(
        "INSERT INTO verifications (evidence_id, computed_sha256, result, verified_at)"
        " VALUES (?, ?, ?, ?)",
        (evidence_id, computed, result, verified_at),
    )
    action = audit.INTEGRITY_OK if result == "OK" else audit.INTEGRITY_FAIL
    details = f"evidence {ev.id} ({ev.original_name}): expected {ev.sha256}, got {computed}"
    audit.log(conn, action, details, case_id=ev.case_id, actor=actor)
    conn.commit()
    return HashRecord(cur.lastrowid, evidence_id, computed, result, verified_at)


def latest_verification(conn: sqlite3.Connection, evidence_id: int) -> HashRecord | None:
    """The most recent integrity check of this evidence item, or None if never verified."""
    row = conn.execute(
        "SELECT * FROM verifications WHERE evidence_id = ? ORDER BY id DESC LIMIT 1",
        (evidence_id,),
    ).fetchone()
    return HashRecord.from_row(row) if row else None
