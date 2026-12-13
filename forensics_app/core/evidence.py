"""Evidence import into the read-only vault.

Import follows the evidence-handling rules: hash the original, copy it into
vault/<case_id>/<evidence_id>_<name>, hash the copy, and only keep it if both hashes match.
"""

import mimetypes
import os
import shutil
import sqlite3
import stat
from pathlib import Path

import filetype

from forensics_app.core import audit
from forensics_app.core.analyzers.file_meta import file_times
from forensics_app.core.cases import get_case
from forensics_app.core.db import utc_now
from forensics_app.core.hashing import sha256_file, verify_evidence
from forensics_app.core.models import Evidence, HashRecord

DEFAULT_VAULT = Path(__file__).resolve().parents[2] / "data" / "vault"


def detect_mime(path: Path) -> str | None:
    """Guess MIME type from magic bytes, falling back to the file extension."""
    kind = filetype.guess(path)
    return kind.mime if kind else mimetypes.guess_type(path.name)[0]


def _check_can_import(conn: sqlite3.Connection, case_id: int, source: Path) -> None:
    """Raise ValueError unless the case is open and the source is an existing file."""
    case = get_case(conn, case_id)
    if case is None:
        raise ValueError(f"Case {case_id} does not exist")
    if case.status == "closed":
        raise ValueError(f"Case {case.case_number} is closed; evidence cannot be added")
    if not source.is_file():
        raise ValueError(f"{source} is not an existing file")


def _fail_import(conn, case_id, source, vault_path, reason, actor) -> ValueError:
    """Undo a failed import (row + partial copy), log IMPORT_FAIL, and return the error."""
    conn.rollback()
    if vault_path is not None:
        vault_path.unlink(missing_ok=True)
    audit.log(conn, audit.IMPORT_FAIL, f"{source}: {reason}", case_id=case_id, actor=actor)
    conn.commit()
    return ValueError(f"Import of {source.name} failed: {reason}")


def import_evidence(
    conn: sqlite3.Connection,
    case_id: int,
    source_path: Path,
    *,
    vault_root: Path = DEFAULT_VAULT,
    actor: str | None = None,
) -> Evidence:
    """Copy a file into the case vault, verify the copy by hash, and record it."""
    source = Path(source_path).resolve()
    _check_can_import(conn, case_id, source)
    actor = actor or audit.current_user()

    # Read timestamps BEFORE hashing: reading the file to hash it can update its accessed time.
    times = file_times(source)
    size = source.stat().st_size
    original_hash = sha256_file(source)
    # Insert first (uncommitted) to get the evidence id that names the vault file.
    cur = conn.execute(
        "INSERT INTO evidence (case_id, original_name, original_path, vault_path, size,"
        " mime_type, sha256, imported_at, imported_by, original_created, original_modified,"
        " original_accessed) VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            case_id,
            source.name,
            str(source),
            size,
            detect_mime(source),
            original_hash,
            utc_now(),
            actor,
            times["created"],
            times["modified"],
            times["accessed"],
        ),
    )
    evidence_id = cur.lastrowid
    vault_path = Path(vault_root) / str(case_id) / f"{evidence_id}_{source.name}"

    try:
        vault_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, vault_path)  # copies bytes only; the original is untouched
        copy_hash = sha256_file(vault_path)
    except OSError as exc:
        raise _fail_import(conn, case_id, source, vault_path, f"copy error: {exc}", actor) from exc
    if copy_hash != original_hash:
        reason = f"hash mismatch (original {original_hash}, copy {copy_hash})"
        raise _fail_import(conn, case_id, source, vault_path, reason, actor)

    os.chmod(vault_path, stat.S_IREAD)  # read-only on Windows and Linux
    conn.execute("UPDATE evidence SET vault_path = ? WHERE id = ?", (str(vault_path), evidence_id))
    audit.log(
        conn,
        audit.EVIDENCE_IMPORTED,
        f"evidence {evidence_id}: {source.name} sha256={original_hash}",
        case_id=case_id,
        actor=actor,
    )
    conn.commit()
    return get_evidence(conn, evidence_id)


def get_evidence(conn: sqlite3.Connection, evidence_id: int) -> Evidence | None:
    """Return one evidence item, or None if it does not exist."""
    row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    return Evidence.from_row(row) if row else None


def list_evidence(conn: sqlite3.Connection, case_id: int) -> list[Evidence]:
    """Return all evidence for a case in import order."""
    rows = conn.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY id", (case_id,))
    return [Evidence.from_row(r) for r in rows]


def verify_case(
    conn: sqlite3.Connection, case_id: int, actor: str | None = None
) -> list[tuple[Evidence, HashRecord]]:
    """Re-verify every evidence item in a case; returns (evidence, result) pairs."""
    return [(ev, verify_evidence(conn, ev.id, actor=actor)) for ev in list_evidence(conn, case_id)]
