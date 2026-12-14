"""Evidence import into the protected vault (synopsis 5.3, forensic rules 6.1-6.3 and 6.8).

Import: hash the original -> copy it into vault/<case_number>/<id>_<safe_name> with copy2 ->
hash the copy -> keep it only if both hashes match, then make the copy read-only.
"""

import mimetypes
import os
import re
import shutil
import sqlite3
import stat
from pathlib import Path

import filetype

from forensics_app import config
from forensics_app.core import audit
from forensics_app.core.analyzers.file_meta import file_times
from forensics_app.core.cases import require_open
from forensics_app.core.db import utc_now
from forensics_app.core.errors import (
    DuplicateEvidenceError,
    EvidenceNotFoundError,
    ImportFailedError,
    ValidationError,
)
from forensics_app.core.hashing import ProgressCallback, sha256_file
from forensics_app.core.models import Evidence

NETWORK_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
DOCUMENT_EXTENSIONS = {
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".txt",
    ".csv",
    ".rtf",
    ".odt",
}


def detect_mime(path: Path) -> str | None:
    """MIME type from the file's first bytes (magic), falling back to its extension."""
    kind = filetype.guess(path)
    return kind.mime if kind else mimetypes.guess_type(path.name)[0]


def detect_category(name: str, mime: str | None) -> str:
    """document, image, network or other (CLAUDE.md section 7)."""
    ext = Path(name).suffix.lower()
    if ext in NETWORK_EXTENSIONS:
        return "network"
    if mime and mime.startswith("image/"):
        return "image"
    return "document" if ext in DOCUMENT_EXTENSIONS else "other"


def safe_name(name: str) -> str:
    """A file/folder name that is safe on Windows and Linux: odd characters become '_'."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(".") or "file"


def get_evidence(conn: sqlite3.Connection, evidence_id: int) -> Evidence:
    """One evidence item. Raises EvidenceNotFoundError if there is none."""
    row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if row is None:
        raise EvidenceNotFoundError(f"Evidence {evidence_id} does not exist")
    return Evidence.from_row(row)


def list_evidence(conn: sqlite3.Connection, case_id: int) -> list[Evidence]:
    """All evidence of a case in import order."""
    rows = conn.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY id", (case_id,))
    return [Evidence.from_row(r) for r in rows]


def _find_duplicate(conn: sqlite3.Connection, case_id: int, sha256: str) -> int | None:
    """Id of an item in this case with the same SHA-256, if any (rule 6.8)."""
    row = conn.execute(
        "SELECT id FROM evidence WHERE case_id = ? AND sha256 = ? LIMIT 1", (case_id, sha256)
    ).fetchone()
    return row[0] if row else None


def _fail_import(conn, case_id, source, vault_path, reason, actor) -> ImportFailedError:
    """Undo a failed import (row and partial copy), log IMPORT_FAILED, return the error to raise."""
    conn.rollback()
    if vault_path is not None and vault_path.exists():
        os.chmod(vault_path, stat.S_IWRITE | stat.S_IREAD)
        vault_path.unlink()
    details = {"file": source.name, "path": str(source), "reason": reason}
    audit.log_action(conn, audit.IMPORT_FAILED, actor, case_id, details)
    conn.commit()
    return ImportFailedError(f"Import of {source.name} failed: {reason}")


def _insert_row(conn, case_id, source, original_hash, times, actor) -> int:
    """Insert the evidence row (uncommitted) to get the id that names the vault file."""
    mime = detect_mime(source)
    cur = conn.execute(
        "INSERT INTO evidence (case_id, original_name, original_path, vault_path, size_bytes,"
        " mime_type, category, sha256, imported_at, imported_by, original_created,"
        " original_modified, original_accessed) VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            case_id,
            source.name,
            str(source),
            source.stat().st_size,
            mime,
            detect_category(source.name, mime),
            original_hash,
            utc_now(),
            actor,
            times["created"],
            times["modified"],
            times["accessed"],
        ),
    )
    return cur.lastrowid


def _copy_and_check(source: Path, vault_path: Path, original_hash: str, progress) -> str:
    """Copy into the vault and hash the copy; raise ValueError if it doesn't match."""
    vault_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, vault_path)  # copy2 keeps modified/accessed times; original untouched
    copy_hash = sha256_file(vault_path, progress_cb=progress)
    if copy_hash != original_hash:
        raise ValueError(f"hash mismatch (original {original_hash}, copy {copy_hash})")
    return copy_hash


def _log_success(conn, ev_id, case_id, source, sha256, vault_path, actor, duplicate_of) -> None:
    """Log both hash computations, a duplicate if any, and the import itself."""
    for of in ("original", "vault copy"):
        audit.log_action(
            conn,
            audit.HASH_COMPUTED,
            actor,
            case_id,
            {"evidence_id": ev_id, "of": of, "sha256": sha256},
        )
    if duplicate_of is not None:
        audit.log_action(
            conn,
            audit.DUPLICATE_IMPORTED,
            actor,
            case_id,
            {"evidence_id": ev_id, "duplicate_of": duplicate_of, "sha256": sha256},
        )
    details = {
        "evidence_id": ev_id,
        "file": source.name,
        "size": source.stat().st_size,
        "sha256": sha256,
        "vault_path": str(vault_path),
    }
    audit.log_action(conn, audit.EVIDENCE_IMPORTED, actor, case_id, details)


def import_evidence(
    conn: sqlite3.Connection,
    case_id: int,
    source_path: Path,
    actor: str,
    progress_cb: ProgressCallback | None = None,
    allow_duplicate: bool = False,
) -> Evidence:
    """Import one file into the case vault following rule 6.2 exactly; returns the new item."""
    case = require_open(conn, case_id)  # closed cases are frozen (rule 6.7)
    source = Path(source_path).resolve()
    if not source.is_file():
        raise ValidationError(f"{source} is not an existing file")
    half = (lambda p: progress_cb(p // 2)) if progress_cb else None
    try:
        times = file_times(source)  # BEFORE hashing: reading the file can change its accessed time
        original_hash = sha256_file(source, progress_cb=half)
    except OSError as exc:  # locked or no permission: still a failed import, so log it
        reason = f"cannot read the original: {exc}"
        raise _fail_import(conn, case_id, source, None, reason, actor) from exc
    duplicate_of = _find_duplicate(conn, case_id, original_hash)
    if duplicate_of is not None and not allow_duplicate:
        raise DuplicateEvidenceError(f"{source.name} is already in this case", duplicate_of)
    ev_id = _insert_row(conn, case_id, source, original_hash, times, actor)
    vault_path = (
        config.vault_dir() / safe_name(case.case_number) / f"{ev_id}_{safe_name(source.name)}"
    )
    second = (lambda p: progress_cb(50 + p // 2)) if progress_cb else None
    try:
        _copy_and_check(source, vault_path, original_hash, second)
    except (OSError, ValueError) as exc:
        raise _fail_import(conn, case_id, source, vault_path, str(exc), actor) from exc
    os.chmod(vault_path, stat.S_IREAD)  # rule 6.3: read-only on Windows and Linux
    conn.execute("UPDATE evidence SET vault_path = ? WHERE id = ?", (str(vault_path), ev_id))
    _log_success(conn, ev_id, case_id, source, original_hash, vault_path, actor, duplicate_of)
    conn.commit()
    return get_evidence(conn, ev_id)


def add_note(conn: sqlite3.Connection, evidence_id: int, note: str, actor: str) -> Evidence:
    """Append a timestamped note to an evidence item (earlier notes are kept) and log it."""
    note = (note or "").strip()
    if not note:
        raise ValidationError("The note is empty")
    ev = get_evidence(conn, evidence_id)
    require_open(conn, ev.case_id)
    line = f"[{utc_now()}] {actor}: {note}"
    notes = f"{ev.notes}\n{line}" if ev.notes else line
    conn.execute("UPDATE evidence SET notes = ? WHERE id = ?", (notes, evidence_id))
    audit.log_action(
        conn,
        audit.EVIDENCE_NOTE_ADDED,
        actor,
        ev.case_id,
        {"evidence_id": evidence_id, "note": note},
    )
    conn.commit()
    return get_evidence(conn, evidence_id)
