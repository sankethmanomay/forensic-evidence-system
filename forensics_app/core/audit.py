"""Append-only, hash-chained activity log (synopsis 5.9, forensic rule 6.6).

Each row stores the previous row's hash and its own hash over
prev_hash | timestamp | case_id | actor | action | details.
Editing, deleting or reordering any row breaks the chain; verify_chain() finds the first bad row.
The triggers in db.py also make the database itself refuse UPDATE and DELETE on this table.
"""

import csv
import hashlib
import json
import sqlite3
from pathlib import Path

from forensics_app.core.db import utc_now
from forensics_app.core.errors import ValidationError
from forensics_app.core.models import LogEntry

GENESIS_HASH = "0" * 64

APP_STARTED = "APP_STARTED"
CASE_CREATED = "CASE_CREATED"
CASE_UPDATED = "CASE_UPDATED"
CASE_CLOSED = "CASE_CLOSED"
EVIDENCE_IMPORTED = "EVIDENCE_IMPORTED"
IMPORT_FAILED = "IMPORT_FAILED"
DUPLICATE_IMPORTED = "DUPLICATE_IMPORTED"
EVIDENCE_NOTE_ADDED = "EVIDENCE_NOTE_ADDED"
HASH_COMPUTED = "HASH_COMPUTED"
INTEGRITY_PASS = "INTEGRITY_PASS"
INTEGRITY_FAIL = "INTEGRITY_FAIL"
ANALYSIS_RUN = "ANALYSIS_RUN"
REPORT_GENERATED = "REPORT_GENERATED"
LOG_EXPORTED = "LOG_EXPORTED"
CASE_ARCHIVED = "CASE_ARCHIVED"
AUDIT_CHAIN_VERIFIED = "AUDIT_CHAIN_VERIFIED"

ACTIONS = frozenset({
    APP_STARTED, CASE_CREATED, CASE_UPDATED, CASE_CLOSED, EVIDENCE_IMPORTED, IMPORT_FAILED,
    DUPLICATE_IMPORTED, EVIDENCE_NOTE_ADDED, HASH_COMPUTED, INTEGRITY_PASS, INTEGRITY_FAIL,
    ANALYSIS_RUN, REPORT_GENERATED, LOG_EXPORTED, CASE_ARCHIVED, AUDIT_CHAIN_VERIFIED,
})  # fmt: skip

CSV_COLUMNS = ["id", "case_id", "timestamp", "actor", "action", "details", "prev_hash", "row_hash"]


def compute_row_hash(
    prev_hash: str,
    timestamp: str,
    case_id: int | None,
    actor: str,
    action: str,
    details: str | None,
) -> str:
    """SHA-256 over the row's fields. The '|' separators stop 'ab'+'c' colliding with 'a'+'bc'."""
    parts = [prev_hash, timestamp, "" if case_id is None else str(case_id), actor, action,
             details or ""]  # fmt: skip
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _last_hash(conn: sqlite3.Connection) -> str:
    """The newest row's hash, or GENESIS_HASH for an empty log."""
    row = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return row[0] if row else GENESIS_HASH


def log_action(
    conn: sqlite3.Connection,
    action: str,
    actor: str,
    case_id: int | None = None,
    details: dict | None = None,
) -> LogEntry:
    """Append one entry. Does NOT commit: the caller commits it together with the change it logs."""
    if action not in ACTIONS:
        raise ValidationError(f"Unknown audit action {action!r}")
    if not (actor or "").strip():
        raise ValidationError("An actor (investigator name) is required for every logged action")
    if not conn.in_transaction:
        # Take the write lock BEFORE reading the last hash, so two threads can never both
        # chain onto the same row. Callers that already wrote in this transaction hold it.
        conn.execute("BEGIN IMMEDIATE")
    text = json.dumps(details, sort_keys=True, ensure_ascii=False) if details else None
    timestamp, prev_hash = utc_now(), _last_hash(conn)
    row_hash = compute_row_hash(prev_hash, timestamp, case_id, actor, action, text)
    cur = conn.execute(
        "INSERT INTO audit_log (case_id, timestamp, actor, action, details, prev_hash, row_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (case_id, timestamp, actor, action, text, prev_hash, row_hash),
    )
    return LogEntry(cur.lastrowid, case_id, timestamp, actor, action, text, prev_hash, row_hash)


def get_log(conn: sqlite3.Connection, case_id: int | None = None) -> list[LogEntry]:
    """Log entries oldest first: all of them, or only one case's."""
    if case_id is None:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id")
    else:
        rows = conn.execute("SELECT * FROM audit_log WHERE case_id = ? ORDER BY id", (case_id,))
    return [LogEntry.from_row(r) for r in rows]


def verify_chain(conn: sqlite3.Connection) -> tuple[bool, int | None]:
    """Recheck every row's hash and its link to the row before. (True, None) or (False, bad id)."""
    expected_prev = GENESIS_HASH
    for e in get_log(conn):
        recomputed = compute_row_hash(e.prev_hash, e.timestamp, e.case_id, e.actor, e.action,
                                      e.details)  # fmt: skip
        if e.prev_hash != expected_prev or e.row_hash != recomputed:
            return False, e.id
        expected_prev = e.row_hash
    return True, None


def check_chain(conn: sqlite3.Connection, actor: str) -> tuple[bool, int | None]:
    """verify_chain(), then record that the check was done (AUDIT_CHAIN_VERIFIED)."""
    ok, bad_id = verify_chain(conn)
    log_action(conn, AUDIT_CHAIN_VERIFIED, actor, details={"ok": ok, "first_bad_id": bad_id})
    conn.commit()
    return ok, bad_id


def export_log_csv(conn: sqlite3.Connection, case_id: int | None, path: Path, actor: str) -> Path:
    """Write a case's log (or the whole log if case_id is None) to CSV and log LOG_EXPORTED."""
    entries = get_log(conn, case_id)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_COLUMNS)
        for e in entries:
            writer.writerow([getattr(e, column) for column in CSV_COLUMNS])
    details = {"file": path.name, "rows": len(entries)}
    log_action(conn, LOG_EXPORTED, actor, case_id=case_id, details=details)
    conn.commit()
    return path


def record_app_start(conn: sqlite3.Connection, actor: str, version: str) -> LogEntry:
    """Log APP_STARTED (no case) and commit: the app was opened by this person."""
    entry = log_action(conn, APP_STARTED, actor, details={"version": version})
    conn.commit()
    return entry
