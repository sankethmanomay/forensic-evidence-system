"""Append-only, hash-chained activity log.

Each row stores the previous row's hash and its own hash over
prev_hash | timestamp | actor | case_id | action | details.
Changing, deleting or reordering any row breaks the chain, which verify_chain() detects.
The database triggers in db.py also refuse UPDATE and DELETE on this table.
"""

import getpass
import hashlib
import sqlite3

from forensics_app.core.db import utc_now
from forensics_app.core.models import LogEntry

GENESIS_HASH = "0" * 64

CASE_CREATED = "CASE_CREATED"
CASE_UPDATED = "CASE_UPDATED"
CASE_CLOSED = "CASE_CLOSED"
EVIDENCE_IMPORTED = "EVIDENCE_IMPORTED"
IMPORT_FAIL = "IMPORT_FAIL"
INTEGRITY_OK = "INTEGRITY_OK"
INTEGRITY_FAIL = "INTEGRITY_FAIL"
ANALYSIS_RUN = "ANALYSIS_RUN"
REPORT_GENERATED = "REPORT_GENERATED"


def current_user() -> str:
    """Return the OS login name, used as the actor (the app has no login system)."""
    return getpass.getuser()


def compute_row_hash(
    prev_hash: str, timestamp: str, actor: str, case_id: int | None, action: str, details: str
) -> str:
    """Hash one row's fields. '|' separators stop 'ab'+'c' colliding with 'a'+'bc'."""
    case_part = "" if case_id is None else str(case_id)
    text = "|".join([prev_hash, timestamp, actor, case_part, action, details])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _last_hash(conn: sqlite3.Connection) -> str:
    """Return the newest row's hash, or GENESIS_HASH for an empty log."""
    row = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return row[0] if row else GENESIS_HASH


def log(
    conn: sqlite3.Connection,
    action: str,
    details: str = "",
    *,
    case_id: int | None = None,
    actor: str | None = None,
) -> LogEntry:
    """Append one entry. Does NOT commit: the caller commits it together with its action."""
    actor = actor or current_user()
    if not conn.in_transaction:
        # Take the write lock BEFORE reading the last hash, so two threads can't both
        # chain onto the same row. (Callers that already wrote in this transaction hold it.)
        conn.execute("BEGIN IMMEDIATE")
    timestamp = utc_now()
    prev_hash = _last_hash(conn)
    row_hash = compute_row_hash(prev_hash, timestamp, actor, case_id, action, details)
    cur = conn.execute(
        "INSERT INTO audit_log (case_id, timestamp, actor, action, details, prev_hash, row_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (case_id, timestamp, actor, action, details, prev_hash, row_hash),
    )
    return LogEntry(cur.lastrowid, case_id, timestamp, actor, action, details, prev_hash, row_hash)


def list_entries(conn: sqlite3.Connection, case_id: int | None = None) -> list[LogEntry]:
    """Return log entries oldest first, optionally only those for one case."""
    if case_id is None:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id")
    else:
        rows = conn.execute("SELECT * FROM audit_log WHERE case_id = ? ORDER BY id", (case_id,))
    return [LogEntry.from_row(r) for r in rows]


def verify_chain(conn: sqlite3.Connection) -> tuple[bool, int | None]:
    """Recheck every row's hash and link. Return (True, None) or (False, first bad row id)."""
    expected_prev = GENESIS_HASH
    for e in list_entries(conn):
        recomputed = compute_row_hash(
            e.prev_hash, e.timestamp, e.actor, e.case_id, e.action, e.details
        )
        if e.prev_hash != expected_prev or e.row_hash != recomputed:
            return False, e.id
        expected_prev = e.row_hash
    return True, None
