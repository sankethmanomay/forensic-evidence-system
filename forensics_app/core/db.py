"""SQLite connection and schema (synopsis 5.11).

The schema follows CLAUDE.md section 7, plus three `original_*` timestamp columns on evidence
(section 16, deviation 1). A `schema_version` table records which version a database is at.
"""

import sqlite3
from datetime import UTC, datetime, tzinfo
from pathlib import Path

from forensics_app import config

SCHEMA_VERSION = 1
OLD_SCHEMA_BACKUP = "forensics_old_schema.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER NOT NULL,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
  id INTEGER PRIMARY KEY,
  case_number TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT,
  investigator TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
  created_at TEXT NOT NULL,
  closed_at TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  original_name TEXT NOT NULL,
  original_path TEXT NOT NULL,
  vault_path TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  mime_type TEXT,
  category TEXT NOT NULL CHECK (category IN ('document','image','network','other')),
  sha256 TEXT NOT NULL,
  imported_at TEXT NOT NULL,
  imported_by TEXT NOT NULL,
  notes TEXT,
  original_created TEXT,
  original_modified TEXT,
  original_accessed TEXT
);

CREATE TABLE IF NOT EXISTS verifications (
  id INTEGER PRIMARY KEY,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  computed_sha256 TEXT,
  result TEXT NOT NULL CHECK (result IN ('pass','fail','missing')),
  verified_at TEXT NOT NULL,
  verified_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analysis_results (
  id INTEGER PRIMARY KEY,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  analyzer TEXT NOT NULL CHECK (analyzer IN ('file_meta','image_meta','pcap')),
  result_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  generated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS archives (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  case_id INTEGER REFERENCES cases(id),
  timestamp TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  details TEXT,
  prev_hash TEXT NOT NULL,
  row_hash TEXT NOT NULL
);

-- Forensic rule 6.6: the log is append-only at the database level too.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def utc_now() -> str:
    """The current time as UTC ISO-8601, the only format timestamps are stored in."""
    return datetime.now(UTC).isoformat()


def local_display(iso: str | None, tz: tzinfo | None = None) -> str:
    """Show a stored UTC time to people: local time plus its UTC offset (tz=None: this PC's)."""
    if not iso:
        return "—"
    local = datetime.fromisoformat(iso).astimezone(tz)
    offset = local.strftime("%z")  # e.g. +0530
    return f"{local:%Y-%m-%d %H:%M:%S} (UTC{offset[:3]}:{offset[3:]})"


def _table_names(path: Path) -> set[str]:
    """Names of the tables in a database file."""
    probe = sqlite3.connect(path)
    try:
        return {r[0] for r in probe.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        probe.close()


def _is_old_format(path: Path) -> bool:
    """True if the file is a database from before this schema (tables, but no schema_version)."""
    if not path.exists():
        return False
    tables = _table_names(path)
    return bool(tables) and "schema_version" not in tables


def backup_old_database(path: Path) -> Path | None:
    """Rename an old-format database (and its -wal/-shm files) out of the way; never delete it.

    Returns the backup path, or None if there was nothing to back up (CLAUDE.md 16.2).
    """
    if not _is_old_format(path):
        return None
    old = sqlite3.connect(path)
    old.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # fold the -wal file into the main file
    old.close()
    target, n = path.with_name(OLD_SCHEMA_BACKUP), 2
    while target.exists():  # never overwrite an earlier backup
        target, n = path.with_name(f"forensics_old_schema_{n}.db"), n + 1
    for suffix in ("-wal", "-shm"):
        side = Path(f"{path}{suffix}")
        if side.exists():
            side.rename(f"{target}{suffix}")
    path.rename(target)
    return target


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all tables and triggers if missing, and record the schema version once."""
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM schema_version").fetchone()[0] == 0:
        conn.execute("INSERT INTO schema_version VALUES (?, ?)", (SCHEMA_VERSION, utc_now()))
    conn.commit()


def connect(path: Path | None = None) -> sqlite3.Connection:
    """Open the database (default: config.db_path()), creating folder and schema if needed.

    Each thread must use its own connection: sqlite3 connections can't be shared between threads.
    """
    path = Path(path or config.db_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    backup_old_database(path)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")  # the UI can read while the worker thread writes
    init_schema(conn)
    return conn
