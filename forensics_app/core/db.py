"""SQLite connection, schema creation and migrations."""

import sqlite3
from datetime import UTC, datetime, tzinfo
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "forensics.db"
SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id           INTEGER PRIMARY KEY,
    case_number  TEXT NOT NULL UNIQUE,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    investigator TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    created_at   TEXT NOT NULL,
    closed_at    TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
    id            INTEGER PRIMARY KEY,
    case_id       INTEGER NOT NULL REFERENCES cases(id),
    original_name TEXT NOT NULL,
    original_path TEXT NOT NULL,
    vault_path    TEXT NOT NULL,
    size          INTEGER NOT NULL,
    mime_type     TEXT,
    sha256        TEXT NOT NULL,
    imported_at   TEXT NOT NULL,
    imported_by   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verifications (
    id              INTEGER PRIMARY KEY,
    evidence_id     INTEGER NOT NULL REFERENCES evidence(id),
    computed_sha256 TEXT NOT NULL,
    result          TEXT NOT NULL,
    verified_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analysis_results (
    id          INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id),
    analyzer    TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY,
    case_id   INTEGER REFERENCES cases(id),
    timestamp TEXT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    details   TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    row_hash  TEXT NOT NULL
);

-- Evidence rule 6: the audit log is append-only, enforced by the database itself.
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def utc_now() -> str:
    """Return the current time as a UTC ISO-8601 string (the only timestamp format we store)."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def local_display(iso: str | None, tz: tzinfo | None = None) -> str:
    """Format a stored UTC ISO time for people: local time plus its UTC offset.

    `tz` defaults to the computer's local timezone (tests pass a fixed one).
    """
    if not iso:
        return "—"
    local = datetime.fromisoformat(iso).astimezone(tz)
    offset = local.strftime("%z")  # e.g. +0530
    return f"{local:%Y-%m-%d %H:%M:%S} (UTC{offset[:3]}:{offset[3:]})"


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all tables and triggers if missing, then apply any pending migrations.

    Each migration is an `if version < N:` step; PRAGMA user_version records the version reached.
    """
    conn.executescript(SCHEMA)
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version < 2:
        # v2: the original file's timestamps, captured at import while the original is available.
        for column in ("original_created", "original_modified", "original_accessed"):
            conn.execute(f"ALTER TABLE evidence ADD COLUMN {column} TEXT")
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    conn.commit()


def connect(path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open the database (creating its folder and schema if needed) with foreign keys on."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # WAL lets the UI keep reading while a background thread writes.
    conn.execute("PRAGMA journal_mode = WAL")
    init_schema(conn)
    return conn
