"""Schema, pragmas, triggers and the old-database backup (5.11)."""

import sqlite3

import pytest

from forensics_app import config
from forensics_app.core import db

TABLES = {"schema_version", "cases", "evidence", "verifications", "analysis_results", "reports",
          "archives", "audit_log"}  # fmt: skip


def test_creates_all_tables(conn):
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert TABLES <= names


def test_pragmas_and_schema_version(conn):
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("SELECT version FROM schema_version").fetchall()[0][0] == db.SCHEMA_VERSION


def test_reconnect_keeps_one_version_row(conn):
    db.connect(config.db_path()).close()
    assert conn.execute("SELECT COUNT(*) FROM schema_version").fetchone()[0] == 1


def test_foreign_keys_enforced(conn):
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO reports (case_id, path, sha256, generated_at, generated_by)"
            " VALUES (999, 'x', 'y', 'z', 'w')"
        )


def test_check_constraints(conn):
    conn.execute("INSERT INTO cases (case_number, name, investigator, created_at)"
                 " VALUES ('C1', 'n', 'i', 't')")  # fmt: skip
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE cases SET status = 'deleted'")


def test_old_format_database_is_backed_up(data_dir):
    data_dir.mkdir(parents=True)
    old = sqlite3.connect(config.db_path())
    old.execute("CREATE TABLE cases (id INTEGER PRIMARY KEY, title TEXT)")
    old.execute("INSERT INTO cases (title) VALUES ('old case')")
    old.commit()
    old.close()
    conn = db.connect()
    assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0
    conn.close()
    backup = sqlite3.connect(data_dir / db.OLD_SCHEMA_BACKUP)
    assert backup.execute("SELECT title FROM cases").fetchone()[0] == "old case"
    backup.close()


def test_current_database_is_not_backed_up(conn, data_dir):
    db.connect().close()
    assert not (data_dir / db.OLD_SCHEMA_BACKUP).exists()


def test_local_display():
    from datetime import timedelta, timezone

    ist = timezone(timedelta(hours=5, minutes=30))
    assert db.local_display("2026-01-01T00:00:00+00:00", ist) == "2026-01-01 05:30:00 (UTC+05:30)"
    assert db.local_display(None) == "—"
