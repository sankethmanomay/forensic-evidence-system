"""Tests for core.db: schema, pragmas, append-only audit log, timestamps."""

import sqlite3
from datetime import datetime, timedelta

import pytest

from forensics_app.core import db

TABLES = {"cases", "evidence", "verifications", "analysis_results", "audit_log"}


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    yield c
    c.close()


def test_all_tables_created(conn):
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert TABLES <= names


def test_foreign_keys_on_and_version_set(conn):
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION


def test_connect_twice_is_safe(tmp_path):
    path = tmp_path / "sub" / "test.db"
    db.connect(path).close()
    db.connect(path).close()
    assert path.exists()


def test_foreign_key_enforced(conn):
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO evidence (case_id, original_name, original_path, vault_path, size,"
            " sha256, imported_at, imported_by) VALUES (999, 'a', 'a', 'a', 1, 'x', 't', 'me')"
        )


def _add_audit_row(conn):
    conn.execute(
        "INSERT INTO audit_log (timestamp, actor, action, prev_hash, row_hash)"
        " VALUES ('t', 'me', 'TEST', '0', '1')"
    )


def test_audit_log_rejects_update(conn):
    _add_audit_row(conn)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET action = 'X'")


def test_audit_log_rejects_delete(conn):
    _add_audit_row(conn)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_log")


def test_utc_now_is_utc_iso():
    ts = datetime.fromisoformat(db.utc_now())
    assert ts.utcoffset() == timedelta(0)
