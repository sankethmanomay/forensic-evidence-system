"""Tests for core.audit: hash chain, append-only behaviour, tamper detection."""

import pytest

from forensics_app.core import audit, db


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    yield c
    c.close()


def _add_three(conn):
    for i in range(3):
        audit.log(conn, "TEST", f"entry {i}", actor="tester")
    conn.commit()


def test_empty_log_is_valid(conn):
    assert audit.verify_chain(conn) == (True, None)


def test_entries_are_chained(conn):
    _add_three(conn)
    entries = audit.list_entries(conn)
    assert entries[0].prev_hash == audit.GENESIS_HASH
    assert entries[1].prev_hash == entries[0].row_hash
    assert entries[2].prev_hash == entries[1].row_hash
    assert audit.verify_chain(conn) == (True, None)


def test_default_actor_is_os_user(conn):
    entry = audit.log(conn, "TEST")
    assert entry.actor == audit.current_user()


def test_filter_by_case(conn):
    conn.execute(
        "INSERT INTO cases (case_number, name, investigator, created_at)"
        " VALUES ('C', 'n', 'i', 't')"
    )
    audit.log(conn, "TEST", case_id=1)
    audit.log(conn, "OTHER")
    assert [e.action for e in audit.list_entries(conn, case_id=1)] == ["TEST"]


def _tamper(conn, sql):
    """Simulate someone editing the db file directly: drop the guard triggers first."""
    conn.execute("DROP TRIGGER audit_log_no_update")
    conn.execute("DROP TRIGGER audit_log_no_delete")
    conn.execute(sql)
    conn.commit()


@pytest.mark.parametrize(
    "sql, bad_id",
    [
        ("UPDATE audit_log SET details = 'forged' WHERE id = 2", 2),
        ("UPDATE audit_log SET actor = 'someone else' WHERE id = 2", 2),
        ("DELETE FROM audit_log WHERE id = 2", 3),  # row 3 now links to a missing row
    ],
)
def test_tampering_is_detected(conn, sql, bad_id):
    _add_three(conn)
    _tamper(conn, sql)
    assert audit.verify_chain(conn) == (False, bad_id)


def test_log_takes_write_lock_when_idle(conn):
    """Outside a transaction, log() starts one, so it holds the lock before reading the chain."""
    assert not conn.in_transaction
    audit.log(conn, "TEST")
    assert conn.in_transaction
    conn.commit()


def test_concurrent_writers_keep_chain_intact(tmp_path, monkeypatch):
    """Two threads, each with its own connection (as the UI does), must not fork the chain."""
    import threading
    import time

    real_last_hash = audit._last_hash

    def slow_last_hash(conn):
        # Widen the gap between reading the last hash and inserting, so a race would show.
        value = real_last_hash(conn)
        time.sleep(0.005)
        return value

    monkeypatch.setattr(audit, "_last_hash", slow_last_hash)
    path = tmp_path / "shared.db"
    db.connect(path).close()

    def writer(name):
        c = db.connect(path)
        for i in range(20):
            audit.log(c, "TEST", f"{name} {i}", actor=name)
            c.commit()
        c.close()

    threads = [threading.Thread(target=writer, args=(n,)) for n in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    c = db.connect(path)
    assert len(audit.list_entries(c)) == 40
    assert audit.verify_chain(c) == (True, None)
    c.close()
