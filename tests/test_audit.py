"""Append-only, hash-chained activity log (5.9, forensic rule 6.6)."""

import csv
import shutil
import sqlite3
import threading
import time

import pytest

from forensics_app import config
from forensics_app.core import audit, db
from forensics_app.core.errors import ValidationError

ACTOR = "Investigator A"


def _add(conn, n=3):
    for i in range(n):
        audit.log_action(conn, audit.APP_STARTED, ACTOR, details={"n": i})
    conn.commit()


def test_sixteen_action_names():
    assert len(audit.ACTIONS) == 16


def test_first_row_uses_genesis_and_rows_link(conn):
    _add(conn)
    log = audit.get_log(conn)
    assert log[0].prev_hash == audit.GENESIS_HASH
    assert all(b.prev_hash == a.row_hash for a, b in zip(log, log[1:], strict=False))
    assert audit.verify_chain(conn) == (True, None)


def test_hash_field_order_matches_spec(conn):
    e = audit.log_action(conn, audit.APP_STARTED, ACTOR, details={"k": "v"})
    import hashlib

    text = "|".join([e.prev_hash, e.timestamp, "", ACTOR, audit.APP_STARTED, '{"k": "v"}'])
    assert e.row_hash == hashlib.sha256(text.encode()).hexdigest()


def test_unknown_action_and_empty_actor_rejected(conn):
    with pytest.raises(ValidationError):
        audit.log_action(conn, "NOT_AN_ACTION", ACTOR)
    with pytest.raises(ValidationError):
        audit.log_action(conn, audit.APP_STARTED, "  ")


def test_triggers_block_update_and_delete(conn):
    _add(conn, 1)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET actor = 'x'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_log")


def test_tampered_copy_is_detected(conn, tmp_path):
    """Edit a row in a raw copy of the DB (triggers dropped) and verify_chain finds it."""
    _add(conn, 4)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    copy = tmp_path / "copy.db"
    shutil.copy(config.db_path(), copy)
    raw = sqlite3.connect(copy)
    raw.execute("DROP TRIGGER audit_no_update")
    raw.execute("UPDATE audit_log SET details = '{\"n\": 99}' WHERE id = 3")
    raw.commit()
    raw.row_factory = sqlite3.Row
    assert audit.verify_chain(raw) == (False, 3)
    raw.close()


def test_check_chain_logs_result(conn):
    _add(conn, 2)
    assert audit.check_chain(conn, ACTOR) == (True, None)
    last = audit.get_log(conn)[-1]
    assert last.action == audit.AUDIT_CHAIN_VERIFIED and last.details_dict()["ok"] is True


def test_export_csv(conn, tmp_path):
    _add(conn, 2)
    out = audit.export_log_csv(conn, None, tmp_path / "log.csv", ACTOR)
    with open(out, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0] == audit.CSV_COLUMNS and len(rows) == 3
    assert audit.get_log(conn)[-1].action == audit.LOG_EXPORTED
    assert audit.verify_chain(conn) == (True, None)


def test_concurrent_writers_keep_chain_intact(conn, monkeypatch):
    """Two threads logging at once must not both chain onto the same previous row."""
    real = audit._last_hash

    def slow_last_hash(c):
        value = real(c)
        time.sleep(0.05)  # widen the race window
        return value

    monkeypatch.setattr(audit, "_last_hash", slow_last_hash)

    def worker():
        c = db.connect()
        c.execute("PRAGMA busy_timeout = 5000")
        for _ in range(3):
            audit.log_action(c, audit.APP_STARTED, ACTOR)
            c.commit()
        c.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(audit.get_log(conn)) == 6
    assert audit.verify_chain(conn) == (True, None)
