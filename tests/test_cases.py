"""Tests for core.cases."""

import pytest

from forensics_app.core import cases, db


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    yield c
    c.close()


def _make(conn, number="C-001"):
    return cases.create_case(conn, number, "Laptop seizure", "Inspector A", "  notes  ")


def test_create_and_get(conn):
    case = _make(conn)
    assert case.status == "open"
    assert case.description == "notes"
    assert case.closed_at is None
    assert cases.get_case(conn, case.id) == case


def test_get_missing_returns_none(conn):
    assert cases.get_case(conn, 42) is None


@pytest.mark.parametrize("field", ["case_number", "name", "investigator"])
def test_blank_required_field_rejected(conn, field):
    args = {"case_number": "C-1", "name": "n", "investigator": "i", field: "   "}
    with pytest.raises(ValueError, match="required"):
        cases.create_case(conn, **args)


def test_duplicate_case_number_rejected(conn):
    _make(conn)
    with pytest.raises(ValueError, match="already exists"):
        _make(conn)


def test_list_newest_first_and_filter(conn):
    first = _make(conn, "C-001")
    second = _make(conn, "C-002")
    cases.close_case(conn, first.id)
    assert [c.id for c in cases.list_cases(conn)] == [second.id, first.id]
    assert [c.id for c in cases.list_cases(conn, "open")] == [second.id]
    assert [c.id for c in cases.list_cases(conn, "closed")] == [first.id]


def test_update_changes_only_given_fields(conn):
    case = _make(conn)
    updated = cases.update_case(conn, case.id, name="Phone seizure")
    assert updated.name == "Phone seizure"
    assert updated.investigator == "Inspector A"
    assert cases.get_case(conn, case.id) == updated


def test_update_blank_name_rejected(conn):
    case = _make(conn)
    with pytest.raises(ValueError, match="required"):
        cases.update_case(conn, case.id, name="")


def test_close_sets_closed_at(conn):
    closed = cases.close_case(conn, _make(conn).id)
    assert closed.status == "closed"
    assert closed.closed_at is not None


def test_closed_case_cannot_be_updated_or_closed_again(conn):
    case = cases.close_case(conn, _make(conn).id)
    with pytest.raises(ValueError, match="closed"):
        cases.update_case(conn, case.id, name="x")
    with pytest.raises(ValueError, match="closed"):
        cases.close_case(conn, case.id)


def test_missing_case_raises(conn):
    with pytest.raises(ValueError, match="does not exist"):
        cases.close_case(conn, 42)


def test_case_actions_are_logged(conn):
    from forensics_app.core import audit

    case = _make(conn)
    cases.update_case(conn, case.id, name="Renamed", actor="tester")
    cases.close_case(conn, case.id)
    entries = audit.list_entries(conn, case_id=case.id)
    assert [e.action for e in entries] == [
        audit.CASE_CREATED,
        audit.CASE_UPDATED,
        audit.CASE_CLOSED,
    ]
    assert entries[1].actor == "tester"
    assert audit.verify_chain(conn) == (True, None)
