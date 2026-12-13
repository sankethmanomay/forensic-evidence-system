"""Case management (5.2)."""

from datetime import UTC, datetime

import pytest

from forensics_app.core import audit, cases
from forensics_app.core.errors import (
    CaseClosedError,
    CaseNotFoundError,
    DuplicateCaseError,
    ValidationError,
)

ACTOR = "Investigator A"


def _case(conn, number="CASE-2026-0001"):
    return cases.create_case(conn, number, "Laptop seizure", "Synthetic", ACTOR)


def test_create_case_and_log(conn):
    case = _case(conn)
    assert case.is_open and case.closed_at is None and case.description == "Synthetic"
    entry = audit.get_log(conn, case.id)[0]
    assert entry.action == audit.CASE_CREATED and entry.actor == ACTOR


@pytest.mark.parametrize("field", ["case_number", "name", "investigator"])
def test_required_fields(conn, field):
    args = {"case_number": "C-1", "name": "n", "description": "", "investigator": "i"}
    args[field] = "   "
    with pytest.raises(ValidationError):
        cases.create_case(conn, **args)


def test_duplicate_number_rejected_and_not_logged(conn):
    _case(conn)
    with pytest.raises(DuplicateCaseError):
        _case(conn)
    assert len(audit.get_log(conn)) == 1


def test_suggest_case_number(conn):
    year = datetime.now(UTC).year
    assert cases.suggest_case_number(conn) == f"CASE-{year}-0001"
    _case(conn, f"CASE-{year}-0007")
    _case(conn, "custom-number")
    assert cases.suggest_case_number(conn) == f"CASE-{year}-0008"


def test_list_and_get(conn):
    a, b = _case(conn, "A"), _case(conn, "B")
    cases.close_case(conn, a.id, ACTOR)
    assert [c.case_number for c in cases.list_cases(conn)] == ["B", "A"]
    assert [c.id for c in cases.list_cases(conn, "open")] == [b.id]
    with pytest.raises(CaseNotFoundError):
        cases.get_case(conn, 999)


def test_update_logs_only_changed_fields(conn):
    case = _case(conn)
    updated = cases.update_case(conn, case.id, ACTOR, name="Phone seizure", investigator=ACTOR)
    assert updated.name == "Phone seizure"
    details = audit.get_log(conn, case.id)[-1].details_dict()
    assert details == {"changed": {"name": {"old": "Laptop seizure", "new": "Phone seizure"}}}


def test_update_without_changes_logs_nothing(conn):
    case = _case(conn)
    cases.update_case(conn, case.id, ACTOR, name="Laptop seizure")
    assert len(audit.get_log(conn)) == 1


def test_update_rejects_unknown_fields(conn):
    case = _case(conn)
    with pytest.raises(ValidationError):
        cases.update_case(conn, case.id, ACTOR, status="closed")


def test_closed_case_is_frozen(conn):
    case = _case(conn)
    closed = cases.close_case(conn, case.id, ACTOR)
    assert closed.status == "closed" and closed.closed_at
    assert audit.get_log(conn, case.id)[-1].action == audit.CASE_CLOSED
    with pytest.raises(CaseClosedError):
        cases.update_case(conn, case.id, ACTOR, name="x")
    with pytest.raises(CaseClosedError):
        cases.close_case(conn, case.id, ACTOR)
    assert audit.verify_chain(conn) == (True, None)
