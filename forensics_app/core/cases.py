"""Create, list, update and close cases.

Cases are never deleted: closing a case keeps its evidence and history intact.
"""

import sqlite3

from forensics_app.core import audit
from forensics_app.core.db import utc_now
from forensics_app.core.models import Case


def _require(value: str, field: str) -> str:
    """Strip a text field and raise ValueError if it is empty."""
    value = (value or "").strip()
    if not value:
        raise ValueError(f"{field} is required")
    return value


def get_case(conn: sqlite3.Connection, case_id: int) -> Case | None:
    """Return the case with this id, or None if it does not exist."""
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return Case.from_row(row) if row else None


def _get_open_case(conn: sqlite3.Connection, case_id: int) -> Case:
    """Return the case, raising ValueError if it is missing or closed."""
    case = get_case(conn, case_id)
    if case is None:
        raise ValueError(f"Case {case_id} does not exist")
    if case.status == "closed":
        raise ValueError(f"Case {case.case_number} is closed")
    return case


def create_case(
    conn: sqlite3.Connection,
    case_number: str,
    name: str,
    investigator: str,
    description: str = "",
    *,
    actor: str | None = None,
) -> Case:
    """Create a new open case and return it."""
    case_number = _require(case_number, "Case number")
    name = _require(name, "Case name")
    investigator = _require(investigator, "Investigator")
    try:
        cur = conn.execute(
            "INSERT INTO cases (case_number, name, description, investigator, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (case_number, name, (description or "").strip(), investigator, utc_now()),
        )
    except sqlite3.IntegrityError:
        raise ValueError(f"Case number {case_number} already exists") from None
    audit.log(
        conn, audit.CASE_CREATED, f"{case_number}: {name}", case_id=cur.lastrowid, actor=actor
    )
    conn.commit()
    return get_case(conn, cur.lastrowid)


def list_cases(conn: sqlite3.Connection, status: str | None = None) -> list[Case]:
    """Return all cases, newest first, optionally only those with the given status."""
    if status is None:
        rows = conn.execute("SELECT * FROM cases ORDER BY id DESC")
    else:
        rows = conn.execute("SELECT * FROM cases WHERE status = ? ORDER BY id DESC", (status,))
    return [Case.from_row(r) for r in rows]


def update_case(
    conn: sqlite3.Connection,
    case_id: int,
    *,
    name: str | None = None,
    description: str | None = None,
    investigator: str | None = None,
    actor: str | None = None,
) -> Case:
    """Change the given fields of an open case and return the updated case."""
    case = _get_open_case(conn, case_id)
    if name is not None:
        case.name = _require(name, "Case name")
    if investigator is not None:
        case.investigator = _require(investigator, "Investigator")
    if description is not None:
        case.description = description.strip()
    conn.execute(
        "UPDATE cases SET name = ?, description = ?, investigator = ? WHERE id = ?",
        (case.name, case.description, case.investigator, case_id),
    )
    details = f"{case.case_number}: name={case.name!r}, investigator={case.investigator!r}"
    audit.log(conn, audit.CASE_UPDATED, details, case_id=case_id, actor=actor)
    conn.commit()
    return case


def close_case(conn: sqlite3.Connection, case_id: int, *, actor: str | None = None) -> Case:
    """Mark an open case as closed and record when."""
    case = _get_open_case(conn, case_id)
    conn.execute(
        "UPDATE cases SET status = 'closed', closed_at = ? WHERE id = ?", (utc_now(), case_id)
    )
    audit.log(conn, audit.CASE_CLOSED, case.case_number, case_id=case_id, actor=actor)
    conn.commit()
    return get_case(conn, case_id)
