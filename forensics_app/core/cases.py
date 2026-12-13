"""Create, list, update and close investigation cases (synopsis 5.2).

Cases are never deleted; closing a case freezes it (forensic rule 6.7).
"""

import re
import sqlite3
from datetime import UTC, datetime

from forensics_app.core import audit
from forensics_app.core.db import utc_now
from forensics_app.core.errors import (
    CaseClosedError,
    CaseNotFoundError,
    DuplicateCaseError,
    ValidationError,
)
from forensics_app.core.models import Case

EDITABLE_FIELDS = ("name", "description", "investigator")
REQUIRED_FIELDS = ("name", "investigator")


def _require(value: str | None, label: str) -> str:
    """Strip a text field and raise ValidationError if it is empty."""
    value = (value or "").strip()
    if not value:
        raise ValidationError(f"{label} is required")
    return value


def get_case(conn: sqlite3.Connection, case_id: int) -> Case:
    """The case with this id. Raises CaseNotFoundError if there is none."""
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise CaseNotFoundError(f"Case {case_id} does not exist")
    return Case.from_row(row)


def require_open(conn: sqlite3.Connection, case_id: int) -> Case:
    """The case, if it is still open. Closed cases are frozen (rule 6.7)."""
    case = get_case(conn, case_id)
    if not case.is_open:
        raise CaseClosedError(f"Case {case.case_number} is closed; it can no longer be changed")
    return case


def suggest_case_number(conn: sqlite3.Connection) -> str:
    """The next free number of the form CASE-<year>-<NNNN>, e.g. CASE-2026-0001."""
    year = datetime.now(UTC).year
    prefix = f"CASE-{year}-"
    rows = conn.execute("SELECT case_number FROM cases WHERE case_number LIKE ?", (prefix + "%",))
    used = [int(m.group(1)) for (n,) in rows if (m := re.fullmatch(rf"{prefix}(\d+)", n))]
    return f"{prefix}{max(used, default=0) + 1:04d}"


def create_case(
    conn: sqlite3.Connection,
    case_number: str,
    name: str,
    description: str | None,
    investigator: str,
    actor: str | None = None,
) -> Case:
    """Create an open case and log CASE_CREATED (actor defaults to the investigator)."""
    case_number = _require(case_number, "Case number")
    name, investigator = _require(name, "Case name"), _require(investigator, "Investigator")
    description = (description or "").strip() or None
    try:
        cur = conn.execute(
            "INSERT INTO cases (case_number, name, description, investigator, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (case_number, name, description, investigator, utc_now()),
        )
    except sqlite3.IntegrityError:
        conn.rollback()
        raise DuplicateCaseError(f"Case number {case_number} already exists") from None
    details = {"case_number": case_number, "name": name, "investigator": investigator}
    audit.log_action(conn, audit.CASE_CREATED, actor or investigator, cur.lastrowid, details)
    conn.commit()
    return get_case(conn, cur.lastrowid)


def list_cases(conn: sqlite3.Connection, status: str | None = None) -> list[Case]:
    """All cases newest first, optionally only 'open' or 'closed' ones."""
    if status is None:
        rows = conn.execute("SELECT * FROM cases ORDER BY id DESC")
    else:
        rows = conn.execute("SELECT * FROM cases WHERE status = ? ORDER BY id DESC", (status,))
    return [Case.from_row(r) for r in rows]


def _clean_changes(case: Case, fields: dict) -> dict:
    """Validate requested edits; return {field: (old, new)} for values that really change."""
    unknown = set(fields) - set(EDITABLE_FIELDS)
    if unknown:
        raise ValidationError(f"These fields can't be edited: {', '.join(sorted(unknown))}")
    changes = {}
    for field, value in fields.items():
        new = _require(value, field.title()) if field in REQUIRED_FIELDS else (value or "").strip()
        new = new or None
        if new != getattr(case, field):
            changes[field] = (getattr(case, field), new)
    return changes


def update_case(conn: sqlite3.Connection, case_id: int, actor: str, **fields: str | None) -> Case:
    """Edit name/description/investigator of an open case; logs only the fields that changed."""
    case = require_open(conn, case_id)
    changes = _clean_changes(case, fields)
    if not changes:
        return case
    for field, (_, new) in changes.items():  # field names come from EDITABLE_FIELDS, not users
        conn.execute(f"UPDATE cases SET {field} = ? WHERE id = ?", (new, case_id))
    details = {"changed": {f: {"old": old, "new": new} for f, (old, new) in changes.items()}}
    audit.log_action(conn, audit.CASE_UPDATED, actor, case_id, details)
    conn.commit()
    return get_case(conn, case_id)


def close_case(conn: sqlite3.Connection, case_id: int, actor: str) -> Case:
    """Close (freeze) an open case and log CASE_CLOSED."""
    case = require_open(conn, case_id)
    conn.execute(
        "UPDATE cases SET status = 'closed', closed_at = ? WHERE id = ?", (utc_now(), case_id)
    )
    audit.log_action(conn, audit.CASE_CLOSED, actor, case_id, {"case_number": case.case_number})
    conn.commit()
    return get_case(conn, case_id)
