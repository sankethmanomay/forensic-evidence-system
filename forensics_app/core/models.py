"""Plain dataclasses mirroring database rows."""

import sqlite3
from dataclasses import dataclass


@dataclass
class Case:
    """One investigation case."""

    id: int
    case_number: str
    name: str
    description: str
    investigator: str
    status: str
    created_at: str
    closed_at: str | None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Case":
        """Build a Case from a `cases` table row."""
        return cls(**dict(row))
