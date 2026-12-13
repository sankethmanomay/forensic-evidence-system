"""One dataclass per database table (CLAUDE.md section 7)."""

import json
import sqlite3
from dataclasses import dataclass, fields
from typing import Self


class _FromRow:
    """Mixin: build a dataclass from a sqlite3.Row with the same column names."""

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Self:
        """Create an instance from a database row."""
        names = {f.name for f in fields(cls)}
        return cls(**{k: row[k] for k in row.keys() if k in names})


@dataclass
class Case(_FromRow):
    """An investigation case (5.2)."""

    id: int
    case_number: str
    name: str
    description: str | None
    investigator: str
    status: str
    created_at: str
    closed_at: str | None

    @property
    def is_open(self) -> bool:
        """Closed cases are frozen (forensic rule 6.7)."""
        return self.status == "open"


@dataclass
class Evidence(_FromRow):
    """One evidence file: where it came from and its protected vault copy (5.3)."""

    id: int
    case_id: int
    original_name: str
    original_path: str
    vault_path: str
    size_bytes: int
    mime_type: str | None
    category: str
    sha256: str
    imported_at: str
    imported_by: str
    notes: str | None = None
    original_created: str | None = None
    original_modified: str | None = None
    original_accessed: str | None = None

    def original_times(self) -> dict:
        """The original file's timestamps, read at import before hashing (CLAUDE.md 16.1)."""
        return {
            "created": self.original_created,
            "modified": self.original_modified,
            "accessed": self.original_accessed,
        }


@dataclass
class Verification(_FromRow):
    """One integrity check of an evidence item: pass, fail or missing (5.5)."""

    id: int
    evidence_id: int
    computed_sha256: str | None
    result: str
    verified_at: str
    verified_by: str


@dataclass
class AnalysisResult:
    """One saved analyzer run, with its JSON result decoded."""

    id: int
    evidence_id: int
    analyzer: str
    result: dict
    created_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "AnalysisResult":
        """Create an instance from an analysis_results row, decoding result_json."""
        result = json.loads(row["result_json"])
        return cls(row["id"], row["evidence_id"], row["analyzer"], result, row["created_at"])


@dataclass
class Report(_FromRow):
    """A generated PDF report and its SHA-256 (5.10)."""

    id: int
    case_id: int
    path: str
    sha256: str
    generated_at: str
    generated_by: str


@dataclass
class Archive(_FromRow):
    """A sealed zip archive of a closed case and its SHA-256 (5.12)."""

    id: int
    case_id: int
    path: str
    sha256: str
    created_at: str


@dataclass
class LogEntry(_FromRow):
    """One row of the hash-chained activity log (5.9)."""

    id: int
    case_id: int | None
    timestamp: str
    actor: str
    action: str
    details: str | None
    prev_hash: str
    row_hash: str

    def details_dict(self) -> dict:
        """The details JSON decoded ({} if there are none)."""
        return json.loads(self.details) if self.details else {}

    def details_text(self) -> str:
        """The details for people: 'key: value; key: value'."""
        return "; ".join(f"{k}: {v}" for k, v in self.details_dict().items())
