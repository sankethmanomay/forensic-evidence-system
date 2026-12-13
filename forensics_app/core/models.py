"""Plain dataclasses mirroring database rows."""

import json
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


@dataclass
class Evidence:
    """One evidence file, stored as a read-only copy in the vault."""

    id: int
    case_id: int
    original_name: str
    original_path: str
    vault_path: str
    size: int
    mime_type: str | None
    sha256: str
    imported_at: str
    imported_by: str
    original_created: str | None = None
    original_modified: str | None = None
    original_accessed: str | None = None

    def original_times(self) -> dict:
        """The original file's timestamps as captured at import (None = unknown)."""
        return {
            "created": self.original_created,
            "modified": self.original_modified,
            "accessed": self.original_accessed,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Evidence":
        """Build an Evidence from an `evidence` table row."""
        return cls(**dict(row))


@dataclass
class HashRecord:
    """One integrity verification (a `verifications` row)."""

    id: int
    evidence_id: int
    computed_sha256: str
    result: str
    verified_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "HashRecord":
        """Build a HashRecord from a `verifications` table row."""
        return cls(**dict(row))


@dataclass
class LogEntry:
    """One row of the hash-chained audit log."""

    id: int
    case_id: int | None
    timestamp: str
    actor: str
    action: str
    details: str
    prev_hash: str
    row_hash: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "LogEntry":
        """Build a LogEntry from an `audit_log` table row."""
        return cls(**dict(row))


@dataclass
class AnalysisResult:
    """One saved analyzer run (an `analysis_results` row) with its result decoded."""

    id: int
    evidence_id: int
    analyzer: str
    result: dict
    created_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "AnalysisResult":
        """Build an AnalysisResult from an `analysis_results` row, decoding the JSON."""
        data = dict(row)
        data["result"] = json.loads(data.pop("result_json"))
        return cls(**data)
