"""Custom exceptions raised by core/. The UI shows their message to the user.

Analyzers never raise; they return {"ok": False, "error": ...} instead.
"""


class ForensicsError(Exception):
    """Base class: any expected, user-explainable problem in core/."""


class ValidationError(ForensicsError):
    """A required field is empty or a value is not allowed."""


class DuplicateCaseError(ForensicsError):
    """A case with this case number already exists."""


class CaseNotFoundError(ForensicsError):
    """No case has the given id."""


class CaseClosedError(ForensicsError):
    """The case is closed (frozen): no new evidence, analysis or edits."""


class EvidenceNotFoundError(ForensicsError):
    """No evidence item has the given id."""


class ImportFailedError(ForensicsError):
    """The vault copy could not be made or its hash did not match the original."""


class DuplicateEvidenceError(ForensicsError):
    """A file with the same SHA-256 is already in this case (rule 6.8)."""

    def __init__(self, message: str, existing_id: int):
        super().__init__(message)
        self.existing_id = existing_id


class IntegrityError(ForensicsError):
    """Evidence or the audit log failed an integrity check."""
