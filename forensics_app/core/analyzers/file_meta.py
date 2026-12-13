"""File metadata analyzer: name, size, MIME type (magic bytes vs extension) and timestamps."""

import mimetypes
from datetime import UTC, datetime
from pathlib import Path

import filetype


def _iso(ts: float | None) -> str | None:
    """Convert a POSIX timestamp to a UTC ISO-8601 string."""
    return None if ts is None else datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds")


def file_times(path: Path) -> dict:
    """Return created/modified/accessed times in UTC. Reads metadata only, never the content.

    'created' uses st_birthtime (Windows, macOS). Linux st_ctime is a metadata-change time,
    not a creation time, so there it is reported as None (unknown).
    """
    st = Path(path).stat()
    return {
        "created": _iso(getattr(st, "st_birthtime", None)),
        "modified": _iso(st.st_mtime),
        "accessed": _iso(st.st_atime),
    }


def analyze(path: Path, times: dict | None = None) -> dict:
    """Describe a file. `times` overrides the file's own timestamps (e.g. the original's).

    Never raises: problems are returned as {"ok": False, "error": ...}.
    """
    try:
        path = Path(path)
        kind = filetype.guess(path)  # reads only the first bytes
        mime_magic = kind.mime if kind else None
        mime_extension = mimetypes.guess_type(path.name)[0]
        return {
            "ok": True,
            "name": path.name,
            "extension": path.suffix.lower(),
            "size": path.stat().st_size,
            "mime_magic": mime_magic,
            "mime_extension": mime_extension,
            # Only flag when both are known: plain text has no magic bytes to compare.
            "mime_mismatch": bool(mime_magic and mime_extension and mime_magic != mime_extension),
            "times": times if times is not None else file_times(path),
        }
    except Exception as exc:  # analyzers must never raise on bad input
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
