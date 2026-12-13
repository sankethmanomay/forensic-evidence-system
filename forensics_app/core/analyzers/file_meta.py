"""File metadata analyzer (synopsis 5.6): name, size, MIME by content vs extension, timestamps."""

import mimetypes
import os
from datetime import UTC, datetime
from pathlib import Path

import filetype

NOT_AVAILABLE = "not available"


def _iso(ts: float | None) -> str | None:
    """A POSIX timestamp as UTC ISO-8601 (None stays None)."""
    return None if ts is None else datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds")


def _created(st: os.stat_result) -> float | None:
    """Creation time: st_birthtime if the OS gives it; on Windows st_ctime is creation time.

    On Linux st_ctime is the metadata-change time, not creation, so it is not used there.
    """
    birth = getattr(st, "st_birthtime", None)
    if birth is None and os.name == "nt":
        birth = st.st_ctime
    return birth


def file_times(path: Path) -> dict:
    """created/modified/accessed in UTC (None if unknown). Reads metadata only, never content."""
    st = Path(path).stat()
    return {
        "created": _iso(_created(st)),
        "modified": _iso(st.st_mtime),
        "accessed": _iso(st.st_atime),
    }


def size_human(size: int) -> str:
    """Bytes in a readable unit, e.g. 1536 -> '1.5 KB'."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{size} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"  # pragma: no cover - loop always returns


def _describe(path: Path) -> dict:
    """The facts about one file; may raise, analyze() catches."""
    kind = filetype.guess(path)  # reads only the first bytes
    detected = kind.mime if kind else None
    by_extension = mimetypes.guess_type(path.name)[0]
    times = {k: v or NOT_AVAILABLE for k, v in file_times(path).items()}
    size = path.stat().st_size
    return {
        "file_name": path.name,
        "extension": path.suffix.lower(),
        "size_bytes": size,
        "size_human": size_human(size),
        "mime_detected": detected,
        "mime_by_extension": by_extension,
        # Only flag when both are known: plain text has no magic bytes to compare.
        "extension_mismatch": bool(detected and by_extension and detected != by_extension),
        **times,
        "is_read_only": not os.access(path, os.W_OK),
    }


def analyze(path: Path, original: dict | None = None) -> dict:
    """Describe a file (the vault copy). `original` holds the original's times from import.

    Never raises: problems are returned as {"ok": False, "error": ...}.
    """
    try:
        result = {"ok": True, **_describe(Path(path))}
    except Exception as exc:  # analyzers must never raise on bad input
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    times = original or {}
    result["original"] = {
        k: times.get(k) or NOT_AVAILABLE for k in ("created", "modified", "accessed")
    }
    return result
