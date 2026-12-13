"""Secure archive of a completed investigation (synopsis 5.12, spec 8.10).

The archive is one zip: the vault copies, the final report, a manifest of every hash, and the
case's activity log as CSV. Its own SHA-256 is stored and logged, and the zip is made read-only,
so the archive can later be proven unchanged with verify_archive().
"""

import json
import os
import sqlite3
import stat
import tempfile
import zipfile
from dataclasses import asdict
from pathlib import Path

from forensics_app import config
from forensics_app.core import audit, cases, evidence, hashing, reports
from forensics_app.core.db import utc_now
from forensics_app.core.errors import IntegrityError, ValidationError
from forensics_app.core.models import Archive, Case, Report


def get_archive(conn: sqlite3.Connection, case_id: int) -> Archive | None:
    """The case's archive, or None if it hasn't been archived."""
    row = conn.execute(
        "SELECT * FROM archives WHERE case_id = ? ORDER BY id DESC LIMIT 1", (case_id,)
    ).fetchone()
    return Archive.from_row(row) if row else None


def _check_integrity(conn: sqlite3.Connection, case_id: int, actor: str) -> None:
    """Step 1: verify every item and the audit chain. Any failure stops the archive.

    An archive seals the case for good, so it must never seal evidence that fails its check.
    """
    bad = [v for v in hashing.verify_case(conn, case_id, actor) if v.result != "pass"]
    chain_ok, bad_id = audit.check_chain(conn, actor)
    problems = [f"{len(bad)} evidence item(s) failed verification"] if bad else []
    if not chain_ok:
        problems.append(f"the audit log chain is broken at entry {bad_id}")
    if problems:
        raise IntegrityError(
            "Archive stopped: " + " and ".join(problems) + ". The case is still open."
        )


def _manifest(conn: sqlite3.Connection, case: Case, report: Report, created_at: str) -> dict:
    """Step 4: everything needed to check the archive's contents later."""
    items = []
    for ev in evidence.list_evidence(conn, case.id):
        v = hashing.latest_verification(conn, ev.id)
        items.append(
            {
                "id": ev.id,
                "original_name": ev.original_name,
                "sha256": ev.sha256,
                "size_bytes": ev.size_bytes,
                "category": ev.category,
                "archive_path": f"vault/{Path(ev.vault_path).name}",
                "latest_verification": {"result": v.result, "verified_at": v.verified_at},
            }
        )
    ok, bad_id = audit.verify_chain(conn)
    return {
        "app": config.APP_NAME,
        "app_version": config.VERSION,
        "created_at": created_at,
        "case": asdict(case),
        "evidence": items,
        "report": {"file": Path(report.path).name, "sha256": report.sha256},
        "audit_chain": {"ok": ok, "first_bad_id": bad_id},
        "audit_log_csv": "audit_log.csv",
    }


def _zip_path(case: Case) -> Path:
    """archives/<case_number>_archive.zip (never overwrites an existing file)."""
    folder = config.archives_dir()
    folder.mkdir(parents=True, exist_ok=True)
    stem = f"{evidence.safe_name(case.case_number)}_archive"
    path, n = folder / f"{stem}.zip", 2
    while path.exists():
        path, n = folder / f"{stem}_{n}.zip", n + 1
    return path


def _write_zip(conn, case: Case, report: Report, manifest: dict, actor: str) -> Path:
    """Step 5: zip the vault folder, the report, manifest.json and audit_log.csv."""
    path = _zip_path(case)
    with tempfile.TemporaryDirectory() as tmp:
        csv_path = audit.export_log_csv(conn, case.id, Path(tmp) / "audit_log.csv", actor)
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for ev in evidence.list_evidence(conn, case.id):
                zf.write(ev.vault_path, f"vault/{Path(ev.vault_path).name}")
            zf.write(report.path, f"report/{Path(report.path).name}")
            zf.write(csv_path, "audit_log.csv")
            zf.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
    return path


def close_and_archive(conn: sqlite3.Connection, case_id: int, actor: str) -> Archive:
    """Verify, close, report, zip, then hash, store, protect and log the archive (spec 8.10)."""
    case = cases.get_case(conn, case_id)
    if get_archive(conn, case_id):
        raise ValidationError(f"Case {case.case_number} is already archived")
    _check_integrity(conn, case_id, actor)
    if case.is_open:
        case = cases.close_case(conn, case_id, actor)
    report = reports.generate_report(conn, case_id, actor)
    created_at = utc_now()
    path = _write_zip(conn, case, report, _manifest(conn, case, report, created_at), actor)
    digest = hashing.sha256_file(path)
    os.chmod(path, stat.S_IREAD)  # sealed: read-only like the vault copies
    cur = conn.execute(
        "INSERT INTO archives (case_id, path, sha256, created_at) VALUES (?, ?, ?, ?)",
        (case_id, str(path), digest, created_at),
    )
    audit.log_action(
        conn,
        audit.CASE_ARCHIVED,
        actor,
        case_id,
        {"archive_id": cur.lastrowid, "file": path.name, "sha256": digest},
    )
    conn.commit()
    return Archive(cur.lastrowid, case_id, str(path), digest, created_at)


def verify_archive(path: Path, expected_sha256: str) -> bool:
    """Re-hash the archive; True only if it still matches (False if it is missing)."""
    try:
        return hashing.sha256_file(Path(path)) == expected_sha256
    except OSError:
        return False
