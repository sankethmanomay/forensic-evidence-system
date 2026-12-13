"""The full synopsis 5.13 workflow, end to end, on the fixtures (spec section 10)."""

import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path

from forensics_app.core import analyzers, archive, audit, cases, hashing, reports
from forensics_app.core.hashing import sha256_file

ACTOR = "Investigator A"
FILES = [
    "sample.txt",
    "sample.csv",
    "sample.pdf",
    "photo_with_exif.jpg",
    "photo_no_exif.png",
    "fake_image.jpg",
    "traffic.pcap",
    "traffic.pcapng",
]


def test_full_workflow(conn, fixtures_dir):
    # Create case -> import (hash original, copy to vault, hash copy) -> analyse
    case = cases.create_case(conn, cases.suggest_case_number(conn), "Workflow", "E2E", ACTOR)
    items = [analyzers.import_and_analyze(conn, case.id, fixtures_dir / f, ACTOR)[0] for f in FILES]
    # Verify integrity -> report -> close and archive
    assert {v.result for v in hashing.verify_case(conn, case.id, ACTOR)} == {"pass"}
    reports.generate_report(conn, case.id, ACTOR)
    arc = archive.close_and_archive(conn, case.id, ACTOR)

    # Database rows exist
    counts = {
        t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        for t in ("evidence", "verifications", "analysis_results", "reports", "archives")
    }
    assert counts["evidence"] == len(FILES) and counts["reports"] == 2 and counts["archives"] == 1
    # file_meta for all, image_meta for 2 real images (fake_image.jpg is a ZIP), pcap for 2
    assert counts["analysis_results"] == len(FILES) + 2 + 2
    assert counts["verifications"] >= 3 * len(FILES)

    # Every expected action is logged, and the chain verifies
    actions = {e.action for e in audit.get_log(conn, case.id)}
    assert {
        audit.CASE_CREATED,
        audit.HASH_COMPUTED,
        audit.EVIDENCE_IMPORTED,
        audit.ANALYSIS_RUN,
        audit.INTEGRITY_PASS,
        audit.REPORT_GENERATED,
        audit.CASE_CLOSED,
        audit.LOG_EXPORTED,
        audit.CASE_ARCHIVED,
    } <= actions
    assert audit.verify_chain(conn) == (True, None)

    # Reports exist with their stored hashes
    for report in reports.list_reports(conn, case.id):
        assert sha256_file(Path(report.path)) == report.sha256

    # The archive holds the manifest, report, log CSV and every evidence copy, unchanged
    assert archive.verify_archive(Path(arc.path), arc.sha256)
    with zipfile.ZipFile(arc.path) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        assert f"report/{manifest['report']['file']}" in zf.namelist()
        log_rows = list(csv.DictReader(io.TextIOWrapper(zf.open("audit_log.csv"), "utf-8")))
        assert {r["action"] for r in log_rows} >= {audit.CASE_CREATED, audit.REPORT_GENERATED}
        for item, ev in zip(manifest["evidence"], items, strict=True):
            data = zf.read(item["archive_path"])
            assert hashlib.sha256(data).hexdigest() == ev.sha256 == item["sha256"]
