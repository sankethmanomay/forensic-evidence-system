"""PDF case reports (ReportLab platypus).

A report re-verifies every evidence item first, so the integrity table reflects the moment the
report was made. After writing, the PDF's own SHA-256 is logged as REPORT_GENERATED, so a copy
handed to someone can later be proven to be the one this app produced.
"""

import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from forensics_app.core import audit
from forensics_app.core.analysis import TITLES, latest_results, summary_rows
from forensics_app.core.cases import get_case
from forensics_app.core.db import local_display, utc_now
from forensics_app.core.evidence import verify_case
from forensics_app.core.hashing import sha256_file
from forensics_app.core.models import Case

DEFAULT_REPORTS = Path(__file__).resolve().parents[2] / "data" / "reports"
REPORT_PACKET_ROWS = 50  # the PDF shows 50 packets; the full 500 stay in the database
PAGE_WIDTH = A4[0] - 30 * mm  # usable width between 15 mm margins

_styles = getSampleStyleSheet()
H1, H2, H3 = _styles["Title"], _styles["Heading2"], _styles["Heading3"]
BODY = _styles["BodyText"]
CELL = ParagraphStyle("cell", parent=BODY, fontSize=8, leading=10)
# Hashes and paths have no spaces; CJK wrapping lets them break anywhere instead of overflowing.
MONO = ParagraphStyle("mono", parent=CELL, fontName="Courier", fontSize=7, wordWrap="CJK")
LABEL = ParagraphStyle("label", parent=BODY, fontName="Helvetica-Bold", spaceBefore=6)
ALERT = ParagraphStyle("alert", parent=BODY, textColor=colors.red, fontName="Helvetica-Bold")


def P(value, style=CELL) -> Paragraph:
    """A Paragraph of plain text. Escaping stops '<' or '&' in user data being read as markup."""
    return Paragraph(escape("—" if value is None else str(value)), style)


def _red(text: str) -> Paragraph:
    """Bold red cell text, for FAIL results and mismatches."""
    return Paragraph(f'<font color="red"><b>{escape(text)}</b></font>', CELL)


def _lines(*parts) -> Paragraph:
    """Several escaped values on separate lines of one cell."""
    return Paragraph("<br/>".join(escape(str(p)) for p in parts), CELL)


def _grid(header: list[str], rows: list[list], widths: list[float]) -> Table:
    """A table with a shaded, repeating header row and a light grid."""
    data = [[P(h, CELL) for h in header]]
    data += [[c if isinstance(c, Paragraph) else P(c) for c in row] for row in rows]
    table = Table(data, colWidths=[w * PAGE_WIDTH for w in widths], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe6ee")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


def _kv(pairs: list[tuple[str, object]]) -> Table:
    """A two-column label/value table."""
    rows = [[P(k), v if isinstance(v, Paragraph) else P(v)] for k, v in pairs]
    table = Table(rows, colWidths=[0.28 * PAGE_WIDTH, 0.72 * PAGE_WIDTH])
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f2f4f7")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


# ---------------------------------------------------------------- report sections


def _header(case: Case, actor: str, generated_at: str) -> list:
    return [
        Paragraph("Digital Forensic Evidence Report", H1),
        _kv(
            [
                ("Case number", case.case_number),
                ("Case name", case.name),
                ("Investigator", case.investigator),
                ("Status", case.status.upper()),
                ("Created", local_display(case.created_at)),
                ("Closed", local_display(case.closed_at)),
                ("Description", case.description or "—"),
                ("Report generated", f"{local_display(generated_at)} by {actor}"),
            ]
        ),
    ]


def _evidence_section(items) -> list:
    out = [Paragraph("1. Evidence items", H2)]
    if not items:
        return out + [P("No evidence has been imported into this case.", BODY)]
    rows = [
        [
            ev.id,
            ev.original_name,
            f"{ev.size:,} B",
            ev.mime_type or "unknown",
            P(ev.sha256, MONO),
            _lines(local_display(ev.imported_at), ev.imported_by),
        ]
        for ev in items
    ]
    header = ["ID", "File name", "Size", "Type", "SHA-256 at import", "Imported"]
    return out + [_grid(header, rows, [0.05, 0.19, 0.1, 0.12, 0.3, 0.24])]


def _integrity_section(items, checks) -> list:
    out = [Paragraph("2. Integrity verification (performed for this report)", H2)]
    if not items:
        return out + [P("Nothing to verify.", BODY)]
    rows = [
        [
            ev.id,
            ev.original_name,
            P(rec.computed_sha256, MONO),
            P("OK") if rec.result == "OK" else _red("FAIL"),
            local_display(rec.verified_at),
        ]
        for ev, rec in zip(items, checks, strict=True)
    ]
    failed = sum(rec.result != "OK" for rec in checks)
    if failed:
        text = f"WARNING: {failed} item(s) failed verification and may have been altered."
        summary = P(text, ALERT)
    else:
        text = f"All {len(items)} item(s) verified OK: vault copies match their import hashes."
        summary = P(text, BODY)
    header = ["ID", "File name", "SHA-256 now", "Result", "Verified at"]
    return out + [_grid(header, rows, [0.05, 0.22, 0.38, 0.1, 0.25]), Spacer(1, 4), summary]


def _packet_table(r: dict) -> list:
    shown = r["rows"][:REPORT_PACKET_ROWS]
    if not shown:
        return []
    fields = ("src", "sport", "dst", "dport", "proto", "length")
    rows = [[p["time"][11:26]] + [p[f] for f in fields] for p in shown]  # time as HH:MM:SS.ffffff
    note = f"First {len(shown)} of {r['packet_count']} packets (times in UTC)."
    header = ["Time", "Source", "Port", "Destination", "Port", "Proto", "Len"]
    return [P(note), _grid(header, rows, [0.17, 0.22, 0.08, 0.22, 0.08, 0.12, 0.11])]


def _analysis_section(conn, items) -> list:
    out = [Paragraph("3. Analysis results", H2)]
    for ev in items:
        out.append(Paragraph(escape(f"Evidence {ev.id}: {ev.original_name}"), H3))
        latest = latest_results(conn, ev.id)
        if not latest:
            out.append(P("No analysis run.", BODY))
        for name, res in latest.items():
            r = res.result
            out.append(P(f"{TITLES.get(name, name)} (run {local_display(res.created_at)})", LABEL))
            rows = summary_rows(name, r)  # the same rows the UI shows
            out.append(
                _kv([(label, _red(value) if alert else value) for label, value, alert in rows])
            )
            if name == "pcap" and r.get("ok"):
                out += _packet_table(r)
            out.append(Spacer(1, 4))
    if not items:
        out.append(P("No evidence to analyse.", BODY))
    return out


def _activity_section(conn, case_id: int) -> list:
    entries = audit.list_entries(conn, case_id)
    ok, bad_row = audit.verify_chain(conn)
    if ok:
        status = P("Activity log chain: INTACT (every entry's hash verified).", BODY)
    else:
        text = f"Activity log chain: BROKEN at row {bad_row}. The log has been tampered with."
        status = P(text, ALERT)
    rows = [[local_display(e.timestamp), e.actor, e.action, e.details] for e in entries]
    header = ["Time", "Actor", "Action", "Details"]
    return [
        Paragraph("4. Activity log", H2),
        status,
        Spacer(1, 4),
        _grid(header, rows, [0.2, 0.1, 0.23, 0.47]),
    ]


# ---------------------------------------------------------------- building the PDF


def _safe_filename(text: str) -> str:
    """Replace characters Windows forbids in file names (e.g. '/' in 'CR/2026/01')."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text)


def _report_path(out_dir: Path, case: Case) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    path = out_dir / f"{_safe_filename(case.case_number)}_{stamp}.pdf"
    n = 2
    while path.exists():  # two reports in the same second must not overwrite each other
        path = path.with_stem(f"{_safe_filename(case.case_number)}_{stamp}_{n}")
        n += 1
    return path


def _footer(case_number: str):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        tagline = "Generated by Digital Forensic Evidence Analysis System"
        canvas.drawString(15 * mm, 10 * mm, tagline)
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Case {case_number} · Page {doc.page}")
        canvas.restoreState()

    return draw


def generate_case_report(
    conn: sqlite3.Connection,
    case_id: int,
    *,
    out_dir: Path = DEFAULT_REPORTS,
    actor: str | None = None,
) -> Path:
    """Re-verify the case's evidence, write the PDF, log its hash, and return its path."""
    case = get_case(conn, case_id)
    if case is None:
        raise ValueError(f"Case {case_id} does not exist")
    actor = actor or audit.current_user()
    verified = verify_case(conn, case_id, actor=actor)
    items = [ev for ev, _ in verified]
    checks = [rec for _, rec in verified]

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = _report_path(out_dir, case)
    generated_at = utc_now()
    story = (
        _header(case, actor, generated_at)
        + _evidence_section(items)
        + _integrity_section(items, checks)
        + _analysis_section(conn, items)
        + _activity_section(conn, case_id)
    )
    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title=f"Forensic report {case.case_number}",
        author=actor,
    )
    footer = _footer(case.case_number)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)

    report_hash = sha256_file(path)
    details = f"{path.name} sha256={report_hash}"
    audit.log(conn, audit.REPORT_GENERATED, details, case_id=case_id, actor=actor)
    conn.commit()
    return path
