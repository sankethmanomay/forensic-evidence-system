"""PDF case reports (synopsis 5.10), built with ReportLab platypus.

The report shows each item's latest integrity check (Verify All first for a fresh one; the
archive step does this automatically). Afterwards the PDF's own SHA-256 is stored and logged,
so a copy handed to someone can later be proven to be the one this app produced.
"""

import sqlite3
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from forensics_app import config
from forensics_app.core import analyzers, audit, evidence
from forensics_app.core.analyzers.summary import TITLES, summary_rows
from forensics_app.core.cases import get_case
from forensics_app.core.db import local_display, utc_now
from forensics_app.core.evidence import safe_name
from forensics_app.core.hashing import latest_verification, sha256_file
from forensics_app.core.models import Case, Evidence, Report

PAGE_WIDTH = A4[0] - 30 * mm  # usable width between 15 mm margins
GREEN, RED = "#1a7f37", "#c62828"

_styles = getSampleStyleSheet()
TITLE, H2, H3, BODY = (
    _styles["Title"],
    _styles["Heading2"],
    _styles["Heading3"],
    _styles["BodyText"],
)
CELL = ParagraphStyle("cell", parent=BODY, fontSize=8, leading=10)
# Hashes have no spaces; CJK wrapping lets them break anywhere instead of overflowing the cell.
MONO = ParagraphStyle("mono", parent=CELL, fontName="Courier", fontSize=7, wordWrap="CJK")
LABEL = ParagraphStyle("label", parent=BODY, fontName="Helvetica-Bold", spaceBefore=6)
BIG = ParagraphStyle("big", parent=BODY, fontSize=13, leading=20, alignment=1)


def P(value: object, style: ParagraphStyle = CELL) -> Paragraph:
    """Plain text as a Paragraph. Escaping stops '<' or '&' in user data being read as markup."""
    return Paragraph(escape("—" if value is None else str(value)), style)


def coloured(text: str, colour: str, style: ParagraphStyle = CELL) -> Paragraph:
    """Bold coloured text: green for PASS, red for FAIL/MISSING and warnings."""
    return Paragraph(f'<font color="{colour}"><b>{escape(text)}</b></font>', style)


def _table(rows: list[list], widths: list[float], header: bool = True) -> Table:
    """A grid table; the first row is a shaded header repeated on every page."""
    data = [[c if isinstance(c, Paragraph) else P(c) for c in row] for row in rows]
    table = Table(
        data, colWidths=[w * PAGE_WIDTH for w in widths], repeatRows=int(header), hAlign="LEFT"
    )
    style = [("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    shade = (0, 0), (-1, 0) if header else (0, -1)
    style.append(("BACKGROUND", *shade, colors.HexColor("#e3e8ef")))
    table.setStyle(TableStyle(style))
    return table


def _kv(pairs: list[tuple[str, object]]) -> Table:
    """A two-column label/value table (labels shaded)."""
    return _table([[k, v] for k, v in pairs], [0.28, 0.72], header=False)


# ---------------------------------------------------------------- report sections


def _title_page(case: Case, actor: str, generated_at: str) -> list:
    """Section 1: app name, report title, case number, time, investigator."""
    return [
        Spacer(1, 60 * mm),
        P(config.APP_NAME, BIG),
        Paragraph("Digital Forensic Evidence Report", TITLE),
        Spacer(1, 10 * mm),
        P(f"Case {case.case_number}", BIG),
        P(f"Generated {local_display(generated_at)}", BIG),
        P(f"Investigator: {case.investigator}", BIG),
        P(f"Report prepared by: {actor}", BIG),
        PageBreak(),
    ]


def _case_section(case: Case) -> list:
    """Section 2: case details."""
    return [
        Paragraph("1. Case details", H2),
        _kv(
            [
                ("Case number", case.case_number),
                ("Case name", case.name),
                ("Description", case.description or "—"),
                ("Investigator", case.investigator),
                ("Status", case.status.upper()),
                ("Created", local_display(case.created_at)),
                ("Closed", local_display(case.closed_at)),
            ]
        ),
    ]


def _evidence_section(items: list[Evidence]) -> list:
    """Section 3: evidence summary table."""
    out = [Paragraph("2. Evidence summary", H2)]
    if not items:
        return out + [P("No evidence has been imported into this case.", BODY)]
    rows = [["#", "File name", "Category", "Size", "SHA-256 at import", "Imported at"]]
    rows += [
        [
            n,
            ev.original_name,
            ev.category,
            f"{ev.size_bytes:,} B",
            P(ev.sha256, MONO),
            local_display(ev.imported_at),
        ]
        for n, ev in enumerate(items, 1)
    ]
    return out + [_table(rows, [0.05, 0.2, 0.11, 0.11, 0.3, 0.23])]


def _integrity_cell(result: str | None) -> Paragraph:
    """PASS in green, FAIL/MISSING in red, 'not verified' plain."""
    if result is None:
        return P("not verified")
    return coloured(result.upper(), GREEN if result == "pass" else RED)


def _integrity_section(conn: sqlite3.Connection, items: list[Evidence]) -> list:
    """Section 4: the latest verification of every item."""
    out = [Paragraph("3. Integrity verification", H2)]
    if not items:
        return out + [P("Nothing to verify.", BODY)]
    checks = [latest_verification(conn, ev.id) for ev in items]
    rows = [["#", "File name", "Latest result", "SHA-256 computed", "Verified at / by"]]
    for n, (ev, v) in enumerate(zip(items, checks, strict=True), 1):
        when = f"{local_display(v.verified_at)} by {v.verified_by}" if v else "—"
        rows.append(
            [
                n,
                ev.original_name,
                _integrity_cell(v and v.result),
                P(v and v.computed_sha256, MONO),
                when,
            ]
        )
    bad = sum(1 for v in checks if v and v.result != "pass")
    note = (
        coloured(f"WARNING: {bad} item(s) failed their latest check.", RED, BODY)
        if bad
        else P("Every verified item matched its import hash.", BODY)
    )
    return out + [_table(rows, [0.05, 0.22, 0.12, 0.33, 0.28]), Spacer(1, 4), note]


def _pcap_tables(r: dict) -> list:
    """Protocol counts and top talkers/ports as tables (no raw packet list)."""
    protocols = [["Protocol", "Packets"]] + [[k, v] for k, v in r["protocol_counts"].items() if v]
    tops = [["Top source IPs", "Top destination IPs", "Top destination ports"]]
    columns = [r["top_src_ips"], r["top_dst_ips"], r["top_dst_ports"]]
    for i in range(max(map(len, columns), default=0)):
        tops.append([f"{c[i][0]} ({c[i][1]})" if i < len(c) else "" for c in columns])
    return [
        Spacer(1, 4),
        _table(protocols, [0.3, 0.15]),
        Spacer(1, 4),
        _table(tops, [0.36, 0.36, 0.28]),
    ]


def _analysis_section(conn: sqlite3.Connection, items: list[Evidence]) -> list:
    """Section 5: the latest result of every analyzer, per item."""
    out = [Paragraph("4. Analysis results", H2)]
    for n, ev in enumerate(items, 1):
        out.append(Paragraph(escape(f"#{n} {ev.original_name}"), H3))
        latest = analyzers.latest_results(conn, ev.id)
        if not latest:
            out.append(P("Not analysed.", BODY))
        for name, saved in latest.items():
            out.append(P(f"{TITLES[name]} (run {local_display(saved.created_at)})", LABEL))
            rows = summary_rows(name, saved.result)  # the same rows the UI shows
            out.append(_kv([(k, coloured(v, RED) if alert else v) for k, v, alert in rows]))
            if name == "pcap" and saved.result.get("ok"):
                out += _pcap_tables(saved.result)
    return out if items else out + [P("No evidence to analyse.", BODY)]


def _activity_section(conn: sqlite3.Connection, case_id: int) -> list:
    """Section 6: the case's log entries and the whole-chain check."""
    ok, bad_id = audit.verify_chain(conn)
    status = (
        coloured("Audit log integrity: VERIFIED", GREEN, BODY)
        if ok
        else coloured(f"Audit log integrity: BROKEN at entry {bad_id}", RED, BODY)
    )
    rows = [["Time", "Actor", "Action", "Details"]]
    rows += [
        [local_display(e.timestamp), e.actor, e.action, e.details_text()]
        for e in audit.get_log(conn, case_id)
    ]
    return [
        Paragraph("5. Activity log", H2),
        status,
        Spacer(1, 4),
        _table(rows, [0.2, 0.13, 0.2, 0.47]),
    ]


# ---------------------------------------------------------------- building the PDF


def _numbered_canvas(footer: str) -> type[Canvas]:
    """A canvas that writes 'Page X of Y' once the total page count is known (section 7)."""

    class NumberedCanvas(Canvas):
        def __init__(self, *args: object, **kwargs: object):
            super().__init__(*args, **kwargs)
            self._pages: list[dict] = []

        def showPage(self) -> None:  # noqa: N802 - ReportLab's name
            self._pages.append(dict(self.__dict__))  # hold the page until we know the total
            self._startPage()

        def save(self) -> None:
            for state in self._pages:
                self.__dict__.update(state)
                self.setFont("Helvetica", 7)
                self.setFillColor(colors.grey)
                self.drawString(15 * mm, 10 * mm, footer)
                text = f"Page {self._pageNumber} of {len(self._pages)}"
                self.drawRightString(A4[0] - 15 * mm, 10 * mm, text)
                super().showPage()
            super().save()

    return NumberedCanvas


def _report_path(out_dir: Path, case: Case) -> Path:
    """<case>_report_<YYYYMMDD_HHMMSS>.pdf, with _2, _3 ... if made in the same second."""
    stem = f"{safe_name(case.case_number)}_report_{datetime.now():%Y%m%d_%H%M%S}"
    path, n = out_dir / f"{stem}.pdf", 2
    while path.exists():
        path, n = out_dir / f"{stem}_{n}.pdf", n + 1
    return path


def _build_pdf(conn: sqlite3.Connection, case: Case, actor: str, path: Path, at: str) -> None:
    """Write all sections to the PDF file."""
    items = evidence.list_evidence(conn, case.id)
    story = (
        _title_page(case, actor, at)
        + _case_section(case)
        + _evidence_section(items)
        + _integrity_section(conn, items)
        + _analysis_section(conn, items)
        + _activity_section(conn, case.id)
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
    footer = f"{config.APP_NAME} · Case {case.case_number} · Generated {local_display(at)}"
    doc.build(story, canvasmaker=_numbered_canvas(footer))


def generate_report(
    conn: sqlite3.Connection, case_id: int, actor: str, out_dir: Path | None = None
) -> Report:
    """Write the case's PDF report, then store and log its SHA-256. Allowed on closed cases."""
    case = get_case(conn, case_id)
    out_dir = Path(out_dir or config.reports_dir() / safe_name(case.case_number))
    out_dir.mkdir(parents=True, exist_ok=True)
    path, generated_at = _report_path(out_dir, case), utc_now()
    _build_pdf(conn, case, actor, path, generated_at)
    digest = sha256_file(path)
    cur = conn.execute(
        "INSERT INTO reports (case_id, path, sha256, generated_at, generated_by)"
        " VALUES (?, ?, ?, ?, ?)",
        (case_id, str(path), digest, generated_at, actor),
    )
    details = {"report_id": cur.lastrowid, "file": path.name, "sha256": digest}
    audit.log_action(conn, audit.REPORT_GENERATED, actor, case_id, details)
    conn.commit()
    return Report(cur.lastrowid, case_id, str(path), digest, generated_at, actor)


def list_reports(conn: sqlite3.Connection, case_id: int) -> list[Report]:
    """A case's reports, newest first."""
    rows = conn.execute("SELECT * FROM reports WHERE case_id = ? ORDER BY id DESC", (case_id,))
    return [Report.from_row(r) for r in rows]
