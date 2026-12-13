"""Shows the latest analysis results of one evidence item: one tab per analyzer."""

import sqlite3

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from forensics_app.core.analysis import TITLES, latest_results, summary_rows
from forensics_app.core.db import local_display

RED = QColor("#c0392b")
PACKET_COLUMNS = ["Time (UTC)", "Source", "Src port", "Destination", "Dst port", "Proto", "Len"]
PACKET_FIELDS = ["time", "src", "sport", "dst", "dport", "proto", "length"]


def _packet_time(packet: dict) -> str:
    """'2023-11-14T22:13:20.000000+00:00' -> '2023-11-14 22:13:20.000000' (column says UTC)."""
    return packet["time"].replace("T", " ")[:26]


def make_table(
    headers: list[str], rows: list[list], red_rows: set[int] = frozenset()
) -> QTableWidget:
    """A read-only table; rows whose index is in red_rows are shown in bold red."""
    table = QTableWidget(len(rows), len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.verticalHeader().setVisible(False)
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            item = QTableWidgetItem("" if value is None else str(value))
            if r in red_rows:
                item.setForeground(RED)
                font = item.font()
                font.setBold(True)
                item.setFont(font)
            table.setItem(r, c, item)
    table.horizontalHeader().setSectionResizeMode(len(headers) - 1, QHeaderView.ResizeMode.Stretch)
    table.resizeColumnsToContents()
    return table


class AnalysisView(QTabWidget):
    """Tabs: File metadata / Image metadata / Network capture, whichever have been run."""

    def __init__(self, conn: sqlite3.Connection):
        super().__init__()
        self.conn = conn
        self.show_evidence(None)

    def _placeholder(self, text: str) -> None:
        label = QLabel(text)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.addTab(label, "Analysis")

    def show_evidence(self, evidence_id: int | None) -> None:
        """Rebuild the tabs for this evidence item (None clears them)."""
        self.clear()
        if evidence_id is None:
            return self._placeholder("Select an evidence item to see its analysis.")
        results = latest_results(self.conn, evidence_id)
        if not results:
            return self._placeholder("No analysis has been run on this item yet.")
        for name, res in results.items():
            self.addTab(self._result_page(name, res), TITLES.get(name, name))

    def _result_page(self, name: str, res) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"Run {local_display(res.created_at)}"))
        rows = summary_rows(name, res.result)  # same rows as the PDF report
        red = {i for i, (_, _, alert) in enumerate(rows) if alert}
        summary = make_table(["Field", "Value"], [[k, v] for k, v, _ in rows], red)
        layout.addWidget(summary, 1)
        packets = res.result.get("rows") if name == "pcap" else None
        if packets:
            note = f"Packets ({len(packets)} of {res.result['packet_count']} stored)"
            layout.addWidget(QLabel(note))
            rows = [[_packet_time(p)] + [p[f] for f in PACKET_FIELDS[1:]] for p in packets]
            layout.addWidget(make_table(PACKET_COLUMNS, rows), 2)
        return page
