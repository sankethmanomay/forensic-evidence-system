"""Analysis tab: pick an evidence item, run analysis, see File / Image / Network results."""

import sqlite3
from collections.abc import Callable

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QPixmap
from PyQt6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from forensics_app.core import analyzers, evidence
from forensics_app.core.analyzers.summary import INTEGRITY_TEXT, summary_rows
from forensics_app.core.db import local_display
from forensics_app.core.models import AnalysisResult, Case
from forensics_app.ui import messages
from forensics_app.ui.tables import RED, badge, fill, key_value, new_table
from forensics_app.ui.workers import TaskRunner

PACKET_COLUMNS = [
    "No",
    "Time (UTC)",
    "Source",
    "Destination",
    "Protocol",
    "Src port",
    "Dst port",
    "Length",
]
PACKET_FIELDS = ["no", "time", "src", "dst", "protocol", "sport", "dport", "length"]


def _message(text: str) -> QLabel:
    """A centred grey placeholder."""
    label = QLabel(text)
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    label.setStyleSheet("color: grey")
    return label


def _card(title: str, value: object) -> QFrame:
    """A small summary card: big value, small title."""
    frame = QFrame()
    frame.setFrameShape(QFrame.Shape.StyledPanel)
    layout = QVBoxLayout(frame)
    big = QLabel(f"<span style='font-size:16pt'><b>{value}</b></span>")
    for label in (big, QLabel(title)):
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(label)
    return frame


class AnalysisTab(QWidget):
    """Shows the latest saved results of the chosen item. Emits `changed` after a run."""

    changed = pyqtSignal()

    def __init__(self, conn: sqlite3.Connection, runner: TaskRunner, actor: Callable[[], str]):
        super().__init__()
        self.conn, self.runner, self.actor = conn, runner, actor
        self.case: Case | None = None
        self.picker = QComboBox()
        self.picker.currentIndexChanged.connect(lambda _: self.show_results())
        self.btn_run = QPushButton("Run Analysis")
        self.btn_run.clicked.connect(self.run_analysis)
        self.flag = QLabel()
        top = QHBoxLayout()
        for widget in (QLabel("Evidence:"), self.picker, self.btn_run, self.flag):
            top.addWidget(widget)
        top.addStretch()
        self.sub_tabs = QTabWidget()
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.sub_tabs, 1)
        self.set_case(None)

    def set_case(self, case: Case | None) -> None:
        """Fill the evidence picker for this case, keeping the chosen item if it is still there."""
        keep = self.picker.currentData()
        self.case = case
        self.picker.blockSignals(True)
        self.picker.clear()
        for n, ev in enumerate(evidence.list_evidence(self.conn, case.id) if case else [], 1):
            self.picker.addItem(f"#{n} {ev.original_name}", ev.id)
        if keep is not None and self.picker.findData(keep) >= 0:
            self.picker.setCurrentIndex(self.picker.findData(keep))
        self.picker.blockSignals(False)
        self.show_results()

    def show_results(self) -> None:
        """Rebuild the three sub-tabs from the latest saved results."""
        evidence_id = self.picker.currentData()
        self.btn_run.setEnabled(bool(evidence_id and self.case and self.case.is_open))
        latest = analyzers.latest_results(self.conn, evidence_id) if evidence_id else {}
        self._show_flag(latest)
        self.sub_tabs.clear()
        if not latest:
            text = "Select an evidence item." if evidence_id is None else "Not analysed yet."
            self.sub_tabs.addTab(_message(text), "Analysis")
            return
        self.sub_tabs.addTab(self._result_page("file_meta", latest), "File Metadata")
        self.sub_tabs.addTab(self._image_page(latest.get("image_meta"), evidence_id), "Image")
        self.sub_tabs.addTab(self._network_page(latest.get("pcap")), "Network")
        self.sub_tabs.setTabEnabled(1, "image_meta" in latest)
        self.sub_tabs.setTabEnabled(2, "pcap" in latest)

    def _show_flag(self, latest: dict[str, AnalysisResult]) -> None:
        """Red flag when the integrity check before the last run did not pass (spec 8.7)."""
        integrity = next((r.result.get("integrity") for r in latest.values()), None)
        bad = integrity not in (None, "pass")
        self.flag.setText(INTEGRITY_TEXT[integrity] if bad else "")
        self.flag.setStyleSheet(badge(RED) if bad else "")

    def _result_page(self, name: str, latest: dict[str, AnalysisResult]) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"Run {local_display(latest[name].created_at)}"))
        layout.addWidget(key_value(summary_rows(name, latest[name].result)), 1)
        return page

    def _image_page(self, saved: AnalysisResult | None, evidence_id: int) -> QWidget:
        if saved is None:
            return _message("Not an image.")
        page = QWidget()
        layout = QHBoxLayout(page)
        thumb = QLabel("No preview")
        pixmap = QPixmap(evidence.get_evidence(self.conn, evidence_id).vault_path)  # vault copy
        if not pixmap.isNull():
            thumb.setPixmap(pixmap.scaled(260, 260, Qt.AspectRatioMode.KeepAspectRatio))
        thumb.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)
        gps = saved.result.get("gps")
        side = QVBoxLayout()
        side.addWidget(thumb)
        side.addWidget(QLabel(f"<b>GPS:</b> {gps['lat']}, {gps['lon']}" if gps else "No GPS data"))
        side.addStretch()
        layout.addLayout(side)
        layout.addWidget(key_value(summary_rows("image_meta", saved.result)), 1)
        return page

    def _network_page(self, saved: AnalysisResult | None) -> QWidget:
        if saved is None:
            return _message("Not a network capture.")
        r = saved.result
        if not r.get("ok"):
            return key_value(summary_rows("pcap", r))
        page = QWidget()
        layout = QVBoxLayout(page)
        cards = QHBoxLayout()
        for title, value in [
            ("Packets", r["packet_count"]),
            ("Duration", f"{r['duration_s']:g} s"),
            ("Bytes", f"{r['total_bytes']:,}"),
            ("DNS names", len(r["dns_queries"])),
        ]:
            cards.addWidget(_card(title, value))
        layout.addLayout(cards)
        splitter = QSplitter(Qt.Orientation.Vertical)  # drag to give tables or packets more room
        splitter.addWidget(self._top_tables(r))
        splitter.addWidget(self._packet_panel(r))
        splitter.setSizes([230, 420])
        layout.addWidget(splitter, 1)
        return page

    def _top_tables(self, r: dict) -> QWidget:
        box = QWidget()
        grid = QGridLayout(box)
        grid.setContentsMargins(0, 0, 0, 0)
        tables = [
            ("Protocol", list(r["protocol_counts"].items())),
            ("Source IP", r["top_src_ips"]),
            ("Destination IP", r["top_dst_ips"]),
            ("Conversation", r["top_conversations"]),
            ("Dst port", r["top_dst_ports"]),
        ]
        for col, (title, pairs) in enumerate(tables):
            table = new_table([title, "Packets"])
            fill(table, [list(p) for p in pairs if p[1]])
            grid.addWidget(table, 0, col)
            grid.setColumnStretch(col, 2 if title == "Conversation" else 1)
        return box

    def _packet_panel(self, r: dict) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        self.packet_filter = QLineEdit()
        self.packet_filter.setPlaceholderText("Filter packets (IP, protocol, port…)")
        self.packets = new_table(PACKET_COLUMNS)
        rows = [
            [p[f].replace("T", " ")[:26] if f == "time" else p[f] for f in PACKET_FIELDS]
            for p in r["packets"]
        ]
        fill(self.packets, rows)
        self.packet_filter.textChanged.connect(self.filter_packets)
        shown = f"{len(rows)} of {r['packet_count']} packets"
        dns = ", ".join(r["dns_queries"]) or "none"
        layout.addWidget(QLabel(f"<b>Packets</b> ({shown}). DNS names: {dns}"))
        layout.addWidget(self.packet_filter)
        layout.addWidget(self.packets)
        return panel

    def filter_packets(self, text: str) -> None:
        """Hide packet rows that don't contain the text in any column."""
        needle = text.strip().lower()
        for row in range(self.packets.rowCount()):
            cells = (self.packets.item(row, c).text().lower() for c in range(len(PACKET_COLUMNS)))
            self.packets.setRowHidden(row, bool(needle) and not any(needle in c for c in cells))

    def run_analysis(self) -> None:
        """Verify, then analyse the chosen item's vault copy in the background."""
        evidence_id = self.picker.currentData()
        if evidence_id and self.case and self.case.is_open:
            self.runner.run(
                "Verifying and analysing…",
                analyzers.run_analysis,
                evidence_id,
                self.actor(),
                on_done=self._analysed,
            )

    def _analysed(self, results: dict) -> None:
        self.changed.emit()
        integrity = next(iter(results.values()))["integrity"]
        if integrity != "pass":
            messages.alarm(
                self,
                "INTEGRITY CHECK FAILED",
                INTEGRITY_TEXT[integrity] + ".\n\nThe analysis ran, but its results are flagged.",
            )
