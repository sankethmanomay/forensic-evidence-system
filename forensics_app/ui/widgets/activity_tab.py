"""The activity (audit) log of the selected case, plus a whole-log chain check."""

import sqlite3

from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from forensics_app.core import audit
from forensics_app.core.db import local_display
from forensics_app.core.models import Case

COLUMNS = ["Time", "Actor", "Action", "Details"]


class ActivityTab(QWidget):
    def __init__(self, conn: sqlite3.Connection):
        super().__init__()
        self.conn = conn
        self.case: Case | None = None
        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setWordWrap(False)
        self.status = QLabel("Chain not checked yet.")
        verify = QPushButton("Verify chain")
        verify.clicked.connect(self.verify_chain)

        top = QHBoxLayout()
        top.addWidget(verify)
        top.addWidget(self.status, 1)
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.table)

    def set_case(self, case: Case | None) -> None:
        self.case = case
        self.refresh()

    def refresh(self) -> None:
        entries = audit.list_entries(self.conn, self.case.id) if self.case else []
        self.table.setRowCount(len(entries))
        for row, e in enumerate(entries):
            for col, value in enumerate([local_display(e.timestamp), e.actor, e.action, e.details]):
                item = QTableWidgetItem(value)
                item.setToolTip(f"row {e.id}\nprev_hash {e.prev_hash}\nrow_hash {e.row_hash}")
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()
        self.table.scrollToBottom()

    def verify_chain(self) -> bool:
        """Recheck every log row's hash (the whole log, not just this case). Read-only."""
        ok, bad_row = audit.verify_chain(self.conn)
        if ok:
            self.status.setText("Activity log chain: INTACT. Every entry's hash verified.")
            self.status.setStyleSheet("color: #1e8449; font-weight: bold")
        else:
            self.status.setText(f"Activity log chain: BROKEN at row {bad_row}. Tampering detected.")
            self.status.setStyleSheet("color: #c0392b; font-weight: bold")
        return ok
