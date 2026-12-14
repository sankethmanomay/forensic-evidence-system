"""Activity Log tab: the case's log entries, a filter by action, CSV export and the chain check."""

import sqlite3
from collections.abc import Callable
from pathlib import Path

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from forensics_app.core import audit
from forensics_app.core.db import local_display
from forensics_app.core.models import Case
from forensics_app.ui import messages
from forensics_app.ui.tables import fill, new_table
from forensics_app.ui.workers import TaskRunner

ALL = "All actions"


class ActivityTab(QWidget):
    """Read the log; export and chain checks run in the background. Emits `changed` after."""

    changed = pyqtSignal()
    status = pyqtSignal(str)

    def __init__(self, conn: sqlite3.Connection, runner: TaskRunner, actor: Callable[[], str]):
        super().__init__()
        self.conn, self.runner, self.actor = conn, runner, actor
        self.case: Case | None = None
        self.action_filter = QComboBox()
        self.action_filter.addItems([ALL, *sorted(audit.ACTIONS)])
        self.action_filter.currentTextChanged.connect(lambda _: self.refresh())
        self.btn_export = QPushButton("Export CSV…")
        self.btn_export.clicked.connect(lambda: self.export_csv())
        self.btn_verify = QPushButton("Verify Chain")
        self.btn_verify.clicked.connect(self.verify_chain)
        self.chain = QLabel("Chain not checked yet.")
        top = QHBoxLayout()
        for widget in (QLabel("Show:"), self.action_filter, self.btn_export, self.btn_verify):
            top.addWidget(widget)
        top.addWidget(self.chain, 1)
        self.table = new_table(["Time", "Actor", "Action", "Details"])
        self.table.setWordWrap(False)
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.table)
        self.set_case(None)

    def set_case(self, case: Case | None) -> None:
        """Show this case's log (None clears the tab)."""
        self.case = case
        self.btn_export.setEnabled(case is not None)
        self.refresh()

    def refresh(self) -> None:
        """Reload the entries, applying the action filter."""
        wanted = self.action_filter.currentText()
        entries = audit.get_log(self.conn, self.case.id) if self.case else []
        entries = [e for e in entries if wanted in (ALL, e.action)]
        fill(
            self.table,
            [[local_display(e.timestamp), e.actor, e.action, e.details_text()] for e in entries],
        )
        for row, e in enumerate(entries):
            tip = f"Entry {e.id}\nprev_hash {e.prev_hash}\nrow_hash {e.row_hash}"
            for col in range(4):
                self.table.item(row, col).setToolTip(tip)
        self.table.scrollToBottom()

    def export_csv(self, path: str | None = None) -> None:
        """Save the case's log as CSV (logged as LOG_EXPORTED)."""
        if not self.case:
            return
        if path is None:
            default = f"{self.case.case_number}_audit_log.csv"
            path, _ = QFileDialog.getSaveFileName(
                self, "Export activity log", default, "CSV (*.csv)"
            )
        if path:
            self.runner.run(
                "Exporting activity log…",
                audit.export_log_csv,
                self.case.id,
                Path(path),
                self.actor(),
                on_done=self._exported,
            )

    def _exported(self, path: Path) -> None:
        self.changed.emit()
        self.status.emit(f"Activity log exported to {path}")

    def verify_chain(self) -> None:
        """Recheck every entry's hash (the whole log, all cases); logs AUDIT_CHAIN_VERIFIED."""
        self.runner.run(
            "Verifying the audit chain…",
            audit.check_chain,
            self.actor(),
            on_done=self._chain_checked,
        )

    def _chain_checked(self, result: tuple[bool, int | None]) -> None:
        ok, bad_id = result
        if ok:
            self.chain.setText("Audit log integrity: VERIFIED. Every entry's hash matches.")
            self.chain.setStyleSheet("color: #1a7f37; font-weight: bold")
        else:
            self.chain.setText(
                f"Audit log integrity: BROKEN at entry {bad_id}. Tampering detected."
            )
            self.chain.setStyleSheet("color: #c62828; font-weight: bold")
            messages.alarm(
                self, "AUDIT LOG TAMPERED", f"The activity log chain breaks at entry {bad_id}."
            )
        self.changed.emit()
