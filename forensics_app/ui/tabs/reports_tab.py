"""Reports tab: generate a PDF report and list the case's past reports with their hashes."""

import sqlite3
from collections.abc import Callable
from pathlib import Path

from PyQt6.QtCore import QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QStyle, QVBoxLayout, QWidget

from forensics_app.core import reports
from forensics_app.core.db import local_display
from forensics_app.core.models import Case, Report
from forensics_app.ui import messages
from forensics_app.ui.tables import fill, new_table
from forensics_app.ui.workers import TaskRunner


class ReportsTab(QWidget):
    """Generate, open and locate reports. Emits `changed` after a report is made."""

    changed = pyqtSignal()
    status = pyqtSignal(str)

    def __init__(self, conn: sqlite3.Connection, runner: TaskRunner, actor: Callable[[], str]):
        super().__init__()
        self.conn, self.runner, self.actor = conn, runner, actor
        self.case: Case | None = None
        self.items: list[Report] = []
        row = QHBoxLayout()
        for attr, label, slot in [
            ("btn_generate", "Generate Report", self.generate),
            ("btn_open", "Open", self.open_selected),
            ("btn_folder", "Show in Folder", self.show_in_folder),
        ]:
            button = QPushButton(label)
            if attr == "btn_generate":
                button.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_FileIcon))
            button.clicked.connect(slot)
            setattr(self, attr, button)
            row.addWidget(button)
        row.addStretch()
        self.table = new_table(["Generated at", "By", "File", "SHA-256"])
        self.table.itemSelectionChanged.connect(self._update_buttons)
        layout = QVBoxLayout(self)
        layout.addLayout(row)
        layout.addWidget(
            QLabel(
                "The report shows each item's latest integrity check. "
                "Use Verify All first for an up-to-date result."
            )
        )
        self.empty = QLabel("No reports yet. Click “Generate Report” to make one.")
        self.empty.setStyleSheet("color: grey")
        layout.addWidget(self.empty)
        layout.addWidget(self.table)
        self.set_case(None)

    def set_case(self, case: Case | None) -> None:
        """Show this case's reports (None clears the tab). Reports are allowed on closed cases."""
        self.case = case
        self.items = reports.list_reports(self.conn, case.id) if case else []
        fill(
            self.table,
            [
                [local_display(r.generated_at), r.generated_by, Path(r.path).name, r.sha256]
                for r in self.items
            ],
        )
        self.empty.setVisible(case is not None and not self.items)
        self.table.setVisible(not self.empty.isVisible())
        self._update_buttons()

    def _selected(self) -> Report | None:
        rows = self.table.selectionModel().selectedRows()
        return self.items[rows[0].row()] if rows else None

    def _update_buttons(self) -> None:
        self.btn_generate.setEnabled(self.case is not None)
        self.btn_open.setEnabled(self._selected() is not None)
        self.btn_folder.setEnabled(self._selected() is not None)

    def generate(self) -> None:
        """Build the PDF in the background; its hash is stored and logged."""
        if self.case:
            self.runner.run(
                "Building the PDF report…",
                reports.generate_report,
                self.case.id,
                self.actor(),
                on_done=self._generated,
            )

    def _generated(self, report: Report) -> None:
        self.changed.emit()
        self.status.emit(f"Report saved: {report.path}")
        if messages.ask(self, "Report ready", f"Report saved as:\n{report.path}\n\nOpen it now?"):
            QDesktopServices.openUrl(QUrl.fromLocalFile(report.path))

    def open_selected(self) -> None:
        """Open the selected PDF in the default viewer."""
        report = self._selected()
        if report:
            QDesktopServices.openUrl(QUrl.fromLocalFile(report.path))

    def show_in_folder(self) -> None:
        """Open the folder that holds the selected PDF."""
        report = self._selected()
        if report:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(report.path).parent)))
