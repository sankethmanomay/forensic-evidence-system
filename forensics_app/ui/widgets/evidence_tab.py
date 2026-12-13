"""Evidence table for the selected case, its actions, and the analysis of the selected item."""

import sqlite3
from pathlib import Path

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QGuiApplication
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from forensics_app.core import analysis, evidence
from forensics_app.core.db import local_display
from forensics_app.core.hashing import latest_verification, verify_evidence
from forensics_app.core.models import Case
from forensics_app.ui import messages
from forensics_app.ui.widgets.analysis_view import AnalysisView
from forensics_app.ui.workers import TaskRunner

COLUMNS = ["ID", "File name", "Size", "Type", "SHA-256", "Imported", "Last check"]
GREEN, RED = QColor("#1e8449"), QColor("#c0392b")


class EvidenceTab(QWidget):
    """Import, verify and analyse evidence. Emits `changed` after any write finishes."""

    changed = pyqtSignal()

    def __init__(self, conn: sqlite3.Connection, runner: TaskRunner, vault_root: Path):
        super().__init__()
        self.conn, self.runner, self.vault_root = conn, runner, vault_root
        self.case: Case | None = None
        self.items: list = []

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.analysis_view = AnalysisView(conn)

        self.btn_import = QPushButton("Import files…")
        self.btn_verify = QPushButton("Verify selected")
        self.btn_verify_all = QPushButton("Verify all")
        self.btn_analyze = QPushButton("Re-run analysis")
        self.btn_copy = QPushButton("Copy SHA-256")
        self.btn_import.clicked.connect(lambda: self.import_files())  # not clicked(checked)
        self.btn_verify.clicked.connect(self.verify_selected)
        self.btn_verify_all.clicked.connect(self.verify_all)
        self.btn_analyze.clicked.connect(self.analyze_selected)
        self.btn_copy.clicked.connect(self.copy_hash)

        buttons = QHBoxLayout()
        for b in (self.btn_import, self.btn_verify, self.btn_verify_all, self.btn_analyze):
            buttons.addWidget(b)
        buttons.addStretch()
        buttons.addWidget(self.btn_copy)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.analysis_view)
        splitter.setSizes([250, 400])
        layout = QVBoxLayout(self)
        layout.addLayout(buttons)
        layout.addWidget(splitter)
        self.set_case(None)

    # ------------------------------------------------------------------ display

    def set_case(self, case: Case | None) -> None:
        """Show this case's evidence (None clears the tab)."""
        self.case = case
        self.refresh()

    def refresh(self) -> None:
        """Reload the table from the database, keeping the selected row if possible."""
        selected = self.selected()
        self.items = evidence.list_evidence(self.conn, self.case.id) if self.case else []
        self.table.setRowCount(len(self.items))
        for row, ev in enumerate(self.items):
            check = latest_verification(self.conn, ev.id)
            last_check = f"{check.result}  {local_display(check.verified_at)}" if check else "never"
            values = [
                ev.id,
                ev.original_name,
                f"{ev.size:,} B",
                ev.mime_type or "unknown",
                ev.sha256[:16] + "…",
                local_display(ev.imported_at),
                last_check,
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if col == 4:
                    item.setToolTip(ev.sha256)
                if col == 6 and check:
                    item.setForeground(GREEN if check.result == "OK" else RED)
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()
        if selected:
            ids = [ev.id for ev in self.items]
            if selected.id in ids:
                self.table.selectRow(ids.index(selected.id))
        self._update_buttons()
        self._selection_changed()

    def selected(self):
        """The selected evidence item, or None."""
        rows = self.table.selectionModel().selectedRows() if self.items else []
        return self.items[rows[0].row()] if rows else None

    def _selection_changed(self) -> None:
        ev = self.selected()
        self.analysis_view.show_evidence(ev.id if ev else None)
        self._update_buttons()

    def _update_buttons(self) -> None:
        is_open = bool(self.case and self.case.status == "open")
        has_item = self.selected() is not None
        self.btn_import.setEnabled(is_open)
        self.btn_analyze.setEnabled(is_open and has_item)
        self.btn_verify.setEnabled(has_item)
        self.btn_verify_all.setEnabled(bool(self.items))
        self.btn_copy.setEnabled(has_item)

    # ------------------------------------------------------------------ actions

    def import_files(self, paths: list[str] | None = None) -> None:
        """Ask for files (unless given), then import and analyse them in the background."""
        if paths is None:
            paths, _ = QFileDialog.getOpenFileNames(self, "Import evidence files")
        if not paths or not self.case:
            return
        self.runner.run(
            f"Importing and analysing {len(paths)} file(s)…",
            analysis.import_and_analyze,
            self.case.id,
            [Path(p) for p in paths],
            vault_root=self.vault_root,
            on_done=self._imported,
        )

    def _imported(self, result) -> None:
        imported, errors = result
        self.changed.emit()
        if errors:
            messages.alarm(self, "Import problem", "\n\n".join(errors))
        elif imported:
            names = ", ".join(ev.original_name for ev in imported)
            messages.info(self, "Imported", f"Imported, hash-verified and analysed: {names}")

    def verify_selected(self) -> None:
        ev = self.selected()
        if ev:
            self.runner.run(
                f"Hashing {ev.original_name}…",
                verify_evidence,
                ev.id,
                on_done=lambda record: self._verified([(ev, record)]),
            )

    def verify_all(self) -> None:
        if self.case:
            self.runner.run(
                "Verifying all evidence…",
                evidence.verify_case,
                self.case.id,
                on_done=self._verified,
            )

    def _verified(self, pairs) -> None:
        self.changed.emit()
        failed = [ev.original_name for ev, rec in pairs if rec.result != "OK"]
        if failed:
            text = (
                "INTEGRITY CHECK FAILED for:\n  " + "\n  ".join(failed) + "\n\nThe vault copy no "
                "longer matches the hash taken at import. It may have been altered. "
                "This has been logged as INTEGRITY_FAIL."
            )
            messages.alarm(self, "Integrity failure", text)
        else:
            messages.info(self, "Verified", f"{len(pairs)} item(s) verified OK.")

    def analyze_selected(self) -> None:
        ev = self.selected()
        if ev:
            self.runner.run(
                f"Analysing {ev.original_name}…",
                analysis.analyze_evidence,
                ev.id,
                on_done=lambda _: self.changed.emit(),
            )

    def copy_hash(self) -> None:
        ev = self.selected()
        if ev:
            QGuiApplication.clipboard().setText(ev.sha256)
