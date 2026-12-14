"""Evidence tab: the case's evidence table, import (button or drag-and-drop) and verification."""

import sqlite3
from collections.abc import Callable
from pathlib import Path

from PyQt6.QtCore import Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices, QDragEnterEvent, QDropEvent, QGuiApplication
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QStyle,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from forensics_app import config
from forensics_app.core import analyzers, evidence, hashing
from forensics_app.core.db import local_display
from forensics_app.core.errors import DuplicateEvidenceError, ImportFailedError
from forensics_app.core.models import Case, Evidence, Verification
from forensics_app.ui import messages
from forensics_app.ui.workers import TaskRunner

COLUMNS = ["Name", "Category", "Size", "SHA-256", "Imported at", "Integrity"]
GREEN, RED = QColor("#1a7f37"), QColor("#c62828")
ICONS = {
    "pass": QStyle.StandardPixmap.SP_DialogApplyButton,
    "fail": QStyle.StandardPixmap.SP_MessageBoxCritical,
    "missing": QStyle.StandardPixmap.SP_MessageBoxWarning,
    None: QStyle.StandardPixmap.SP_MessageBoxQuestion,
}


class EvidenceTab(QWidget):
    """Import and verify evidence. Emits `changed` after a write and `status` for the status bar."""

    changed = pyqtSignal()
    status = pyqtSignal(str)

    def __init__(self, conn: sqlite3.Connection, runner: TaskRunner, actor: Callable[[], str]):
        super().__init__()
        self.conn, self.runner, self.actor = conn, runner, actor
        self.case: Case | None = None
        self.items: list[Evidence] = []
        self.setAcceptDrops(True)
        self.table = self._build_table()
        self.empty = QLabel("No evidence yet. Click “Import Evidence” or drop files here.")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout = QVBoxLayout(self)
        layout.addLayout(self._build_buttons())
        layout.addWidget(self.empty)
        layout.addWidget(self.table)
        self.set_case(None)

    def _build_table(self) -> QTableWidget:
        table = QTableWidget(0, len(COLUMNS))
        table.setHorizontalHeaderLabels(COLUMNS)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setStretchLastSection(True)
        table.itemSelectionChanged.connect(self._update_buttons)
        return table

    def _build_buttons(self) -> QHBoxLayout:
        row = QHBoxLayout()
        specs = [
            ("btn_import", "Import Evidence…", lambda: self.import_files()),
            ("btn_verify", "Verify Selected", self.verify_selected),
            ("btn_verify_all", "Verify All", self.verify_all),
            ("btn_copy", "Copy Hash", self.copy_hash),
            ("btn_vault", "Open Vault Folder", self.open_vault_folder),
            ("btn_note", "Add Note…", self.add_note),
        ]
        icons = {
            "btn_import": QStyle.StandardPixmap.SP_DialogOpenButton,
            "btn_verify": QStyle.StandardPixmap.SP_DialogApplyButton,
            "btn_verify_all": QStyle.StandardPixmap.SP_DialogApplyButton,
            "btn_vault": QStyle.StandardPixmap.SP_DirOpenIcon,
        }
        for attr, label, slot in specs:
            button = QPushButton(label)
            if attr in icons:
                button.setIcon(self.style().standardIcon(icons[attr]))
            button.clicked.connect(slot)
            setattr(self, attr, button)
            row.addWidget(button)
        row.addStretch()
        return row

    # ------------------------------------------------------------------ display

    def set_case(self, case: Case | None) -> None:
        """Show this case's evidence (None clears the tab)."""
        self.case = case
        self.refresh()

    def refresh(self) -> None:
        """Reload the table from the database, keeping the selection where possible."""
        keep = {ev.id for ev in self.selected()}
        self.items = evidence.list_evidence(self.conn, self.case.id) if self.case else []
        self.table.setRowCount(len(self.items))
        for row, ev in enumerate(self.items):
            self._fill_row(row, ev, hashing.latest_verification(self.conn, ev.id))
            if ev.id in keep:
                self.table.selectRow(row)
        self.table.resizeColumnsToContents()
        self.empty.setVisible(self.case is not None and not self.items)
        self.table.setVisible(not self.empty.isVisible())
        self._update_buttons()

    def _fill_row(self, row: int, ev: Evidence, check: Verification | None) -> None:
        result = check.result if check else None
        values = [
            ev.original_name,
            ev.category,
            f"{ev.size_bytes:,} B",
            ev.sha256[:16] + "…",
            local_display(ev.imported_at),
            result.upper() if result else "not verified",
        ]
        for col, value in enumerate(values):
            self.table.setItem(row, col, QTableWidgetItem(value))
        self.table.item(row, 0).setToolTip(ev.notes or "No notes")
        self.table.item(row, 3).setToolTip(ev.sha256)  # full hash on hover
        cell = self.table.item(row, 5)
        cell.setIcon(self.style().standardIcon(ICONS[result]))
        if result:
            cell.setForeground(GREEN if result == "pass" else RED)
            cell.setToolTip(f"Checked {local_display(check.verified_at)} by {check.verified_by}")

    def selected(self) -> list[Evidence]:
        """The selected evidence items, in table order."""
        rows = sorted(i.row() for i in self.table.selectionModel().selectedRows())
        return [self.items[r] for r in rows if r < len(self.items)]

    def _update_buttons(self) -> None:
        is_open = bool(self.case and self.case.is_open)
        count = len(self.selected())
        self.btn_import.setEnabled(is_open)  # closed cases are frozen (rule 6.7)
        self.btn_verify.setEnabled(count > 0)
        self.btn_verify_all.setEnabled(bool(self.items))
        self.btn_copy.setEnabled(count == 1)
        self.btn_note.setEnabled(is_open and count == 1)
        self.btn_vault.setEnabled(bool(self.items))

    # ------------------------------------------------------------------ import

    def import_files(self, paths: list[str] | None = None) -> None:
        """Ask for files (unless given), then import and analyse each in the background."""
        if not (self.case and self.case.is_open):
            return
        if paths is None:
            paths, _ = QFileDialog.getOpenFileNames(self, "Import evidence files")
        for path in paths:
            self._import_one(Path(path), allow_duplicate=False)

    def _import_one(self, path: Path, allow_duplicate: bool) -> None:
        self.runner.run(
            f"Importing {path.name}: hashing, copying to the vault, re-hashing…",
            analyzers.import_and_analyze,
            self.case.id,
            path,
            self.actor(),
            allow_duplicate=allow_duplicate,
            with_progress=True,
            on_done=self._imported,
            on_failed=lambda msg, err: self._import_failed(path, msg, err),
        )

    def _imported(self, result: tuple) -> None:
        ev, _ = result
        self.changed.emit()
        self.status.emit(f"Imported {ev.original_name}: hashes match, copy is read-only.")

    def _import_failed(self, path: Path, message: str, error: Exception | None) -> None:
        if isinstance(error, DuplicateEvidenceError):
            question = (
                f"{path.name} has the same SHA-256 as evidence already in this case "
                f"(item #{error.existing_id}).\n\nImport it again anyway? "
                "This will be logged as DUPLICATE_IMPORTED."
            )
            if messages.ask(self, "Duplicate evidence", question):
                self._import_one(path, allow_duplicate=True)
            return
        self.changed.emit()  # IMPORT_FAILED was logged
        show = messages.alarm if isinstance(error, ImportFailedError) else messages.warn
        show(self, "Import failed", message)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802 - Qt's name
        """Accept dropped files only while an open case is selected."""
        if event.mimeData().hasUrls() and self.case and self.case.is_open:
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802 - Qt's name
        """Import every dropped file (folders are ignored)."""
        files = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
        self.import_files([f for f in files if Path(f).is_file()])

    # ------------------------------------------------------------------ other actions

    def verify_selected(self) -> None:
        """Re-hash the selected vault copies."""
        for ev in self.selected():
            self.runner.run(
                f"Verifying {ev.original_name}…",
                hashing.verify_evidence,
                ev.id,
                self.actor(),
                on_done=lambda v: self._verified([v]),
            )

    def verify_all(self) -> None:
        """Re-hash every vault copy in the case."""
        if self.case:
            self.runner.run(
                "Verifying all evidence…",
                hashing.verify_case,
                self.case.id,
                self.actor(),
                on_done=self._verified,
            )

    def _verified(self, checks: list[Verification]) -> None:
        self.changed.emit()
        names = {ev.id: ev.original_name for ev in self.items}
        bad = [
            f"{names.get(v.evidence_id, v.evidence_id)}: {v.result.upper()}"
            for v in checks
            if v.result != "pass"
        ]
        if bad:
            messages.alarm(
                self,
                "INTEGRITY CHECK FAILED",
                "\n".join(bad) + "\n\nThe vault copy no "
                "longer matches the hash taken at import, or is gone. This has been "
                "logged as INTEGRITY_FAIL.",
            )
        else:
            self.status.emit(f"{len(checks)} item(s) verified: PASS")

    def copy_hash(self) -> None:
        """Put the selected item's full SHA-256 on the clipboard."""
        if len(self.selected()) == 1:
            QGuiApplication.clipboard().setText(self.selected()[0].sha256)
            self.status.emit("SHA-256 copied to the clipboard.")

    def open_vault_folder(self) -> None:
        """Show the case's vault folder in the file manager."""
        if self.items:
            folder = config.vault_dir() / evidence.safe_name(self.case.case_number)
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def add_note(self) -> None:
        """Append a note to the selected item (earlier notes are kept)."""
        items = self.selected()
        if len(items) != 1:
            return
        note = messages.text(self, "Add note", f"Note for {items[0].original_name}:")
        if note and note.strip():
            self.runner.run(
                "Saving note…",
                evidence.add_note,
                items[0].id,
                note,
                self.actor(),
                on_done=lambda _: self.changed.emit(),
            )
