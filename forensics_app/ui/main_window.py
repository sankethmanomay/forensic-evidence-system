"""Main window: case list on the left, the selected case's evidence and activity on the right.

The window only reads the database; every change goes through self.runner (a background
thread) and the screen refreshes when it finishes.
"""

import html
from pathlib import Path

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QAction, QColor, QDesktopServices
from PyQt6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from forensics_app.core import cases, db, reports
from forensics_app.core.models import Case
from forensics_app.ui import messages
from forensics_app.ui.dialogs.case_dialog import CaseDialog
from forensics_app.ui.widgets.activity_tab import ActivityTab
from forensics_app.ui.widgets.evidence_tab import EvidenceTab
from forensics_app.ui.workers import TaskRunner

FILTERS = {"All cases": None, "Open": "open", "Closed": "closed"}


class MainWindow(QMainWindow):
    def __init__(self, db_path: Path, vault_root: Path, reports_dir: Path):
        super().__init__()
        self.setWindowTitle("Digital Forensic Evidence Analysis System")
        self.resize(1200, 760)
        self.reports_dir = Path(reports_dir)
        self.conn = db.connect(db_path)  # UI-thread connection: reads only
        self.runner = TaskRunner(Path(db_path))
        self.runner.busy_changed.connect(self._on_busy)
        self.runner.failed.connect(lambda msg: messages.warn(self, "Not done", msg))
        self.case: Case | None = None

        self._build_toolbar()
        self._build_status_bar()
        self.evidence_tab = EvidenceTab(self.conn, self.runner, Path(vault_root))
        self.activity_tab = ActivityTab(self.conn)
        self.evidence_tab.changed.connect(self.refresh)

        splitter = QSplitter()
        splitter.addWidget(self._build_case_panel())
        splitter.addWidget(self._build_case_view())
        splitter.setSizes([320, 880])
        self.setCentralWidget(splitter)
        self.refresh()

    # ------------------------------------------------------------------ layout

    def _build_toolbar(self) -> None:
        bar = self.addToolBar("Main")
        bar.setMovable(False)
        for text, slot in [
            ("New case", self.new_case),
            ("Generate report", self.generate_report),
            ("Open reports folder", self.open_reports_folder),
        ]:
            action = QAction(text, self)
            action.triggered.connect(slot)
            bar.addAction(action)
        self.report_action = bar.actions()[1]

    def _build_status_bar(self) -> None:
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)  # indeterminate: we can't know how long hashing takes
        self.progress.setMaximumWidth(160)
        self.progress.hide()
        self.statusBar().addPermanentWidget(self.progress)
        self.statusBar().showMessage("Ready")

    def _build_case_panel(self) -> QWidget:
        self.filter = QComboBox()
        self.filter.addItems(FILTERS)
        self.filter.currentTextChanged.connect(lambda _: self.refresh())
        self.case_list = QListWidget()
        self.case_list.currentItemChanged.connect(lambda *_: self._case_selected())
        self.btn_new = QPushButton("New")
        self.btn_edit = QPushButton("Edit")
        self.btn_close = QPushButton("Close case")
        self.btn_new.clicked.connect(lambda: self.new_case())
        self.btn_edit.clicked.connect(self.edit_case)
        self.btn_close.clicked.connect(self.close_case)

        buttons = QHBoxLayout()
        for b in (self.btn_new, self.btn_edit, self.btn_close):
            buttons.addWidget(b)
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.addWidget(QLabel("<b>Cases</b>"))
        layout.addWidget(self.filter)
        layout.addWidget(self.case_list)
        layout.addLayout(buttons)
        return panel

    def _build_case_view(self) -> QWidget:
        self.details = QLabel()
        self.details.setWordWrap(True)
        tabs = QTabWidget()
        tabs.addTab(self.evidence_tab, "Evidence")
        tabs.addTab(self.activity_tab, "Activity log")
        view = QWidget()
        layout = QVBoxLayout(view)
        layout.addWidget(self.details)
        layout.addWidget(tabs, 1)
        return view

    # ------------------------------------------------------------------ refreshing

    def refresh(self) -> None:
        """Reload the case list (keeping the selection) and everything shown for the case."""
        keep_id = self.case.id if self.case else None
        self.case_list.blockSignals(True)
        self.case_list.clear()
        for case in cases.list_cases(self.conn, FILTERS[self.filter.currentText()]):
            item = QListWidgetItem(f"{case.case_number}  —  {case.name}")
            item.setData(Qt.ItemDataRole.UserRole, case.id)
            if case.status == "closed":
                item.setText(item.text() + "  [closed]")
                item.setForeground(QColor("grey"))
            self.case_list.addItem(item)
            if case.id == keep_id:
                self.case_list.setCurrentItem(item)
        if self.case_list.currentItem() is None and self.case_list.count():
            self.case_list.setCurrentRow(0)
        self.case_list.blockSignals(False)
        self._case_selected()

    def _case_selected(self) -> None:
        item = self.case_list.currentItem()
        self.case = cases.get_case(self.conn, item.data(Qt.ItemDataRole.UserRole)) if item else None
        self.evidence_tab.set_case(self.case)
        self.activity_tab.set_case(self.case)
        self._show_details()
        is_open = bool(self.case and self.case.status == "open")
        self.btn_edit.setEnabled(is_open)
        self.btn_close.setEnabled(is_open)
        self.report_action.setEnabled(self.case is not None)

    def _show_details(self) -> None:
        c = self.case
        if c is None:
            self.details.setText("<i>No case selected. Create one with “New case”.</i>")
            return
        e = html.escape  # user text must not be read as HTML
        status = "OPEN" if c.status == "open" else f"CLOSED {db.local_display(c.closed_at)}"
        self.details.setText(
            f"<h2>{e(c.case_number)} — {e(c.name)}</h2>"
            f"<b>Investigator:</b> {e(c.investigator)} &nbsp; <b>Status:</b> {status}"
            f" &nbsp; <b>Created:</b> {db.local_display(c.created_at)}"
            + (f"<br>{e(c.description)}" if c.description else "")
        )

    def _on_busy(self, busy: bool, message: str) -> None:
        self.progress.setVisible(busy)
        self.statusBar().showMessage(message if busy else "Ready")

    # ------------------------------------------------------------------ case actions

    def new_case(self, values: dict | None = None) -> None:
        dialog = CaseDialog(self, values=values or None)
        if not dialog.exec():
            return
        values = dialog.values()
        self.runner.run(
            "Creating case…",
            cases.create_case,
            values["case_number"],
            values["name"],
            values["investigator"],
            values["description"],
            on_done=self._select_case,
            on_failed=lambda msg: self._retry(msg, lambda: self.new_case(values)),
        )

    def edit_case(self) -> None:
        if not self.case:
            return
        dialog = CaseDialog(self, case=self.case)
        if not dialog.exec():
            return
        v = dialog.values()
        self.runner.run(
            "Saving case…",
            cases.update_case,
            self.case.id,
            name=v["name"],
            investigator=v["investigator"],
            description=v["description"],
            on_done=self._select_case,
        )

    def close_case(self) -> None:
        if not self.case:
            return
        question = (
            f"Close case {self.case.case_number}?\n\nNo evidence can be added or analysed "
            "afterwards. Verification and reports stay available."
        )
        if messages.ask(self, "Close case", question):
            self.runner.run(
                "Closing case…", cases.close_case, self.case.id, on_done=self._select_case
            )

    def _retry(self, message: str, reopen) -> None:
        messages.warn(self, "Could not save", message)
        reopen()

    def _select_case(self, case: Case) -> None:
        self.case = case
        self.filter.setCurrentIndex(0)  # make sure the case is visible in the list
        self.refresh()

    # ------------------------------------------------------------------ reports

    def generate_report(self) -> None:
        if not self.case:
            return
        self.runner.run(
            "Verifying evidence and building the PDF report…",
            reports.generate_case_report,
            self.case.id,
            out_dir=self.reports_dir,
            on_done=self._report_done,
        )

    def _report_done(self, path: Path) -> None:
        self.refresh()  # the report re-verified evidence and logged itself
        if messages.ask(self, "Report ready", f"Report saved as:\n{path}\n\nOpen it now?"):
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def open_reports_folder(self) -> None:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.reports_dir)))

    # ------------------------------------------------------------------ closing

    def closeEvent(self, event) -> None:
        if self.runner.is_busy() and not messages.ask(
            self, "Task running", "A task is still running. Wait for it to finish and quit?"
        ):
            event.ignore()
            return
        self.runner.wait()  # never quit half-way through an import or report
        self.conn.close()
        event.accept()
