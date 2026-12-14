"""Main window: case list on the left; the selected case's header and tabs on the right.

The window only reads the database; every change goes through self.runner (the worker
thread) and the screen refreshes when it finishes.
"""

import html

from PyQt6.QtCore import QSettings, Qt
from PyQt6.QtGui import QAction, QCloseEvent, QColor, QKeySequence
from PyQt6.QtWidgets import (
    QComboBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStyle,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from forensics_app import config
from forensics_app.core import archive, audit, cases, db
from forensics_app.core.errors import IntegrityError
from forensics_app.core.models import Case
from forensics_app.ui import messages
from forensics_app.ui.dialogs.confirm_dialog import ConfirmDialog
from forensics_app.ui.dialogs.new_case_dialog import NewCaseDialog
from forensics_app.ui.tabs.activity_tab import ActivityTab
from forensics_app.ui.tabs.analysis_tab import AnalysisTab
from forensics_app.ui.tabs.evidence_tab import EvidenceTab
from forensics_app.ui.tabs.reports_tab import ReportsTab
from forensics_app.ui.workers import TaskRunner

FILTERS = {"All": None, "Open": "open", "Closed": "closed"}
ACTOR_KEY = "investigator"


class MainWindow(QMainWindow):
    """The application window. `settings` holds the investigator name (QSettings)."""

    def __init__(self, settings: QSettings):
        super().__init__()
        self.settings = settings
        self.setWindowTitle(config.APP_NAME)
        self.setMinimumSize(1200, 750)
        self.setWindowIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DriveHDIcon))
        self.conn = db.connect()  # UI-thread connection: reads only
        self.runner = TaskRunner()
        self.runner.busy_changed.connect(self._on_busy)
        self.runner.progress.connect(self._on_progress)
        self.runner.failed.connect(lambda msg: messages.warn(self, "Not done", msg))
        self.case: Case | None = None
        self.evidence_tab = EvidenceTab(self.conn, self.runner, self.actor)
        self.analysis_tab = AnalysisTab(self.conn, self.runner, self.actor)
        self.activity_tab = ActivityTab(self.conn, self.runner, self.actor)
        self.reports_tab = ReportsTab(self.conn, self.runner, self.actor)
        for tab in self._tabs():
            tab.changed.connect(self.refresh)
            if hasattr(tab, "status"):
                tab.status.connect(self.statusBar().showMessage)
        self._build_menus()
        self._build_status_bar()
        splitter = QSplitter()
        splitter.addWidget(self._build_case_panel())
        splitter.addWidget(self._build_case_view())
        splitter.setSizes([330, 870])
        self.setCentralWidget(splitter)
        self.refresh()

    # ------------------------------------------------------------------ investigator

    def actor(self) -> str:
        """The investigator name every logged action is recorded under."""
        return str(self.settings.value(ACTOR_KEY, "") or "")

    def ask_actor(self, first_start: bool = False) -> bool:
        """Ask for the investigator name and save it; False if cancelled."""
        intro = "Welcome. " if first_start else ""
        label = f"{intro}Your name, as it should appear in the activity log:"
        while True:
            name = messages.text(self, "Investigator", label, self.actor())
            if name is None:
                return False
            if name.strip():
                self.settings.setValue(ACTOR_KEY, name.strip())
                self.statusBar().showMessage(f"Investigator: {name.strip()}")
                return True

    def start(self) -> bool:
        """Make sure an investigator is set, then log APP_STARTED. False: the user cancelled."""
        if not self.actor() and not self.ask_actor(first_start=True):
            return False
        self.runner.run("Starting…", audit.record_app_start, self.actor(), config.VERSION)
        return True

    # ------------------------------------------------------------------ layout

    def _build_menus(self) -> None:
        file_menu = self.menuBar().addMenu("&File")
        self._add_action(
            file_menu, "&New Case…", lambda: self.new_case(), QKeySequence.StandardKey.New
        )
        self._add_action(file_menu, "&Settings…", lambda: self.ask_actor())
        file_menu.addSeparator()
        self._add_action(file_menu, "E&xit", self.close, QKeySequence.StandardKey.Quit)
        case_menu = self.menuBar().addMenu("&Case")
        self.archive_action = self._add_action(
            case_menu, "Close and &Archive…", self.close_and_archive
        )
        self.export_action = self._add_action(
            case_menu, "&Export Log…", lambda: self.activity_tab.export_csv()
        )
        tools_menu = self.menuBar().addMenu("&Tools")
        self._add_action(tools_menu, "&Verify Audit Chain", self.activity_tab.verify_chain)
        help_menu = self.menuBar().addMenu("&Help")
        self._add_action(help_menu, "&About", self.about)

    def _add_action(
        self, menu: object, text: str, slot: object, shortcut: object = None
    ) -> QAction:
        action = QAction(text, self)
        action.triggered.connect(slot)
        if shortcut is not None:
            action.setShortcut(shortcut)
        menu.addAction(action)
        return action

    def _build_status_bar(self) -> None:
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(200)
        self.progress.hide()
        self.statusBar().addPermanentWidget(self.progress)
        self.statusBar().showMessage("Ready")

    def _build_case_panel(self) -> QWidget:
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search case number or name…")
        self.search.textChanged.connect(lambda _: self.refresh())
        self.filter = QComboBox()
        self.filter.addItems(FILTERS)
        self.filter.currentTextChanged.connect(lambda _: self.refresh())
        self.case_list = QListWidget()
        self.case_list.currentItemChanged.connect(lambda *_: self._case_selected())
        new_button = QPushButton("New Case…")
        new_button.clicked.connect(lambda: self.new_case())
        panel = QWidget()
        layout = QVBoxLayout(panel)
        for widget in (
            QLabel("<b>Cases</b>"),
            self.search,
            self.filter,
            self.case_list,
            new_button,
        ):
            layout.addWidget(widget)
        return panel

    def _build_case_view(self) -> QWidget:
        self.header = QLabel()
        self.header.setWordWrap(True)
        self.tabs = QTabWidget()
        for tab, title in zip(
            self._tabs(), ["Evidence", "Analysis", "Activity Log", "Reports"], strict=True
        ):
            self.tabs.addTab(tab, title)
        view = QWidget()
        layout = QVBoxLayout(view)
        layout.addWidget(self.header)
        layout.addWidget(self.tabs, 1)
        return view

    # ------------------------------------------------------------------ refreshing

    def _visible_cases(self) -> list[Case]:
        """Cases matching the status filter and the search box."""
        needle = self.search.text().strip().lower()
        found = cases.list_cases(self.conn, FILTERS[self.filter.currentText()])
        return [c for c in found if needle in f"{c.case_number} {c.name}".lower()]

    def refresh(self) -> None:
        """Reload the case list (keeping the selection) and everything shown for the case."""
        keep_id = self.case.id if self.case else None
        self.case_list.blockSignals(True)
        self.case_list.clear()
        for case in self._visible_cases():
            badge = "OPEN" if case.is_open else "CLOSED"
            item = QListWidgetItem(f"{case.case_number}  ·  {case.name}    [{badge}]")
            item.setData(Qt.ItemDataRole.UserRole, case.id)
            item.setForeground(QColor("#1a7f37" if case.is_open else "grey"))
            self.case_list.addItem(item)
            if case.id == keep_id:
                self.case_list.setCurrentItem(item)
        if self.case_list.currentItem() is None and self.case_list.count():
            self.case_list.setCurrentRow(0)
        self.case_list.blockSignals(False)
        self._case_selected()

    def _case_selected(self) -> None:
        item = self.case_list.currentItem()
        case_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        self.case = cases.get_case(self.conn, case_id) if case_id else None
        for tab in self._tabs():
            tab.set_case(self.case)
        self._show_header()
        can_archive = bool(self.case and not archive.get_archive(self.conn, self.case.id))
        self.archive_action.setEnabled(can_archive)
        self.export_action.setEnabled(self.case is not None)

    def _tabs(self) -> list:
        return [self.evidence_tab, self.analysis_tab, self.activity_tab, self.reports_tab]

    def _show_header(self) -> None:
        c, e = self.case, html.escape  # user text must not be read as HTML
        if c is None:
            self.header.setText("<i>No case selected. Create one with File → New Case.</i>")
            return
        status = "OPEN" if c.is_open else f"CLOSED {db.local_display(c.closed_at)}"
        created = db.local_display(c.created_at)
        self.header.setText(
            f"<h2>{e(c.case_number)} — {e(c.name)}</h2><b>Investigator:</b> {e(c.investigator)}"
            f" &nbsp; <b>Status:</b> {status} &nbsp; <b>Created:</b> {created}"
            + (f"<br>{e(c.description)}" if c.description else "")
        )

    def _on_busy(self, busy: bool, message: str) -> None:
        self.progress.setRange(0, 0)  # moving bar until a task reports real progress
        self.progress.setVisible(busy)
        self.statusBar().showMessage(message if busy else "Ready")

    def _on_progress(self, percent: int) -> None:
        self.progress.setRange(0, 100)
        self.progress.setValue(percent)

    # ------------------------------------------------------------------ actions

    def new_case(self, values: dict | None = None) -> None:
        """Show the New Case dialog (number pre-filled) and create the case in the background."""
        number = cases.suggest_case_number(self.conn)
        dialog = NewCaseDialog(self, number, self.actor(), values)
        if not dialog.exec():
            return
        v = dialog.values()
        self.runner.run(
            "Creating case…",
            cases.create_case,
            v["case_number"],
            v["name"],
            v["description"],
            v["investigator"],
            actor=self.actor(),
            on_done=self._select_case,
            on_failed=lambda msg, _: self._retry_new_case(msg, v),
        )

    def _retry_new_case(self, message: str, values: dict) -> None:
        messages.warn(self, "Case not created", message)
        self.new_case(values)

    def _select_case(self, case: Case) -> None:
        self.case = case
        self.search.clear()
        self.filter.setCurrentIndex(0)  # make sure the case is visible in the list
        self.refresh()

    def close_and_archive(self) -> None:
        """Confirm, then verify, close, report and seal the case in a zip (spec 8.10)."""
        if not self.case or archive.get_archive(self.conn, self.case.id):
            return
        text = (
            f"Close and archive case {self.case.case_number}?\n\nEvery item and the activity "
            "log are verified first; if anything fails, nothing is closed. Otherwise the case "
            "is closed for good, a final report is made, and everything is sealed in a "
            "read-only zip."
        )
        dialog = ConfirmDialog(self, "Close and Archive", text, self.case.case_number)
        if dialog.exec():
            self.runner.run(
                "Verifying, closing, reporting and archiving…",
                archive.close_and_archive,
                self.case.id,
                self.actor(),
                on_done=self._archived,
                on_failed=self._archive_failed,
            )

    def _archived(self, sealed: object) -> None:
        self.refresh()
        messages.info(
            self, "Case archived", f"Archive saved as:\n{sealed.path}\n\nSHA-256:\n{sealed.sha256}"
        )

    def _archive_failed(self, message: str, error: Exception | None) -> None:
        self.refresh()  # verifications were still recorded
        show = messages.alarm if isinstance(error, IntegrityError) else messages.warn
        show(self, "Archive stopped", message)

    def about(self) -> None:
        """Name, version and what the tool is for."""
        messages.info(
            self,
            "About",
            f"{config.APP_NAME}\nVersion {config.VERSION}\n\n"
            "Final-year project, SSIT CSE (22CSPW706), 2026-27.",
        )

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt's name
        """Never quit half-way through an import, report or archive."""
        question = "A task is still running. Wait for it to finish, then quit?"
        if self.runner.is_busy() and not messages.ask(self, "Task running", question):
            event.ignore()
            return
        self.runner.wait()
        self.conn.close()
        event.accept()
