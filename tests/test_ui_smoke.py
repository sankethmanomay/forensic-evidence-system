"""UI smoke tests (pytest-qt, offscreen): the window opens and the GUI workflow works."""

import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
from PyQt6.QtCore import QSettings
from PyQt6.QtWidgets import QApplication, QDialog

from forensics_app import config
from forensics_app.core import audit, cases, evidence
from forensics_app.ui import messages
from forensics_app.ui.dialogs.new_case_dialog import NewCaseDialog
from forensics_app.ui.main_window import MainWindow

ACTOR = "Investigator A"


@pytest.fixture
def shown(monkeypatch):
    """Record message boxes instead of showing them; questions answer Yes."""
    seen = []
    for kind in ("info", "warn", "alarm"):
        monkeypatch.setattr(messages, kind, lambda p, t, x, k=kind: seen.append((k, t, x)))
    monkeypatch.setattr(messages, "ask", lambda p, t, x: seen.append(("ask", t, x)) or True)
    return seen


@pytest.fixture
def settings(tmp_path):
    s = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    s.setValue("investigator", ACTOR)
    return s


@pytest.fixture
def window(qtbot, settings, shown):
    w = MainWindow(settings)
    qtbot.addWidget(w)
    assert w.start()
    wait(qtbot, w)
    return w


def wait(qtbot, w):
    qtbot.waitUntil(lambda: not w.runner.is_busy(), timeout=15000)


def make_case(qtbot, w, monkeypatch, name="GUI case"):
    def fill(dialog):
        dialog.name.setText(name)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(NewCaseDialog, "exec", fill)
    w.new_case()
    wait(qtbot, w)
    return w.case


def test_window_opens_and_logs_start(window):
    assert window.windowTitle() == config.APP_NAME
    assert (window.minimumWidth(), window.minimumHeight()) == (1200, 750)
    assert [a.text() for a in window.menuBar().actions()] == ["&File", "&Help"]
    entry = audit.get_log(window.conn)[-1]
    assert (entry.action, entry.actor) == (audit.APP_STARTED, ACTOR)


def test_first_start_asks_for_investigator(qtbot, tmp_path, monkeypatch, shown):
    empty = QSettings(str(tmp_path / "new.ini"), QSettings.Format.IniFormat)
    monkeypatch.setattr(messages, "text", lambda *a: "Investigator B")
    w = MainWindow(empty)
    qtbot.addWidget(w)
    assert w.start() and w.actor() == "Investigator B"
    wait(qtbot, w)


def test_cancelled_first_start_quits(qtbot, tmp_path, monkeypatch, shown):
    monkeypatch.setattr(messages, "text", lambda *a: None)
    w = MainWindow(QSettings(str(tmp_path / "new.ini"), QSettings.Format.IniFormat))
    qtbot.addWidget(w)
    assert not w.start()


def test_new_case_dialog_creates_case(qtbot, window, monkeypatch):
    seen = {}

    def fill(dialog):
        seen["number"] = dialog.number.text()
        seen["investigator"] = dialog.investigator.text()
        dialog.name.setText("Laptop seizure")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(NewCaseDialog, "exec", fill)
    window.new_case()
    wait(qtbot, window)
    year = datetime.now(UTC).year
    assert seen == {"number": f"CASE-{year}-0001", "investigator": ACTOR}
    assert window.case.name == "Laptop seizure" and window.case_list.count() == 1
    assert "[OPEN]" in window.case_list.item(0).text()
    assert "Laptop seizure" in window.header.text()


def test_failed_new_case_reopens_dialog(qtbot, window, monkeypatch, shown):
    calls = []

    def fill(dialog):
        calls.append(dialog.name.text())
        if len(calls) > 1:
            return QDialog.DialogCode.Rejected
        dialog.name.setText("   ")  # empty name: refused by core
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(NewCaseDialog, "exec", fill)
    window.new_case()
    wait(qtbot, window)
    assert shown[-1][0] == "warn" and "required" in shown[-1][2]
    assert len(calls) == 2 and cases.list_cases(window.conn) == []


def test_search_and_filter(qtbot, window, monkeypatch):
    make_case(qtbot, window, monkeypatch, "Phone case")
    make_case(qtbot, window, monkeypatch, "Laptop case")
    window.search.setText("phone")
    assert window.case_list.count() == 1 and "Phone" in window.case_list.item(0).text()
    window.search.clear()
    window.filter.setCurrentText("Closed")
    assert window.case_list.count() == 0


def test_import_verify_and_duplicate(qtbot, window, monkeypatch, shown, fixtures_dir):
    make_case(qtbot, window, monkeypatch)
    tab = window.evidence_tab
    assert tab.empty.isVisible() or not tab.items
    tab.import_files([str(fixtures_dir / "photo_with_exif.jpg"), str(fixtures_dir / "sample.txt")])
    wait(qtbot, window)
    assert [ev.original_name for ev in tab.items] == ["photo_with_exif.jpg", "sample.txt"]
    assert tab.table.item(0, 5).text() == "PASS"  # verified before analysis
    assert tab.table.item(0, 3).toolTip() == tab.items[0].sha256

    tab.import_files([str(fixtures_dir / "sample.txt")])  # duplicate: asked, answered Yes
    wait(qtbot, window)
    assert shown[-1][:2] == ("ask", "Duplicate evidence") and len(tab.items) == 3

    tab.table.selectRow(0)
    tab.verify_selected()
    wait(qtbot, window)
    assert "PASS" in window.statusBar().currentMessage()


def test_tampered_evidence_raises_red_alarm(qtbot, window, monkeypatch, shown, fixtures_dir):
    make_case(qtbot, window, monkeypatch)
    window.evidence_tab.import_files([str(fixtures_dir / "sample.txt")])
    wait(qtbot, window)
    vault = Path(window.evidence_tab.items[0].vault_path)
    os.chmod(vault, stat.S_IREAD | stat.S_IWRITE)
    vault.write_text("tampered")
    window.evidence_tab.verify_all()
    wait(qtbot, window)
    assert shown[-1][0] == "alarm" and "FAIL" in shown[-1][2]
    assert window.evidence_tab.table.item(0, 5).text() == "FAIL"


def test_add_note_and_copy_hash(qtbot, window, monkeypatch, fixtures_dir):
    make_case(qtbot, window, monkeypatch)
    tab = window.evidence_tab
    tab.import_files([str(fixtures_dir / "sample.txt")])
    wait(qtbot, window)
    tab.table.selectRow(0)
    monkeypatch.setattr(messages, "text", lambda *a: "Seized from desk")
    tab.add_note()
    wait(qtbot, window)
    assert evidence.get_evidence(window.conn, tab.items[0].id).notes.endswith("Seized from desk")
    tab.table.selectRow(0)
    tab.copy_hash()
    assert QApplication.clipboard().text() == tab.items[0].sha256


def test_closed_case_disables_import(qtbot, window, monkeypatch, fixtures_dir):
    case = make_case(qtbot, window, monkeypatch)
    window.runner.run("Closing…", cases.close_case, case.id, ACTOR)
    wait(qtbot, window)
    window.refresh()
    assert not window.evidence_tab.btn_import.isEnabled()
    assert "[CLOSED]" in window.case_list.item(0).text()
    window.evidence_tab.import_files([str(fixtures_dir / "sample.txt")])  # ignored
    wait(qtbot, window)
    assert window.evidence_tab.items == []
