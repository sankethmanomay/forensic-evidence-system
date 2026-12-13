"""Smoke tests for the PyQt6 UI, run offscreen (no window appears).

Forensic behaviour is tested in the core tests; these check the screens are wired up:
buttons call core, background tasks report back, and the tables show the results.
"""

import os
import stat
import time
from pathlib import Path

import pytest
from PyQt6.QtCore import QCoreApplication
from PyQt6.QtWidgets import QApplication

from forensics_app.core import cases, db, evidence
from forensics_app.ui import main_window, messages
from forensics_app.ui.dialogs.case_dialog import CaseDialog
from forensics_app.ui.widgets.analysis_view import AnalysisView


@pytest.fixture(scope="session")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def shown(monkeypatch):
    """Record message boxes and opened URLs instead of showing them. ask() answers Yes."""
    log = {"info": [], "warn": [], "alarm": [], "ask": [], "opened": []}
    for kind in ("info", "warn", "alarm"):
        monkeypatch.setattr(messages, kind, lambda _p, _t, text, k=kind: log[k].append(text))
    monkeypatch.setattr(messages, "ask", lambda _p, _t, text: log["ask"].append(text) or True)
    monkeypatch.setattr(
        main_window.QDesktopServices, "openUrl", lambda url: log["opened"].append(url)
    )
    return log


@pytest.fixture
def window(qapp, tmp_path, shown):
    w = main_window.MainWindow(tmp_path / "test.db", tmp_path / "vault", tmp_path / "reports")
    yield w
    w.runner.wait()
    w.conn.close()
    w.deleteLater()


def wait(w, timeout=20.0):
    """Let background tasks finish and deliver their results to the UI thread."""
    end = time.monotonic() + timeout
    while w.runner.is_busy() and time.monotonic() < end:
        w.runner.wait()
        QCoreApplication.processEvents()
    assert not w.runner.is_busy(), "background task did not finish"


def fill_dialog(monkeypatch, number, name="Demo case", investigator="Inspector A"):
    """Make CaseDialog.exec() fill in the fields and press Save, without showing it."""

    def fake_exec(self):
        self.number.setText(number)
        self.name.setText(name)
        self.investigator.setText(investigator)
        return 1

    monkeypatch.setattr(CaseDialog, "exec", fake_exec)


def test_window_starts_empty(window):
    assert window.case_list.count() == 0
    assert "No case selected" in window.details.text()
    assert not window.evidence_tab.btn_import.isEnabled()


def test_case_list_and_filter(window, tmp_path):
    other = db.connect(tmp_path / "test.db")  # another connection, like a background task
    cases.create_case(other, "C-1", "First", "A")
    cases.close_case(other, cases.create_case(other, "C-2", "Second", "A").id)
    other.close()
    window.refresh()
    assert window.case_list.count() == 2
    window.filter.setCurrentText("Closed")
    assert window.case_list.count() == 1
    assert "[closed]" in window.case_list.item(0).text()


def test_task_runner_done_and_failed(window):
    results, errors = [], []
    window.runner.run("t", lambda conn: 42, on_done=results.append)
    window.runner.run("t", cases.close_case, 999, on_failed=errors.append)
    wait(window)
    assert results == [42]
    assert errors and "does not exist" in errors[0]


def test_case_dialog_values(qapp):
    values = {"case_number": "X", "name": "N", "investigator": "I", "description": "D"}
    assert CaseDialog(values=values).values() == values


def test_duplicate_case_number_reopens_dialog(window, monkeypatch, shown):
    """Saving a duplicate number shows the error and reopens the dialog with the input kept."""
    shown_values = []

    def fake_exec(self):
        shown_values.append(self.values())
        if len(shown_values) > 2:  # third time: the user gives up and presses Cancel
            return 0
        self.number.setText("C-1")
        self.name.setText("Demo")
        self.investigator.setText("Inspector A")
        return 1

    monkeypatch.setattr(CaseDialog, "exec", fake_exec)
    window.new_case()  # creates C-1
    wait(window)
    window.new_case()  # C-1 again: fails, so the dialog is reopened
    wait(window)
    assert "already exists" in shown["warn"][0]
    assert shown_values[2]["case_number"] == "C-1"  # reopened with what the user typed
    assert window.case_list.count() == 1


def test_analysis_view_pcap(qapp, tmp_path, fixtures_dir):
    from forensics_app.core import analysis

    conn = db.connect(tmp_path / "a.db")
    case = cases.create_case(conn, "C", "n", "i")
    pcap_file = fixtures_dir / "sample.pcap"
    ev = evidence.import_evidence(conn, case.id, pcap_file, vault_root=tmp_path / "v")
    analysis.analyze_evidence(conn, ev.id)
    view = AnalysisView(conn)
    view.show_evidence(ev.id)
    titles = [view.tabText(i) for i in range(view.count())]
    assert titles == ["File metadata", "Network capture"]
    conn.close()


def test_full_flow_through_the_window(window, monkeypatch, shown, fixtures_dir, tmp_path):
    # 1. New case via the dialog
    fill_dialog(monkeypatch, "CR/2026/1")
    window.new_case()
    wait(window)
    assert window.case.case_number == "CR/2026/1"
    assert window.evidence_tab.btn_import.isEnabled()

    # 2. Import three files (they are analysed automatically)
    tab = window.evidence_tab
    tab.import_files([str(fixtures_dir / n) for n in ("photo.jpg", "disguised.pdf", "sample.pcap")])
    wait(window)
    assert tab.table.rowCount() == 3
    assert "photo.jpg" in shown["info"][-1]

    # 3. Selecting the photo shows its analysis tabs
    tab.table.selectRow(0)
    view = tab.analysis_view
    assert [view.tabText(i) for i in range(view.count())] == ["File metadata", "Image metadata"]

    # 4. Verify all: OK. Then tamper with a vault copy: the window raises the alarm.
    tab.verify_all()
    wait(window)
    assert "3 item(s) verified OK" in shown["info"][-1]
    vault_copy = Path(evidence.list_evidence(window.conn, window.case.id)[0].vault_path)
    os.chmod(vault_copy, stat.S_IREAD | stat.S_IWRITE)
    vault_copy.write_bytes(b"tampered")
    tab.verify_all()
    wait(window)
    assert "INTEGRITY CHECK FAILED" in shown["alarm"][-1]
    assert "FAIL" in tab.table.item(0, 6).text()

    # 5. Report: built in the background, then offered to open
    window.generate_report()
    wait(window)
    pdfs = list((tmp_path / "reports").glob("*.pdf"))
    assert len(pdfs) == 1 and shown["opened"]

    # 6. Activity log shows the actions, and the chain is intact
    assert window.activity_tab.table.rowCount() > 5
    assert window.activity_tab.verify_chain()

    # 7. Close the case: importing is no longer possible
    window.close_case()
    wait(window)
    assert window.case.status == "closed"
    assert not window.evidence_tab.btn_import.isEnabled()
    assert not window.btn_close.isEnabled()
