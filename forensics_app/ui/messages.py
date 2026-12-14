"""Message boxes in one place, so tests can replace them (a modal box would block a test)."""

from PyQt6.QtWidgets import QInputDialog, QMessageBox, QWidget


def info(parent: QWidget, title: str, text: str) -> None:
    """A plain information box."""
    QMessageBox.information(parent, title, text)


def warn(parent: QWidget, title: str, text: str) -> None:
    """Something was not done (e.g. a closed case or an empty field)."""
    QMessageBox.warning(parent, title, text)


def alarm(parent: QWidget, title: str, text: str) -> None:
    """The red dialog, for integrity failures: the most serious kind of message."""
    QMessageBox.critical(parent, title, text)


def ask(parent: QWidget, title: str, text: str) -> bool:
    """A Yes/No question; True for Yes."""
    return QMessageBox.question(parent, title, text) == QMessageBox.StandardButton.Yes


def text(parent: QWidget, title: str, label: str, default: str = "") -> str | None:
    """Ask for one line of text; None if cancelled."""
    value, ok = QInputDialog.getText(parent, title, label, text=default)
    return value if ok else None
