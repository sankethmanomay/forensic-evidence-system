"""Message boxes in one place, so tests can replace them (a modal box would block a test)."""

from PyQt6.QtWidgets import QMessageBox, QWidget


def info(parent: QWidget, title: str, text: str) -> None:
    QMessageBox.information(parent, title, text)


def warn(parent: QWidget, title: str, text: str) -> None:
    QMessageBox.warning(parent, title, text)


def alarm(parent: QWidget, title: str, text: str) -> None:
    """For integrity failures: the most serious kind of message."""
    QMessageBox.critical(parent, title, text)


def ask(parent: QWidget, title: str, text: str) -> bool:
    answer = QMessageBox.question(parent, title, text)
    return answer == QMessageBox.StandardButton.Yes
