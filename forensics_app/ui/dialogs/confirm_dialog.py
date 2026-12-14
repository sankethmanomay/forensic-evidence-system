"""Confirmation before Close and Archive: the case number must be typed, so a stray click can't
seal a case for good."""

from PyQt6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QLineEdit, QVBoxLayout, QWidget


class ConfirmDialog(QDialog):
    """Explains what will happen; the OK button only works once `expected` is typed."""

    def __init__(self, parent: QWidget | None, title: str, text: str, expected: str):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(460)
        self.expected = expected
        self.typed = QLineEdit()
        self.typed.setPlaceholderText(expected)
        label = QLabel(text + f"\n\nType {expected} to confirm:")
        label.setWordWrap(True)
        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        self.typed.textChanged.connect(self._check)
        self._check("")
        layout = QVBoxLayout(self)
        for widget in (label, self.typed, self.buttons):
            layout.addWidget(widget)

    def _check(self, text: str) -> None:
        ok = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        ok.setEnabled(text.strip() == self.expected)
