"""Dialog to create or edit a case. It only collects values; core/cases.py validates them."""

from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
    QWidget,
)

from forensics_app.core.audit import current_user
from forensics_app.core.models import Case


class CaseDialog(QDialog):
    """New case (case=None) or edit an existing one (case number can't change)."""

    def __init__(self, parent: QWidget | None = None, case: Case | None = None, values=None):
        super().__init__(parent)
        self.setWindowTitle("Edit case" if case else "New case")
        self.setMinimumWidth(420)
        self.number = QLineEdit()
        self.name = QLineEdit()
        self.investigator = QLineEdit()
        self.description = QPlainTextEdit()
        self.description.setFixedHeight(80)

        if case:
            self.number.setText(case.case_number)
            self.number.setReadOnly(True)
            self.name.setText(case.name)
            self.investigator.setText(case.investigator)
            self.description.setPlainText(case.description)
        else:
            self.investigator.setText(current_user())
            self.number.setPlaceholderText("e.g. CR/2026/014")
        if values:  # re-opened after a failed save: keep what the user typed
            self.number.setText(values["case_number"])
            self.name.setText(values["name"])
            self.investigator.setText(values["investigator"])
            self.description.setPlainText(values["description"])

        form = QFormLayout(self)
        form.addRow("Case number *", self.number)
        form.addRow("Case name *", self.name)
        form.addRow("Investigator *", self.investigator)
        form.addRow("Description", self.description)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def values(self) -> dict:
        """The entered values, keyed like the create_case/update_case arguments."""
        return {
            "case_number": self.number.text(),
            "name": self.name.text(),
            "investigator": self.investigator.text(),
            "description": self.description.toPlainText(),
        }
