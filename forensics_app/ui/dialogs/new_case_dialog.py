"""New Case dialog. It only collects values; core/cases.py validates them."""

from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
    QWidget,
)


class NewCaseDialog(QDialog):
    """Case number (pre-filled, editable), name, description and investigator."""

    def __init__(
        self, parent: QWidget | None, number: str, investigator: str, values: dict | None = None
    ):
        super().__init__(parent)
        self.setWindowTitle("New case")
        self.setMinimumWidth(440)
        self.number = QLineEdit(number)
        self.name = QLineEdit()
        self.description = QPlainTextEdit()
        self.description.setFixedHeight(80)
        self.investigator = QLineEdit(investigator)
        if values:  # re-opened after a failed save: keep what was typed
            self.number.setText(values["case_number"])
            self.name.setText(values["name"])
            self.description.setPlainText(values["description"])
            self.investigator.setText(values["investigator"])
        form = QFormLayout(self)
        form.addRow("Case number *", self.number)
        form.addRow("Case name *", self.name)
        form.addRow("Description", self.description)
        form.addRow("Investigator *", self.investigator)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def values(self) -> dict:
        """The entered values, keyed like create_case's arguments."""
        return {
            "case_number": self.number.text(),
            "name": self.name.text(),
            "description": self.description.toPlainText(),
            "investigator": self.investigator.text(),
        }
