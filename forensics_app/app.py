"""Entry point: `python -m forensics_app.app`."""

import sys

from PyQt6.QtWidgets import QApplication

from forensics_app.core import db, evidence, reports
from forensics_app.ui.main_window import MainWindow


def main() -> None:
    """Start the desktop application with the default data folder."""
    app = QApplication(sys.argv)
    app.setApplicationName("Digital Forensic Evidence Analysis System")
    app.setStyle("Fusion")
    window = MainWindow(db.DEFAULT_DB_PATH, evidence.DEFAULT_VAULT, reports.DEFAULT_REPORTS)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
