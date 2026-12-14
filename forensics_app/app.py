"""Entry point: `python -m forensics_app.app`."""

import sys

from PyQt6.QtCore import QSettings
from PyQt6.QtWidgets import QApplication

from forensics_app import config
from forensics_app.ui.main_window import MainWindow


def main() -> None:
    """Start the desktop application with the default data folder."""
    app = QApplication(sys.argv)
    app.setApplicationName(config.APP_NAME)
    app.setStyle("Fusion")
    window = MainWindow(QSettings("SSIT", "ForensicEvidenceSystem"))
    if not window.start():  # no investigator name given: nothing can be logged, so quit
        sys.exit(0)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
