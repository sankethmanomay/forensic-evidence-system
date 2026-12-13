"""Application name, version and every runtime path.

All paths are computed from DATA_DIR at call time, so tests can point DATA_DIR at a temp folder
and never touch the real data/ folder.
"""

import sys
from pathlib import Path

APP_NAME = "Digital Forensic Evidence Analysis System"
VERSION = "1.0.0"


def _default_data_dir() -> Path:
    """data/ next to the project, or next to the .exe when packaged with PyInstaller."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "data"
    return Path(__file__).resolve().parents[1] / "data"


DATA_DIR: Path = _default_data_dir()


def db_path() -> Path:
    """The SQLite database file."""
    return DATA_DIR / "forensics.db"


def vault_dir() -> Path:
    """Root of the protected evidence copies: vault/<case_number>/."""
    return DATA_DIR / "vault"


def reports_dir() -> Path:
    """Root of generated PDF reports: reports/<case_number>/."""
    return DATA_DIR / "reports"


def archives_dir() -> Path:
    """Where closed cases are archived as zip files."""
    return DATA_DIR / "archives"
