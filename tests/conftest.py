"""Shared pytest fixtures: every test gets its own temp data folder and a fresh database."""

import os
from pathlib import Path

import pytest

from forensics_app import config
from forensics_app.core import db

# Qt tests run without showing windows. Must be set before any QApplication exists.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt":  # offscreen Qt finds no fonts on its own
    os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def data_dir(tmp_path, monkeypatch) -> Path:
    """Point all runtime paths at a temp folder, so tests never touch the real data/."""
    folder = tmp_path / "data"
    monkeypatch.setattr(config, "DATA_DIR", folder)
    return folder


@pytest.fixture
def conn(data_dir):
    """A fresh database in the temp data folder."""
    c = db.connect(config.db_path())
    yield c
    c.close()


@pytest.fixture
def fixtures_dir() -> Path:
    """The committed synthetic evidence files (see tests/make_fixtures.py)."""
    return FIXTURES
