"""Shared pytest fixtures."""

import os
from pathlib import Path

import make_fixtures
import pytest

# Qt tests run without showing windows. Must be set before any QApplication exists.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    """Generate synthetic fixtures once per test run and return their folder."""
    make_fixtures.main()
    return make_fixtures.FIXTURES
