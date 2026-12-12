"""Shared pytest fixtures."""

from pathlib import Path

import make_fixtures
import pytest


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    """Generate synthetic fixtures once per test run and return their folder."""
    make_fixtures.main()
    return make_fixtures.FIXTURES
