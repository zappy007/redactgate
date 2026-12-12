import os

import pytest

from app import audit

# Remember the real database address BEFORE tests hide it (used only by the opt-in DB test).
REAL_DATABASE_URL = os.environ.get("DATABASE_URL")


@pytest.fixture(autouse=True)
def never_touch_the_real_database(monkeypatch):
    """Every test runs without DATABASE_URL, so no test can write to Neon by accident."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    audit._audit.cache_clear()
    yield
    audit._audit.cache_clear()
