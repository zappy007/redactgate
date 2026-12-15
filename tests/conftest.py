import os

import pytest

from app import audit, main, store

# Remember the real database address BEFORE tests hide it (used only by the opt-in DB test).
REAL_DATABASE_URL = os.environ.get("DATABASE_URL")
REAL_REDIS_URL = os.environ.get("REDIS_URL")


@pytest.fixture(autouse=True)
def never_touch_the_real_database(monkeypatch):
    """Every test runs without DATABASE_URL, so no test can write to Neon by accident."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("SEMANTIC", raising=False)
    for name in ("LLM_BACKEND", "AUDIT", "TRUSTED_PROXIES", "FAKE_LLM_DELAY_MS"):
        monkeypatch.delenv(name, raising=False)
    main._semantic.cache_clear()
    audit._audit.cache_clear()
    store._store.cache_clear()
    yield
    audit._audit.cache_clear()
    store._store.cache_clear()
