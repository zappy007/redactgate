import os
import uuid

import fakeredis
import pytest
from fastapi.testclient import TestClient

from app.audit import get_audit
from app.main import app, get_llm
from app.store import NullStore, RedisStore, cache_key, get_store
from tests.conftest import REAL_REDIS_URL


class CountingLLM:
    model = "test-model"

    def __init__(self):
        self.prompts = []

    def complete(self, prompt):
        self.prompts.append(prompt)
        return f"reply #{len(self.prompts)}"


class FakeAudit:
    def __init__(self):
        self.records = []

    def record(self, rec):
        self.records.append(rec)


class BrokenRedis:
    def pipeline(self):
        raise ConnectionError("redis is down")

    def get(self, key):
        raise ConnectionError("redis is down")

    def set(self, key, value, ex=None):
        raise ConnectionError("redis is down")


def make_store(limit=3, ttl=60, clock=lambda: 1_000_000):
    return RedisStore(fakeredis.FakeRedis(decode_responses=True), limit=limit, ttl=ttl, clock=clock)


# ---------------------------------------------------------------- rate limiter
def test_allows_up_to_the_limit_then_blocks():
    s = make_store(limit=3)
    assert [s.allow("1.2.3.4").allowed for _ in range(4)] == [True, True, True, False]


def test_retry_after_is_seconds_left_in_the_window():
    s = make_store(limit=1, clock=lambda: 999_960 + 15)  # 999_960 is a multiple of 60 -> 15 s into the window
    s.allow("a")
    assert s.allow("a").retry_after == 45


def test_each_client_has_its_own_budget():
    s = make_store(limit=1)
    assert s.allow("a").allowed and s.allow("b").allowed and not s.allow("a").allowed


def test_budget_resets_in_the_next_window():
    now = [1_000_000]
    s = make_store(limit=1, clock=lambda: now[0])
    assert s.allow("a").allowed and not s.allow("a").allowed
    now[0] += 60
    assert s.allow("a").allowed


def test_redis_down_fails_open(caplog):
    s = RedisStore(BrokenRedis())
    assert s.allow("a").allowed
    assert s.cache_get("k") is None
    s.cache_set("k", "v")  # must not raise
    assert "rate limiter unavailable: ConnectionError" in caplog.text


# ---------------------------------------------------------------- cache
def test_cache_round_trip_and_ttl_off_switch():
    s = make_store(ttl=60)
    s.cache_set("k", "hello")
    assert s.cache_get("k") == "hello"
    off = make_store(ttl=0)
    off.cache_set("k", "hello")
    assert off.cache_get("k") is None


def test_cache_key_is_a_hash_not_the_prompt():
    key = cache_key("m", "my secret prompt text")
    assert key.startswith("reply:") and "secret" not in key and len(key) == len("reply:") + 64
    assert cache_key("m", "a") != cache_key("m2", "a")


def test_without_redis_url_store_is_a_noop():
    assert isinstance(get_store(), NullStore)


# ---------------------------------------------------------------- through the API
@pytest.fixture
def wired():
    llm, audit, store = CountingLLM(), FakeAudit(), make_store(limit=100)
    app.dependency_overrides.update({get_llm: lambda: llm, get_audit: lambda: audit, get_store: lambda: store})
    yield llm, audit, store
    app.dependency_overrides.clear()


def test_same_prompt_twice_calls_the_llm_once(wired):
    llm, audit, _ = wired
    c = TestClient(app)
    first = c.post("/v1/chat", json={"prompt": "How do I sort a list?"}).json()
    second = c.post("/v1/chat", json={"prompt": "How do I sort a list?"}).json()
    assert (first["cached"], second["cached"]) == (False, True)
    assert first["reply"] == second["reply"] and len(llm.prompts) == 1
    assert [r.cache_hit for r in audit.records] == [False, True]
    assert audit.records[1].llm_ms is None


def test_different_emails_share_one_cache_entry_because_the_llm_sees_the_same_text(wired):
    llm, _, _ = wired
    c = TestClient(app)
    c.post("/v1/chat", json={"prompt": "Email asha@example.com about the invoice"})
    r = c.post("/v1/chat", json={"prompt": "Email ravi@example.org about the invoice"})
    assert r.json()["cached"] is True
    assert llm.prompts == ["Email [EMAIL] about the invoice"]


def test_blocked_prompts_are_never_cached_or_sent(wired):
    llm, _, store = wired
    r = TestClient(app).post("/v1/chat", json={"prompt": "key ghp_" + "a" * 36})
    assert r.status_code == 403 and llm.prompts == [] and store.r.dbsize() == 1  # only the rate-limit counter


def test_rate_limited_request_gets_429_and_is_audited():
    llm, audit = CountingLLM(), FakeAudit()
    store = make_store(limit=2)
    app.dependency_overrides.update({get_llm: lambda: llm, get_audit: lambda: audit, get_store: lambda: store})
    try:
        c = TestClient(app)
        codes = [c.post("/v1/chat", json={"prompt": f"question {i}"}).status_code for i in range(3)]
        r = c.post("/v1/chat", json={"prompt": "one more"})
    finally:
        app.dependency_overrides.clear()
    assert codes == [200, 200, 429]
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert audit.records[2].action == "rate_limited" and audit.records[2].status_code == 429
    assert len(llm.prompts) == 2  # the limited requests never reached the LLM


# ---------------------------------------------------------------- real Redis (opt-in)
@pytest.mark.skipif(not (os.environ.get("RUN_REDIS_TESTS") and REAL_REDIS_URL),
                    reason="opt-in: set RUN_REDIS_TESTS=1 and REDIS_URL")
def test_real_redis_round_trip():
    import redis

    client = redis.Redis.from_url(REAL_REDIS_URL, decode_responses=True, socket_timeout=5)
    s = RedisStore(client, limit=2, ttl=30)
    who = "test-" + uuid.uuid4().hex
    assert [s.allow(who).allowed for _ in range(3)] == [True, True, False]
    key = "reply:test-" + uuid.uuid4().hex
    s.cache_set(key, "hello")
    assert s.cache_get(key) == "hello"
    client.delete(key, *client.keys(f"rl:{who}:*"))
