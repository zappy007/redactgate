"""Tests for the deployment features: readiness, version header, trusted proxy, fake LLM, audit switch."""
from fastapi.testclient import TestClient

from app import audit
from app.llm import FakeLLM
from app.main import app, get_llm, get_semantic
from app.store import LimitResult, get_store

KEY = "ghp_" + "a" * 36


class RecordingStore:
    def __init__(self):
        self.clients = []

    def allow(self, client):
        self.clients.append(client)
        return LimitResult(True, 0)

    def cache_get(self, key):
        return None

    def cache_set(self, key, value):
        pass


def with_store():
    store = RecordingStore()
    app.dependency_overrides[get_store] = lambda: store
    return store


def teardown_function():
    app.dependency_overrides.clear()


# ----------------------------------------------------------------------------- readiness and version
def test_ready_is_503_before_start_up_and_200_after():
    assert TestClient(app).get("/ready").status_code in (200, 503)  # no lifespan run: state unknown
    app.state.ready = False
    assert TestClient(app).get("/ready").status_code == 503
    with TestClient(app) as c:                                      # runs the lifespan = start-up finished
        r = c.get("/ready")
        assert r.status_code == 200 and r.json()["status"] == "ready"


def test_every_response_carries_the_app_version(monkeypatch):
    app.dependency_overrides[get_llm] = lambda: FakeLLM()
    with_store()
    c = TestClient(app)
    assert c.get("/health").headers["x-app-version"]
    assert c.post("/v1/chat", json={"prompt": "hi"}).headers["x-app-version"]
    assert c.post("/v1/chat", json={"prompt": f"key {KEY}"}).status_code == 403
    assert c.post("/v1/chat", json={"prompt": f"key {KEY}"}).headers["x-app-version"]


# ----------------------------------------------------------------------------- trusted proxy
def test_forwarded_address_is_used_only_from_a_trusted_proxy(monkeypatch):
    app.dependency_overrides[get_llm] = lambda: FakeLLM()
    store = with_store()
    c = TestClient(app)                                  # TestClient's own address is "testclient"
    headers = {"x-forwarded-for": "203.0.113.7"}

    c.post("/v1/chat", json={"prompt": "hi"}, headers=headers)
    assert store.clients[-1] == "testclient"             # untrusted: a faked header changes nothing

    monkeypatch.setenv("TRUSTED_PROXIES", "testclient")
    c.post("/v1/chat", json={"prompt": "hi"}, headers=headers)
    assert store.clients[-1] == "203.0.113.7"            # trusted: the real client is used


def test_forwarded_header_with_junk_falls_back_to_the_proxy_address(monkeypatch):
    app.dependency_overrides[get_llm] = lambda: FakeLLM()
    store = with_store()
    monkeypatch.setenv("TRUSTED_PROXIES", "testclient")
    TestClient(app).post("/v1/chat", json={"prompt": "hi"}, headers={"x-forwarded-for": "not-an-ip"})
    assert store.clients[-1] == "testclient"


def test_only_the_proxys_own_entry_of_forwarded_for_is_used(monkeypatch):
    app.dependency_overrides[get_llm] = lambda: FakeLLM()
    store = with_store()
    monkeypatch.setenv("TRUSTED_PROXIES", "testclient")
    TestClient(app).post("/v1/chat", json={"prompt": "hi"}, headers={"x-forwarded-for": "6.6.6.6, 203.0.113.9"})
    assert store.clients[-1] == "203.0.113.9"            # the last entry is the one the proxy wrote


# ----------------------------------------------------------------------------- fake LLM and audit switch
def test_fake_llm_backend_needs_no_groq_key(monkeypatch):
    monkeypatch.setenv("LLM_BACKEND", "fake")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with_store()
    r = TestClient(app).post("/v1/chat", json={"prompt": "Email asha@example.com"})
    assert r.status_code == 200
    assert "fake LLM" in r.json()["reply"] and "asha@example.com" not in r.text


def test_fake_llm_still_goes_through_the_firewall(monkeypatch):
    monkeypatch.setenv("LLM_BACKEND", "fake")
    with_store()
    r = TestClient(app).post("/v1/chat", json={"prompt": f"my key {KEY}"})
    assert r.status_code == 403 and KEY not in r.text


def test_audit_off_uses_the_null_audit_even_with_a_database(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pw@localhost/none")
    monkeypatch.setenv("AUDIT", "off")
    audit._audit.cache_clear()
    assert isinstance(audit._audit(), audit.NullAudit)


# ----------------------------------------------------------------------------- required semantic layer
def test_start_up_fails_when_semantic_is_required_but_missing(monkeypatch):
    import pytest
    monkeypatch.setenv("REQUIRE_SEMANTIC", "1")           # SEMANTIC is not set, so the layer is unavailable
    with pytest.raises(RuntimeError):
        with TestClient(app):
            pass


def test_start_up_is_fine_without_the_requirement():
    with TestClient(app) as c:
        assert c.get("/ready").status_code == 200
