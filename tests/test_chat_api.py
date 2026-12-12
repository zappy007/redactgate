import pytest
from fastapi.testclient import TestClient

from app.llm import LLMError
from app.main import MAX_PROMPT_CHARS, app, get_llm

KEY = "ghp_" + "a" * 36


class FakeLLM:
    """Stands in for Groq: records what it was sent, returns a fixed reply."""

    def __init__(self):
        self.prompts = []

    def complete(self, prompt):
        self.prompts.append(prompt)
        return "fake reply"


class BrokenLLM:
    def complete(self, prompt):
        raise LLMError("provider down")


@pytest.fixture
def fake_llm():
    fake = FakeLLM()
    app.dependency_overrides[get_llm] = lambda: fake
    yield fake
    app.dependency_overrides.clear()


client = TestClient(app)


def test_clean_prompt_is_sent_unchanged(fake_llm):
    r = client.post("/v1/chat", json={"prompt": "How do I sort a list?"})
    assert r.status_code == 200
    body = r.json()
    assert body["action"] == "allow"
    assert body["kinds"] == []
    assert body["reply"] == "fake reply"
    assert body["firewall_ms"] >= 0
    assert fake_llm.prompts == ["How do I sort a list?"]


def test_personal_data_is_redacted_before_the_llm(fake_llm):
    r = client.post("/v1/chat", json={"prompt": "Email asha@example.com or call 98765 43210"})
    assert r.status_code == 200
    assert r.json()["action"] == "redact"
    assert r.json()["kinds"] == ["EMAIL", "PHONE"]
    assert fake_llm.prompts == ["Email [EMAIL] or call [PHONE]"]  # the LLM never saw the real data


def test_secret_is_blocked_and_llm_never_called(fake_llm):
    r = client.post("/v1/chat", json={"prompt": f"why does {KEY} fail?"})
    assert r.status_code == 403
    assert r.json()["detail"]["action"] == "block"
    assert r.json()["detail"]["kinds"] == ["API_KEY"]
    assert KEY not in r.text            # the response never echoes the secret
    assert fake_llm.prompts == []       # nothing was sent


def test_empty_prompt_is_rejected(fake_llm):
    assert client.post("/v1/chat", json={"prompt": ""}).status_code == 422


def test_too_long_prompt_is_rejected(fake_llm):
    r = client.post("/v1/chat", json={"prompt": "a" * (MAX_PROMPT_CHARS + 1)})
    assert r.status_code == 422
    assert fake_llm.prompts == []


def test_llm_failure_returns_502():
    app.dependency_overrides[get_llm] = lambda: BrokenLLM()
    try:
        r = client.post("/v1/chat", json={"prompt": "hello"})
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 502


def test_missing_api_key_returns_503(monkeypatch):
    from app.main import _groq_client
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    _groq_client.cache_clear()
    try:
        r = client.post("/v1/chat", json={"prompt": "hello"})
    finally:
        _groq_client.cache_clear()
    assert r.status_code == 503
    

def test_llm_failure_is_logged_without_the_prompt(caplog):
    class LeakyBroken:
        def complete(self, prompt: str) -> str:
            raise LLMError("Groq request failed: NotFoundError")

    app.dependency_overrides[get_llm] = lambda: LeakyBroken()
    try:
        r = TestClient(app).post("/v1/chat", json={"prompt": "Email asha@example.com please"})
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 502
    assert "NotFoundError" in caplog.text      # the error type is logged
    assert "asha@example.com" not in caplog.text  # the prompt never is
