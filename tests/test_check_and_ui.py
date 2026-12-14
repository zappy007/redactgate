from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
KEY = "ghp_" + "a" * 36


def test_check_clean_message():
    r = client.post("/v1/check", json={"prompt": "How do I sort a list?"})
    assert r.status_code == 200
    body = r.json()
    assert (body["action"], body["kinds"], body["preview"], body["can_send"]) == ("allow", [], None, True)


def test_check_personal_data_returns_a_redacted_preview():
    r = client.post("/v1/check", json={"prompt": "Email asha@example.com or call 98765 43210"})
    body = r.json()
    assert body["action"] == "redact" and body["can_send"] is True
    assert body["preview"] == "Email [EMAIL] or call [PHONE]"
    assert "asha@example.com" not in str(body["message"])


def test_check_secret_is_blocked_and_never_echoed():
    r = client.post("/v1/check", json={"prompt": f"my key is {KEY}"})
    body = r.json()
    assert (body["action"], body["can_send"], body["preview"]) == ("block", False, None)
    assert KEY not in r.text


def test_check_never_calls_the_llm_or_needs_a_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    assert client.post("/v1/check", json={"prompt": "hello"}).status_code == 200


def test_check_validates_input():
    assert client.post("/v1/check", json={"prompt": ""}).status_code == 422


def test_chat_page_is_served():
    r = client.get("/")
    assert r.status_code == 200 and "RedactGate chat" in r.text
