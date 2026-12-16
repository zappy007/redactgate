import pytest
from fastapi.testclient import TestClient

from app import ext_api
from app.main import app as main_app

TOKEN = "t" * 24
KEY = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # built at run time


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("EXTENSION_TOKEN", TOKEN)
    with TestClient(ext_api.app) as c:  # "with" runs the start-up code
        yield c


def post(client, prompt, token=TOKEN):
    headers = {"x-api-key": token} if token is not None else {}
    return client.post("/v1/ext/check", json={"prompt": prompt}, headers=headers)


def test_refuses_to_start_without_a_token(monkeypatch):
    monkeypatch.delenv("EXTENSION_TOKEN", raising=False)
    with pytest.raises(RuntimeError):
        with TestClient(ext_api.app):
            pass


def test_refuses_to_start_with_a_short_token(monkeypatch):
    monkeypatch.setenv("EXTENSION_TOKEN", "short")
    with pytest.raises(RuntimeError):
        with TestClient(ext_api.app):
            pass


@pytest.mark.parametrize("token", [None, "", "wrong", "t" * 23, "t" * 25])
def test_bad_token_is_rejected(client, token):
    assert post(client, "hello", token).status_code == 401


def test_good_token_works_for_each_action(client):
    assert post(client, "How do I sort a list?").json()["action"] == "allow"
    r = post(client, "Email asha@example.com or call 98765 43210").json()
    assert r["action"] == "redact" and r["preview"] == "Email [EMAIL] or call [PHONE]"
    b = post(client, f"my key is {KEY}").json()
    assert b["action"] == "block" and b["can_send"] is False


def test_same_answer_as_the_main_app(client):
    main = TestClient(main_app)
    for prompt in ["hello", "Email asha@example.com", f"token {KEY}"]:
        a, b = post(client, prompt).json(), main.post("/v1/check", json={"prompt": prompt}).json()
        a.pop("firewall_ms"), b.pop("firewall_ms")
        assert a == b


def test_bad_length_is_422(client):
    assert post(client, "").status_code == 422
    assert post(client, "x" * 8001).status_code == 422


def test_nothing_else_is_exposed(client):
    for path in ["/v1/chat", "/v1/check", "/", "/docs", "/openapi.json", "/redoc"]:
        assert client.post(path, json={"prompt": "hi"}).status_code in (404, 405), path
        assert client.get(path).status_code == 404, path
    assert client.get("/health").status_code == 200


# ---- /v1/ext/chat: the protected chat route ----

@pytest.fixture
def chat_client(monkeypatch):
    monkeypatch.setenv("EXTENSION_TOKEN", TOKEN)
    monkeypatch.setenv("LLM_BACKEND", "fake")   # no real model call
    monkeypatch.setenv("AUDIT", "off")          # no database write
    ext_api._budget._times.clear()
    with TestClient(ext_api.app) as c:
        yield c


def chat(client, prompt, token=TOKEN):
    headers = {"x-api-key": token} if token is not None else {}
    return client.post("/v1/ext/chat", json={"prompt": prompt}, headers=headers)


def test_chat_needs_the_token(chat_client):
    assert chat(chat_client, "hello there", None).status_code == 401
    assert chat(chat_client, "hello there", "wrong").status_code == 401


def test_chat_allow_and_redact(chat_client):
    ok = chat(chat_client, "How do I sort a list?")
    assert ok.status_code == 200 and ok.json()["action"] == "allow" and ok.json()["reply"]
    red = chat(chat_client, "Email asha@example.com please").json()
    assert red["action"] == "redact" and red["kinds"] == ["EMAIL"]
    assert "asha@example.com" not in red["reply"]


def test_chat_blocks_secrets_without_calling_the_model(chat_client):
    r = chat(chat_client, f"my key is {KEY}")
    assert r.status_code == 403 and r.json()["detail"]["kinds"] == ["API_KEY"]


def test_chat_is_capped_even_with_a_valid_token(chat_client, monkeypatch):
    monkeypatch.setenv("EXT_CHAT_PER_MIN", "3")
    codes = [chat(chat_client, "hello there").status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    assert int(chat(chat_client, "hello there").headers["retry-after"]) >= 1


def test_budget_window_slides():
    b = ext_api.ChatBudget()
    assert [b.take(2, now=t) for t in (0, 1, 2)] == [0, 0, 59]
    assert b.take(2, now=61) == 0  # the first call is now older than 60 seconds


def test_token_with_stray_whitespace_still_works(monkeypatch):
    """A secret pasted with a trailing line break or spaces must still match the clean value the extension sends."""
    monkeypatch.setenv("EXTENSION_TOKEN", "  " + TOKEN + "\n")
    with TestClient(ext_api.app) as c:
        assert post(c, "hello there", TOKEN).status_code == 200
        assert post(c, "hello there", "wrong" * 5).status_code == 401
