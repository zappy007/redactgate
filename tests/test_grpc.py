"""gRPC front door: real server on a free port, real client, no mocks."""
import grpc
import pytest
from fastapi.testclient import TestClient

from app.main import MAX_PROMPT_CHARS, app
from grpc_api import redactgate_pb2, redactgate_pb2_grpc
from grpc_api.server import build_server

KEY = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # built at run time, so no key-shaped text is committed


@pytest.fixture
def stub():
    server, port = build_server("127.0.0.1:0")
    server.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    yield redactgate_pb2_grpc.FirewallStub(channel)
    channel.close()
    server.stop(grace=None).wait()


def check(stub, prompt):
    return stub.Check(redactgate_pb2.CheckRequest(prompt=prompt))


def test_allow(stub):
    r = check(stub, "How do I sort a list in Python?")
    assert r.action == "allow" and list(r.kinds) == [] and r.can_send and r.preview == ""


def test_redact_hides_the_values(stub):
    r = check(stub, "Email asha@example.com or call 98765 43210")
    assert r.action == "redact" and list(r.kinds) == ["EMAIL", "PHONE"]
    assert r.preview == "Email [EMAIL] or call [PHONE]" and r.can_send


def test_block_secret(stub):
    r = check(stub, f"my key is {KEY}")
    assert r.action == "block" and list(r.kinds) == ["API_KEY"] and not r.can_send


@pytest.mark.parametrize("prompt", ["", "x" * (MAX_PROMPT_CHARS + 1)])
def test_bad_length_is_invalid_argument(stub, prompt):
    with pytest.raises(grpc.RpcError) as err:
        check(stub, prompt)
    assert err.value.code() == grpc.StatusCode.INVALID_ARGUMENT


def test_same_answer_as_http(stub):
    """The two front doors share one code path, so they must agree."""
    http = TestClient(app)
    for prompt in ["hello", "Email asha@example.com", "call me on nine eight seven six five four three two one zero",
                   f"token {KEY}"]:
        h = http.post("/v1/check", json={"prompt": prompt}).json()
        g = check(stub, prompt)
        assert (g.action, list(g.kinds), g.preview or None, g.can_send, g.message) == \
               (h["action"], h["kinds"], h["preview"], h["can_send"], h["message"])


def test_internal_error_does_not_leak_details(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret detail: asha@example.com")
    monkeypatch.setattr("grpc_api.server.check_draft", boom)
    server, port = build_server("127.0.0.1:0")
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            with pytest.raises(grpc.RpcError) as err:
                redactgate_pb2_grpc.FirewallStub(ch).Check(redactgate_pb2.CheckRequest(prompt="hi"))
        assert err.value.code() == grpc.StatusCode.INTERNAL
        assert "asha" not in (err.value.details() or "")
    finally:
        server.stop(grace=None).wait()
