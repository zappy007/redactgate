"""gRPC front door: the same dry-run check as POST /v1/check.

Run it:  python -m grpc_api.server        (listens on 127.0.0.1:50051 unless GRPC_ADDR is set)

It never logs or stores the prompt. Like the HTTP API, it never skips the firewall.
"""
import logging
import os
import signal
from concurrent import futures

import grpc

from app.main import MAX_PROMPT_CHARS, get_semantic
from firewall.service import check_draft
from grpc_api import redactgate_pb2, redactgate_pb2_grpc

logger = logging.getLogger("redactgate.grpc")

MAX_MESSAGE_BYTES = 64 * 1024  # a prompt is at most 8,000 characters; this leaves room for UTF-8


class FirewallService(redactgate_pb2_grpc.FirewallServicer):
    def __init__(self, semantic=None):
        self._semantic = semantic

    def Check(self, request, context):
        prompt = request.prompt
        if not prompt or len(prompt) > MAX_PROMPT_CHARS:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT,
                          f"prompt must be 1 to {MAX_PROMPT_CHARS} characters")
        try:
            draft = check_draft(prompt, semantic=self._semantic)
        except Exception as exc:
            # Log only the error TYPE, never the prompt. The caller gets no internal details.
            logger.error("check failed: %s", type(exc).__name__)
            context.abort(grpc.StatusCode.INTERNAL, "internal error")
        return redactgate_pb2.CheckReply(
            action=str(draft.action), kinds=draft.kinds, preview=draft.preview or "",
            can_send=draft.can_send, message=draft.message, firewall_ms=draft.firewall_ms)


def build_server(address: str = "127.0.0.1:0", semantic=None, workers: int = 8):
    """Create (but do not start) a server. Returns (server, bound_port). Port 0 picks a free port (tests)."""
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=workers),
        options=[("grpc.max_receive_message_length", MAX_MESSAGE_BYTES)],
    )
    redactgate_pb2_grpc.add_FirewallServicer_to_server(FirewallService(semantic), server)
    port = server.add_insecure_port(address)  # no TLS: keep it on localhost or a private network
    if port == 0:
        raise RuntimeError(f"could not bind {address}")
    return server, port


def serve() -> None:
    logging.basicConfig(level=logging.INFO)
    semantic = get_semantic()  # load the embedding model BEFORE opening the port, like the HTTP app does
    address = os.environ.get("GRPC_ADDR", "127.0.0.1:50051")
    server, _ = build_server(address, semantic)
    server.start()
    logger.info("gRPC firewall listening on %s (semantic layer: %s)", address, "on" if semantic else "off")

    def shut_down(*_):
        server.stop(grace=10)  # lets requests that are already running finish, like the HTTP replicas

    signal.signal(signal.SIGTERM, shut_down)
    signal.signal(signal.SIGINT, shut_down)
    server.wait_for_termination()


if __name__ == "__main__":
    serve()
