"""A small, locked-down server for the browser extension.

Why a separate app? To let the extension reach your Codespace, one port must be Public. The main app also has
/v1/chat (which spends your Groq quota), so it must stay Private. This app exposes ONLY:

    POST /v1/ext/check   dry run: what would the firewall do? (needs the secret token in the x-api-key header)
    POST /v1/ext/chat    firewall, then the model (token + a hard cap on chats per minute, see below)
    GET  /health

Run:  EXTENSION_TOKEN=<16+ random characters> SEMANTIC=1 uvicorn app.ext_api:app --port 8001
It refuses to start without a token. It never stores or logs the prompt. Only /v1/ext/chat calls the model, and it is capped (EXT_CHAT_PER_MIN, default 20 a minute
in total) so a leaked token cannot run up your model bill.
"""
import hmac
import logging
import os
import threading
import time
from collections import deque
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from fastapi.concurrency import run_in_threadpool

from app.main import ChatRequest, ChatResponse, CheckResponse, chat, get_semantic
from firewall.service import check_draft

logger = logging.getLogger("redactgate.ext")

MIN_TOKEN_CHARS = 16


@asynccontextmanager
async def lifespan(app: FastAPI):
    if len(_token()) < MIN_TOKEN_CHARS:
        raise RuntimeError(f"EXTENSION_TOKEN must be set to at least {MIN_TOKEN_CHARS} characters")
    await run_in_threadpool(get_semantic)  # load the embedding model before taking traffic
    yield


# No /docs, /redoc or /openapi.json: nothing extra is exposed on a public port.
app = FastAPI(title="RedactGate extension API", version="0.1.0", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


def _token() -> str:
    """The secret, with stray spaces or line breaks removed (they sneak in when a secret is pasted)."""
    return os.environ.get("EXTENSION_TOKEN", "").strip()


def require_token(x_api_key: str | None = Header(default=None)) -> None:
    expected = _token()
    # compare_digest takes the same time however many characters match, so the token cannot be guessed bit by bit
    if not expected or not x_api_key or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="invalid token")


class ChatBudget:
    """A hard cap on model calls, kept in this process (so it works even without Redis): at most `limit` chats in
    any 60 seconds, for everyone together. If the token ever leaked, this is what bounds the damage."""

    def __init__(self):
        self._times: deque[float] = deque()
        self._lock = threading.Lock()

    def take(self, limit: int, now: float | None = None) -> int:
        """Returns 0 if allowed, otherwise the seconds to wait."""
        now = time.monotonic() if now is None else now
        with self._lock:
            while self._times and now - self._times[0] >= 60:
                self._times.popleft()
            if len(self._times) >= limit:
                return max(1, int(60 - (now - self._times[0])) + 1)
            self._times.append(now)
            return 0


_budget = ChatBudget()


def chat_budget():
    limit = int(os.environ.get("EXT_CHAT_PER_MIN", "20"))
    wait = _budget.take(limit)
    if wait:
        raise HTTPException(status_code=429, headers={"retry-after": str(wait)},
                            detail="Too many chats. Please slow down and try again shortly.")


# The same handler as the main app's /v1/chat (firewall, cache, audit, model), behind the token and the cap.
app.add_api_route("/v1/ext/chat", chat, methods=["POST"], response_model=ChatResponse,
                  dependencies=[Depends(require_token), Depends(chat_budget)])


@app.post("/v1/ext/check", response_model=CheckResponse, dependencies=[Depends(require_token)])
def ext_check(request: ChatRequest, semantic=Depends(get_semantic)) -> CheckResponse:
    draft = check_draft(request.prompt, semantic=semantic)
    return CheckResponse(action=draft.action, kinds=draft.kinds, preview=draft.preview,
                         can_send=draft.can_send, message=draft.message, firewall_ms=draft.firewall_ms)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
