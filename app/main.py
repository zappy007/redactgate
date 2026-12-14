import logging
import os
import time
import uuid
from functools import lru_cache
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.background import BackgroundTask
from pydantic import BaseModel, Field

from app.audit import AuditLog, AuditRecord, get_audit
from app.llm import DEFAULT_MODEL, GroqClient, LLMClient, LLMError
from app.store import Store, cache_key, get_store
from firewall.pipeline import check
from firewall.policy import Action

logger = logging.getLogger("redactgate")

MAX_PROMPT_CHARS = 8000  # limits cost and protects the regexes from giant inputs

app = FastAPI(title="RedactGate", version="0.2.0")


class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=MAX_PROMPT_CHARS)


class ChatResponse(BaseModel):
    action: Action      # "allow" or "redact" (blocked prompts get a 403 instead)
    kinds: list[str]    # kinds of sensitive data found, never the values
    reply: str          # the LLM's answer
    firewall_ms: float  # time spent inside the firewall only (not the LLM)
    cached: bool = False  # True when the reply came from the Redis cache


@lru_cache
def _groq_client() -> GroqClient:
    return GroqClient()  # created once, then reused for every request


def get_llm() -> LLMClient:
    try:
        return _groq_client()
    except LLMError:
        raise HTTPException(status_code=503, detail="LLM is not configured (GROQ_API_KEY missing)")


@lru_cache
def _semantic():
    """Build the semantic layer once. Off unless SEMANTIC=1. If it cannot start, the app runs without it."""
    if os.environ.get("SEMANTIC") != "1":
        return None
    try:
        from firewall.embedder import FastEmbedder
        from firewall.semantic import MemoryIndex, PgVectorIndex, SemanticDetector

        embedder = FastEmbedder()
        dsn = os.environ.get("DATABASE_URL")
        if dsn:
            pg = PgVectorIndex(dsn)
            index = pg if os.environ.get("SEMANTIC_BACKEND") == "pg" else pg.to_memory()
        else:
            from evals.run_eval import load_refs
            index = MemoryIndex.build(embedder, load_refs())
        return SemanticDetector(embedder, index, float(os.environ.get("SEMANTIC_THRESHOLD", "0.80")))
    except Exception as exc:
        logger.error("semantic layer unavailable: %s", type(exc).__name__)
        return None


def get_semantic():
    return _semantic()


class CheckResponse(BaseModel):
    action: Action          # allow / redact / block
    kinds: list[str]        # kinds found, never the values
    preview: str | None     # the text that WOULD be sent (only when redacting)
    can_send: bool          # False when blocked: the user must edit the message
    message: str            # a short sentence the UI can show
    firewall_ms: float


@app.post("/v1/check", response_model=CheckResponse)
def check_only(request: ChatRequest, semantic=Depends(get_semantic)) -> CheckResponse:
    """Dry run: scan a draft message WITHOUT calling the LLM, so a UI can warn before sending."""
    start = time.perf_counter()
    result = check(request.prompt, semantic=semantic)
    firewall_ms = round((time.perf_counter() - start) * 1000, 3)
    kinds = [str(k) for k in result.kinds]
    if result.action is Action.BLOCK:
        message = "This message contains a secret (such as an API key). Remove it before sending."
    elif result.action is Action.REDACT:
        message = "This message contains personal data. It can be sent with those parts hidden."
    else:
        message = "Nothing sensitive found."
    preview = result.safe_text if result.action is Action.REDACT else None
    return CheckResponse(action=result.action, kinds=kinds, preview=preview,
                         can_send=result.action is not Action.BLOCK, message=message, firewall_ms=firewall_ms)


STATIC_DIR = Path(__file__).parent / "static"


@app.get("/", include_in_schema=False)
def chat_page() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check used by tests, Nginx and the rolling-update script."""
    return {"status": "ok"}


@app.post("/v1/chat", response_model=ChatResponse)
def chat(request: ChatRequest, http: Request, llm: LLMClient = Depends(get_llm),
         audit: AuditLog = Depends(get_audit), store: Store = Depends(get_store),
         semantic=Depends(get_semantic)):
    request_id = uuid.uuid4().hex
    headers = {"x-request-id": request_id}

    # 1. Rate limit first: it is the cheapest way to turn away abuse.
    client_id = http.client.host if http.client else "unknown"
    limit = store.allow(client_id)
    if not limit.allowed:
        rec = AuditRecord(request_id, "rate_limited", [], len(request.prompt), 0.0, None, 429)
        return JSONResponse(status_code=429, headers={**headers, "retry-after": str(limit.retry_after)},
                            background=BackgroundTask(audit.record, rec),
                            content={"detail": "Too many requests. Please slow down and try again shortly."})

    start = time.perf_counter()
    result = check(request.prompt, semantic=semantic)
    firewall_ms = round((time.perf_counter() - start) * 1000, 3)
    kinds = [str(k) for k in result.kinds]

    def log_task(status_code: int, llm_ms: float | None, cache_hit: bool = False) -> BackgroundTask:
        """Audit write runs AFTER the response is sent, so it never slows the user down."""
        rec = AuditRecord(request_id, str(result.action), kinds, len(request.prompt),
                          firewall_ms, llm_ms, status_code, cache_hit)
        return BackgroundTask(audit.record, rec)

    if result.action is Action.BLOCK:
        return JSONResponse(
            status_code=403,
            headers=headers,
            background=log_task(403, None),
            content={"detail": {
                "action": "block",
                "kinds": kinds,
                "message": "Prompt blocked: it contains secrets such as API keys. Remove them and try again.",
                "firewall_ms": firewall_ms,
            }},
        )

    # 2. Cache: the same redacted prompt gets the same stored reply, saving time and Groq quota.
    key = cache_key(getattr(llm, "model", DEFAULT_MODEL), result.safe_text)
    cached_reply = store.cache_get(key)
    if cached_reply is not None:
        body = ChatResponse(action=result.action, kinds=kinds, reply=cached_reply,
                            firewall_ms=firewall_ms, cached=True)
        return JSONResponse(content=body.model_dump(mode="json"), headers=headers,
                            background=log_task(200, None, cache_hit=True))

    llm_start = time.perf_counter()
    try:
        reply = llm.complete(result.safe_text)
    except LLMError as exc:
        # str(exc) is only the error TYPE (see llm.py), so it is safe to log. Never log the prompt.
        logger.error("LLM call failed: %s", exc)
        return JSONResponse(
            status_code=502,
            headers=headers,
            background=log_task(502, round((time.perf_counter() - llm_start) * 1000, 3)),
            content={"detail": "The LLM provider returned an error. Try again later."},
        )
    llm_ms = round((time.perf_counter() - llm_start) * 1000, 3)
    store.cache_set(key, reply)

    body = ChatResponse(action=result.action, kinds=kinds, reply=reply, firewall_ms=firewall_ms)
    return JSONResponse(content=body.model_dump(mode="json"), headers=headers,
                        background=log_task(200, llm_ms))
