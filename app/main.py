import logging
import time
import uuid
from functools import lru_cache
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from starlette.background import BackgroundTask
from pydantic import BaseModel, Field

from app.audit import AuditLog, AuditRecord, get_audit
from app.llm import GroqClient, LLMClient, LLMError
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


@lru_cache
def _groq_client() -> GroqClient:
    return GroqClient()  # created once, then reused for every request


def get_llm() -> LLMClient:
    try:
        return _groq_client()
    except LLMError:
        raise HTTPException(status_code=503, detail="LLM is not configured (GROQ_API_KEY missing)")


class CheckResponse(BaseModel):
    action: Action          # allow / redact / block
    kinds: list[str]        # kinds found, never the values
    preview: str | None     # the text that WOULD be sent (only when redacting)
    can_send: bool          # False when blocked: the user must edit the message
    message: str            # a short sentence the UI can show
    firewall_ms: float


@app.post("/v1/check", response_model=CheckResponse)
def check_only(request: ChatRequest) -> CheckResponse:
    """Dry run: scan a draft message WITHOUT calling the LLM, so a UI can warn before sending."""
    start = time.perf_counter()
    result = check(request.prompt)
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
def chat(request: ChatRequest, llm: LLMClient = Depends(get_llm),
         audit: AuditLog = Depends(get_audit)):
    request_id = uuid.uuid4().hex
    start = time.perf_counter()
    result = check(request.prompt)
    firewall_ms = round((time.perf_counter() - start) * 1000, 3)
    kinds = [str(k) for k in result.kinds]

    def log_task(status_code: int, llm_ms: float | None) -> BackgroundTask:
        """Audit write runs AFTER the response is sent, so it never slows the user down."""
        rec = AuditRecord(request_id, str(result.action), kinds, len(request.prompt),
                          firewall_ms, llm_ms, status_code)
        return BackgroundTask(audit.record, rec)

    headers = {"x-request-id": request_id}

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

    body = ChatResponse(action=result.action, kinds=kinds, reply=reply, firewall_ms=firewall_ms)
    return JSONResponse(content=body.model_dump(mode="json"), headers=headers,
                        background=log_task(200, llm_ms))
