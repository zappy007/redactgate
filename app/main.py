import logging
import time
from functools import lru_cache

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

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


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check used by tests, Nginx and the rolling-update script."""
    return {"status": "ok"}


@app.post("/v1/chat", response_model=ChatResponse)
def chat(request: ChatRequest, llm: LLMClient = Depends(get_llm)) -> ChatResponse:
    start = time.perf_counter()
    result = check(request.prompt)
    firewall_ms = round((time.perf_counter() - start) * 1000, 3)
    kinds = [str(k) for k in result.kinds]

    if result.action is Action.BLOCK:
        raise HTTPException(
            status_code=403,
            detail={
                "action": "block",
                "kinds": kinds,
                "message": "Prompt blocked: it contains secrets such as API keys. Remove them and try again.",
                "firewall_ms": firewall_ms,
            },
        )

    try:
        reply = llm.complete(result.safe_text)
    except LLMError as exc:
        # str(exc) is only the error TYPE (see llm.py), so it is safe to log. Never log the prompt.
        logger.error("LLM call failed: %s", exc)
        raise HTTPException(status_code=502, detail="The LLM provider returned an error. Try again later.")

    return ChatResponse(action=result.action, kinds=kinds, reply=reply, firewall_ms=firewall_ms)
