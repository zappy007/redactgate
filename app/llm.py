import os
from typing import Protocol

DEFAULT_MODEL = "openai/gpt-oss-20b"  # check current IDs with the Groq /models endpoint


class LLMError(Exception):
    """The LLM could not be reached or returned an error."""


class LLMClient(Protocol):
    """Anything with a complete(prompt) -> str method can be used as the LLM.

    The real app uses GroqClient; tests use a fake one, so they cost nothing.
    """

    def complete(self, prompt: str) -> str: ...


class GroqClient:
    def __init__(self, api_key: str | None = None, model: str | None = None):
        from groq import Groq  # imported here so tests never need the package configured

        key = api_key or os.environ.get("GROQ_API_KEY")
        if not key:
            raise LLMError("GROQ_API_KEY is not set")
        self.model = model or os.environ.get("GROQ_MODEL", DEFAULT_MODEL)
        self._client = Groq(api_key=key)

    def complete(self, prompt: str) -> str:
        try:
            response = self._client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
            )
        except Exception as exc:
            # Only the error TYPE is kept: the message could echo request details.
            raise LLMError(f"Groq request failed: {type(exc).__name__}") from exc
        return response.choices[0].message.content or ""
