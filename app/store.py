"""Redis-backed reply cache and rate limiter (Upstash in production).

Both FAIL OPEN: if Redis is down or slow, requests are still served (no cache, no limit),
and only the error TYPE is logged. Redis is a helper, never a single point of failure.

What is cached: the LLM's reply to the REDACTED prompt, keyed by a sha256 hash of
(model, safe text). The firewall check itself is NOT cached: it takes ~0.1 ms, which is
faster than a network round trip to Redis.
"""
import hashlib
import logging
import os
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Protocol

logger = logging.getLogger("redactgate")

RATE_LIMIT_PER_MIN = int(os.environ.get("RATE_LIMIT_PER_MIN", "30"))
CACHE_TTL_SECONDS = int(os.environ.get("CACHE_TTL_SECONDS", "3600"))  # 0 turns the cache off
WINDOW_SECONDS = 60


@dataclass(frozen=True)
class LimitResult:
    allowed: bool
    retry_after: int  # seconds until the next window (only meaningful when not allowed)


class Store(Protocol):
    def allow(self, client: str) -> LimitResult: ...
    def cache_get(self, key: str) -> str | None: ...
    def cache_set(self, key: str, reply: str) -> None: ...


def cache_key(model: str, safe_text: str) -> str:
    """Hash, so Redis never holds prompt text in its key names."""
    return "reply:" + hashlib.sha256(f"{model}\n{safe_text}".encode()).hexdigest()


class NullStore:
    """Used when REDIS_URL is not set: no caching, no rate limit."""

    def allow(self, client: str) -> LimitResult:
        return LimitResult(True, 0)

    def cache_get(self, key: str) -> str | None:
        return None

    def cache_set(self, key: str, reply: str) -> None:
        pass


class RedisStore:
    def __init__(self, client, limit: int = RATE_LIMIT_PER_MIN, ttl: int = CACHE_TTL_SECONDS, clock=time.time):
        self.r = client
        self.limit, self.ttl, self.clock = limit, ttl, clock

    def allow(self, client: str) -> LimitResult:
        """Fixed-window counter: at most `limit` requests per client per minute."""
        now = int(self.clock())
        window = now // WINDOW_SECONDS
        key = f"rl:{client}:{window}"
        try:
            pipe = self.r.pipeline()          # INCR + EXPIRE are sent together as one transaction
            pipe.incr(key)
            pipe.expire(key, WINDOW_SECONDS * 2)  # old windows clean themselves up
            count = pipe.execute()[0]
        except Exception as exc:
            logger.error("rate limiter unavailable: %s", type(exc).__name__)
            return LimitResult(True, 0)       # fail open
        if count > self.limit:
            return LimitResult(False, WINDOW_SECONDS - now % WINDOW_SECONDS)
        return LimitResult(True, 0)

    def cache_get(self, key: str) -> str | None:
        if self.ttl <= 0:
            return None
        try:
            return self.r.get(key)
        except Exception as exc:
            logger.error("cache read failed: %s", type(exc).__name__)
            return None

    def cache_set(self, key: str, reply: str) -> None:
        if self.ttl <= 0:
            return
        try:
            self.r.set(key, reply, ex=self.ttl)
        except Exception as exc:
            logger.error("cache write failed: %s", type(exc).__name__)


@lru_cache
def _store() -> Store:
    url = os.environ.get("REDIS_URL")
    if not url:
        return NullStore()
    import redis

    client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)
    return RedisStore(client)


def get_store() -> Store:
    return _store()
