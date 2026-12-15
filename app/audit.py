"""Audit log: one row per /v1/chat request, stored in Postgres (Neon).

PRIVACY RULE: a row holds NO prompt text and NO sensitive values. Only the action,
the KINDS of data found, the prompt LENGTH, timings, the status code and a request id.
A log that stored prompts would simply be a new place for the data to leak.

Run from the repo root:
    python -m app.audit --init       create the table (safe to run again)
    python -m app.audit --summary    print counts per action
"""
import argparse
import logging
import os
from dataclasses import dataclass
from functools import lru_cache
from typing import Protocol

logger = logging.getLogger("redactgate")

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id           bigserial PRIMARY KEY,
    created_at   timestamptz NOT NULL DEFAULT now(),
    request_id   text NOT NULL,
    action       text NOT NULL,
    kinds        text[] NOT NULL DEFAULT '{}',
    prompt_chars integer NOT NULL,
    firewall_ms  real NOT NULL,
    llm_ms       real,
    status_code  integer NOT NULL,
    cache_hit    boolean NOT NULL DEFAULT false
);
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS cache_hit boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS audit_log_created_at_idx ON audit_log (created_at);
"""

INSERT = """
INSERT INTO audit_log (request_id, action, kinds, prompt_chars, firewall_ms, llm_ms, status_code, cache_hit)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
"""


@dataclass(frozen=True)
class AuditRecord:
    request_id: str
    action: str            # "allow" / "redact" / "block" / "rate_limited"
    kinds: list[str]       # kinds only, never values
    prompt_chars: int      # length only, never the text
    firewall_ms: float
    llm_ms: float | None   # None when the LLM was never called
    status_code: int
    cache_hit: bool = False


class AuditLog(Protocol):
    def record(self, rec: AuditRecord) -> None: ...


class NullAudit:
    """Used when DATABASE_URL is not set: the app still works, nothing is stored."""

    def record(self, rec: AuditRecord) -> None:
        pass


class PostgresAudit:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def init_schema(self) -> None:
        import psycopg

        with psycopg.connect(self.dsn) as conn:
            conn.execute(SCHEMA)

    def record(self, rec: AuditRecord) -> None:
        """Write one row. An audit failure must NEVER break the user's request."""
        try:
            import psycopg

            with psycopg.connect(self.dsn, connect_timeout=5) as conn:
                conn.execute(INSERT, (rec.request_id, rec.action, rec.kinds, rec.prompt_chars,
                                      rec.firewall_ms, rec.llm_ms, rec.status_code, rec.cache_hit))
        except Exception as exc:
            # Only the error TYPE is logged: the message could contain the connection string.
            logger.error("audit write failed: %s", type(exc).__name__)

    def summary(self) -> list[tuple[str, int]]:
        import psycopg

        with psycopg.connect(self.dsn) as conn:
            return conn.execute("SELECT action, count(*) FROM audit_log GROUP BY action ORDER BY action").fetchall()


@lru_cache
def _audit() -> AuditLog:
    dsn = os.environ.get("DATABASE_URL")
    if os.environ.get("AUDIT") == "off":  # load tests: do not write a Neon row for every request
        return NullAudit()
    return PostgresAudit(dsn) if dsn else NullAudit()


def get_audit() -> AuditLog:
    return _audit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage the audit log table.")
    parser.add_argument("--init", action="store_true", help="create the table")
    parser.add_argument("--summary", action="store_true", help="print row counts per action")
    args = parser.parse_args()
    audit = _audit()
    if not isinstance(audit, PostgresAudit):
        raise SystemExit("DATABASE_URL is not set.")
    if args.init:
        audit.init_schema()
        print("audit_log table is ready.")
    if args.summary:
        rows = audit.summary()
        print("action  count")
        for action, count in rows:
            print(f"{action:<7} {count}")
        if not rows:
            print("(no rows yet)")


if __name__ == "__main__":
    main()
