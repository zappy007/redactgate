import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditRecord, NullAudit, PostgresAudit, get_audit
from app.llm import LLMError
from app.main import app, get_llm
from tests.conftest import REAL_DATABASE_URL


class FakeAudit:
    def __init__(self):
        self.records = []

    def record(self, rec):
        self.records.append(rec)


class FakeLLM:
    def complete(self, prompt):
        return "fake reply"


class BrokenLLM:
    def complete(self, prompt):
        raise LLMError("Groq request failed: NotFoundError")


@pytest.fixture
def audit_fake():
    fake = FakeAudit()
    app.dependency_overrides[get_audit] = lambda: fake
    app.dependency_overrides[get_llm] = lambda: FakeLLM()
    yield fake
    app.dependency_overrides.clear()


def test_without_database_url_audit_is_a_noop():
    assert isinstance(get_audit(), NullAudit)


def test_redacted_request_is_audited_without_the_prompt(audit_fake):
    r = TestClient(app).post("/v1/chat", json={"prompt": "Email asha@example.com please"})
    assert r.status_code == 200
    (rec,) = audit_fake.records
    assert (rec.action, rec.kinds, rec.status_code) == ("redact", ["EMAIL"], 200)
    assert rec.prompt_chars == len("Email asha@example.com please")
    assert rec.llm_ms is not None and rec.request_id == r.headers["x-request-id"]
    assert "asha@example.com" not in repr(rec)


def test_blocked_request_is_audited_and_has_no_llm_time(audit_fake):
    r = TestClient(app).post("/v1/chat", json={"prompt": "key ghp_" + "a" * 36})
    assert r.status_code == 403
    (rec,) = audit_fake.records
    assert (rec.action, rec.kinds, rec.status_code, rec.llm_ms) == ("block", ["API_KEY"], 403, None)
    assert "ghp_" not in repr(rec)


def test_llm_failure_is_audited_as_502(audit_fake):
    app.dependency_overrides[get_llm] = lambda: BrokenLLM()
    r = TestClient(app).post("/v1/chat", json={"prompt": "hello"})
    assert r.status_code == 502
    assert audit_fake.records[0].status_code == 502


def test_audit_write_failure_never_breaks_the_request(caplog):
    broken = PostgresAudit("postgresql://nobody:secret-pw@127.0.0.1:1/none")
    broken.record(AuditRecord("rid", "allow", [], 5, 0.1, 1.0, 200))  # must not raise
    assert "audit write failed" in caplog.text
    assert "secret-pw" not in caplog.text


@pytest.mark.skipif(not (os.environ.get("RUN_DB_TESTS") and REAL_DATABASE_URL),
                    reason="opt-in: set RUN_DB_TESTS=1 and DATABASE_URL")
def test_real_database_round_trip():
    import psycopg

    db = PostgresAudit(REAL_DATABASE_URL)
    db.init_schema()
    rid = "test-" + uuid.uuid4().hex
    db.record(AuditRecord(rid, "redact", ["EMAIL", "PHONE"], 42, 0.11, 12.5, 200))
    with psycopg.connect(REAL_DATABASE_URL) as conn:
        row = conn.execute("SELECT action, kinds, prompt_chars, status_code FROM audit_log WHERE request_id = %s",
                           (rid,)).fetchone()
        conn.execute("DELETE FROM audit_log WHERE request_id = %s", (rid,))
    assert row == ("redact", ["EMAIL", "PHONE"], 42, 200)
