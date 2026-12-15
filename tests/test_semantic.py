import os

import numpy as np
import pytest
from fastapi.testclient import TestClient

from app import main
from app.main import app, get_semantic
from firewall.embedder import HashingEmbedder
from firewall.findings import Kind
from firewall.pipeline import check
from tests.conftest import REAL_DATABASE_URL
from firewall.semantic import (MemoryIndex, PgVectorIndex, SemanticDetector, find_candidates, findings_from,
                               vector_literal, vote)


class ToyEmbedder:
    """Three directions only: 'phone-like', 'email-like', everything else. Makes every test predictable."""
    dim = 3

    def embed(self, texts):
        rows = []
        for t in texts:
            low = t.lower()
            rows.append([1, 0, 0] if "phone" in low else [0, 1, 0] if ("email" in low or "dot" in low) else [0, 0, 1])
        return np.array(rows, dtype=np.float32)


REFS = [{"label": "PHONE", "form": "phone number x"}, {"label": "EMAIL", "form": "email x dot y"},
        {"label": "NONE", "form": "order number x"}]


def toy_detector(threshold=0.8):
    e = ToyEmbedder()
    return SemanticDetector(e, MemoryIndex.build(e, REFS), threshold)


# ------------------------------------------------------------------ cutting out suspicious runs
def test_ordinary_prose_has_no_candidates():
    for text in ["How do I sort a list in Python?", "I have a dog and a cat.", "Write a poem about the sea"]:
        assert find_candidates(text) == []


def test_spelled_digits_become_one_candidate_with_context():
    text = "my phone number is nine eight seven six five four three two one zero please"
    (c,) = find_candidates(text)
    assert text[c.start:c.end] == "nine eight seven six five four three two one zero"
    assert c.text.startswith("my phone number is")


def test_long_unicode_digit_token_is_a_candidate():
    (c,) = find_candidates("phone ①②③④⑤⑥⑦⑧⑨⓪")
    assert c.text.startswith("phone")


def test_spaced_single_characters_are_a_candidate():
    assert find_candidates("key = s k - p r o j - a b c") != []


# ------------------------------------------------------------------ voting and indexes
def test_vote_picks_the_label_with_the_most_similarity():
    assert vote([("PHONE", 0.9), ("NONE", 0.5), ("NONE", 0.4)])[0] == "PHONE"
    assert vote([("PHONE", 0.9), ("NONE", 0.85), ("NONE", 0.8)])[0] == "NONE"


def test_memory_index_returns_nearest_first():
    idx = MemoryIndex.build(ToyEmbedder(), REFS)
    top = idx.search(np.array([1, 0, 0], dtype=np.float32), k=2)
    assert top[0] == ("PHONE", 1.0) and len(top) == 2


def test_hashing_embedder_is_deterministic_and_unit_length():
    e = HashingEmbedder()
    a, b = e.embed(["phone 123"]), e.embed(["phone 123"])
    assert np.allclose(a, b) and abs(float(np.linalg.norm(a[0])) - 1.0) < 1e-5


def test_pgvector_sql_and_literal():
    assert vector_literal(np.array([0.5, -1.0], dtype=np.float32)) == "[0.500000,-1.000000]"
    assert "<=>" in PgVectorIndex.SEARCH and "LIMIT" in PgVectorIndex.SEARCH
    assert "vector_cosine_ops" in PgVectorIndex.SCHEMA and "{dim}" in PgVectorIndex.SCHEMA
    with pytest.raises(ValueError):
        PgVectorIndex("postgresql://x", table="refs; DROP TABLE audit_log")


# ------------------------------------------------------------------ detector and pipeline
def test_detector_flags_a_run_the_neighbours_call_sensitive():
    text = "my phone ①②③④⑤⑥⑦⑧⑨⓪"
    (f,) = toy_detector().find(text)
    assert f.kind is Kind.PHONE and text[f.start:f.end] == "①②③④⑤⑥⑦⑧⑨⓪"


def test_detector_ignores_runs_that_look_like_a_known_harmless_pattern():
    assert toy_detector().find("order number 12345678901234567890") == []


def test_threshold_controls_how_strict_the_layer_is():
    scored = toy_detector().score("phone ①②③④⑤⑥⑦")
    assert findings_from("phone ①②③④⑤⑥⑦", scored, 0.99)
    assert not findings_from("phone x", [(find_candidates("phone 1 2 3 4")[0], "PHONE", 0.5)], 0.9)


def test_pipeline_redacts_what_only_the_semantic_layer_saw():
    text = "my phone ①②③④⑤⑥⑦⑧⑨⓪ now"
    assert check(text).action.value == "allow"                       # regexes alone are blind to it
    result = check(text, semantic=toy_detector())
    assert result.action.value == "redact" and result.safe_text == "my phone [PHONE] now"


def test_semantic_never_double_counts_what_regex_already_found():
    result = check("my phone 98765 43210 please", semantic=toy_detector())
    assert result.safe_text == "my phone [PHONE] please"


def test_api_check_uses_the_semantic_layer_when_provided():
    app.dependency_overrides[get_semantic] = lambda: toy_detector()
    try:
        r = TestClient(app).post("/v1/check", json={"prompt": "my phone ①②③④⑤⑥⑦⑧⑨⓪"})
    finally:
        app.dependency_overrides.clear()
    assert r.json()["action"] == "redact" and r.json()["kinds"] == ["PHONE"]


# ------------------------------------------------------------------ start-up behaviour
def test_semantic_is_off_by_default():
    assert get_semantic() is None


def test_app_runs_without_the_layer_if_it_cannot_start(monkeypatch, caplog):
    monkeypatch.setenv("SEMANTIC", "1")
    monkeypatch.setattr("firewall.embedder.FastEmbedder", lambda *a, **k: (_ for _ in ()).throw(OSError("no model")))
    main._semantic.cache_clear()
    assert get_semantic() is None
    assert "semantic layer unavailable: OSError" in caplog.text


@pytest.mark.skipif(not (os.environ.get("RUN_PGVECTOR_TESTS") and os.environ.get("DATABASE_URL")),
                    reason="opt-in: needs Neon with pgvector")
def test_real_pgvector_round_trip():
    import uuid

    idx = PgVectorIndex(REAL_DATABASE_URL, table="semantic_test_" + uuid.uuid4().hex[:8])  # never touches the real table
    try:
        idx.init_schema(3)
        idx.load(REFS, ToyEmbedder().embed([r["form"] for r in REFS]))
        assert idx.search(np.array([1, 0, 0], dtype=np.float32), 1)[0][0] == "PHONE"
        assert len(idx.to_memory().labels) == 3
    finally:
        idx.drop()


# ------------------------------------------------------------------ pgvector connection reuse (no real database)
class FakeConn:
    def __init__(self, fail_first=False):
        self.closed, self.calls, self.fail_first = False, 0, fail_first

    def execute(self, sql, params):
        import psycopg
        self.calls += 1
        if self.fail_first and self.calls == 1:
            raise psycopg.OperationalError("server closed the connection")
        return self

    def fetchall(self):
        return [("PHONE", 0.9)]

    def close(self):
        self.closed = True


def test_pgvector_reuses_one_connection(monkeypatch):
    import psycopg
    opened = []

    def fake_connect(dsn, **kw):
        opened.append(kw)
        return FakeConn()

    monkeypatch.setattr(psycopg, "connect", fake_connect)
    idx = PgVectorIndex("postgresql://x")
    vec = np.array([1.0, 0.0], dtype=np.float32)
    for _ in range(5):
        assert idx.search(vec) == [("PHONE", 0.9)]
    assert len(opened) == 1 and opened[0]["autocommit"] is True      # one login, not five


def test_pgvector_reconnects_once_when_the_server_drops_the_connection(monkeypatch):
    import psycopg
    conns = [FakeConn(fail_first=True), FakeConn()]
    monkeypatch.setattr(psycopg, "connect", lambda dsn, **kw: conns.pop(0))
    idx = PgVectorIndex("postgresql://x")
    assert idx.search(np.array([1.0, 0.0], dtype=np.float32)) == [("PHONE", 0.9)]
    assert conns == []                                              # both connections were used


def test_pgvector_gives_up_after_one_retry(monkeypatch):
    import psycopg
    monkeypatch.setattr(psycopg, "connect", lambda dsn, **kw: FakeConn(fail_first=True))
    idx = PgVectorIndex("postgresql://x")
    with pytest.raises(psycopg.OperationalError):
        idx.search(np.array([1.0, 0.0], dtype=np.float32))
