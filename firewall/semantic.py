"""Semantic layer: catch disguised values by MEANING, after the regexes and the normaliser have had their turn.

How it works (the "RAG" idea, in small):
  1. A library of reference examples is stored as vectors: disguised values labelled with their kind
     (PHONE, EMAIL, ...) plus look-alikes labelled NONE (order ids, dates, versions...).
  2. For a new prompt we cut out suspicious runs of text, turn each into a vector, and look up its
     nearest reference examples (k nearest neighbours).
  3. If the nearest examples vote for a sensitive kind with similarity above a threshold -> a finding.
Only runs that pass a cheap "gate" are embedded, so ordinary prompts cost almost nothing.
"""
import re
import threading
import unicodedata
from dataclasses import dataclass
from typing import Protocol

import numpy as np

from firewall.embedder import Embedder
from firewall.findings import Finding, Kind
from firewall.normalise import DIGIT_WORDS

NONE_LABEL = "NONE"
CONTEXT_TOKENS = 4          # words before a suspicious run that are kept as context ("my phone number is ...")
MAX_GAP = 3                 # filler words allowed inside one run
TOKEN_RE = re.compile(r"\S+")
EMAIL_HINT_RE = re.compile(r"(?i)@|＠|\[at\]|\(at\)|\(@\)|&#64;|\bat\b|\bdot\b|\(dot\)|\[dot\]")
JOINER_CHARS = "​‌‍⁠﻿"


def _numeric_chars(token: str) -> int:
    return sum(1 for c in token if unicodedata.category(c).startswith("N"))


def _is_long_blob(token: str) -> bool:
    core = [c for c in token if c.isalnum()]
    return len(token) >= 16 and len(core) >= 0.9 * len(token)


@dataclass(frozen=True)
class Candidate:
    start: int
    end: int
    context_start: int   # where the text sent to the embedder begins (a few words of context)
    text: str            # what is embedded


def find_candidates(text: str) -> list[Candidate]:
    """Cut out runs of 'value-like' words. Cheap: no model involved."""
    tokens = [(m.start(), m.end(), m.group(0).strip(JOINER_CHARS)) for m in TOKEN_RE.finditer(text)]
    n = len(tokens)
    flags = [False] * n
    singles = [len(t[2]) == 1 for t in tokens]
    for i, (_, _, tok) in enumerate(tokens):
        low = tok.lower().strip(".,;:!?")
        flags[i] = (_numeric_chars(tok) > 0 or low in DIGIT_WORDS or _is_long_blob(tok)
                    or bool(EMAIL_HINT_RE.search(tok)) and low not in ("at",))
    i = 0
    while i < n:  # four or more single characters in a row ("s k - p r o") count as value-like
        j = i
        while j < n and singles[j]:
            j += 1
        if j - i >= 4:
            for k in range(i, j):
                flags[k] = True
        i = max(j, i + 1)
    runs, i = [], 0
    while i < n:
        if not flags[i]:
            i += 1
            continue
        first = last = i
        j = i + 1
        while j < n and j - last <= MAX_GAP + 1:
            if flags[j]:
                last = j
            j += 1
        runs.append((first, last))
        i = last + 1
    out = []
    for first, last in runs:
        count = sum(flags[first:last + 1])
        strong = any(_is_long_blob(tokens[k][2]) or _numeric_chars(tokens[k][2]) >= 6 or EMAIL_HINT_RE.search(tokens[k][2])
                     for k in range(first, last + 1))
        if count < 2 and not strong:
            continue
        ctx = max(0, first - CONTEXT_TOKENS)
        out.append(Candidate(tokens[first][0], tokens[last][1], tokens[ctx][0], text[tokens[ctx][0]:tokens[last][1]]))
    return out


# --------------------------------------------------------------------------- indexes
class Index(Protocol):
    def search(self, vec: np.ndarray, k: int) -> list[tuple[str, float]]: ...


class MemoryIndex:
    """All reference vectors in RAM: one matrix product per lookup, no network. The fast path."""

    def __init__(self, labels: list[str], vectors: np.ndarray):
        self.labels, self.vectors = labels, vectors

    @classmethod
    def build(cls, embedder: Embedder, refs: list[dict]) -> "MemoryIndex":
        return cls([r["label"] for r in refs], embedder.embed([r["form"] for r in refs]))

    def search(self, vec: np.ndarray, k: int = 5) -> list[tuple[str, float]]:
        sims = self.vectors @ vec
        top = np.argsort(-sims)[:k]
        return [(self.labels[i], float(sims[i])) for i in top]


def vector_literal(vec: np.ndarray) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in vec) + "]"


class PgVectorIndex:
    """The same lookup done inside Postgres with the pgvector extension (Neon). Slower: it is a network round trip."""

    SCHEMA = """
    CREATE EXTENSION IF NOT EXISTS vector;
    CREATE TABLE IF NOT EXISTS {table} (
        id bigserial PRIMARY KEY,
        label text NOT NULL,
        form text NOT NULL,
        embedding vector({dim}) NOT NULL
    );
    CREATE INDEX IF NOT EXISTS {table}_hnsw ON {table} USING hnsw (embedding vector_cosine_ops);
    """
    SEARCH = ("SELECT label, 1 - (embedding <=> %s::vector) FROM {table} "
              "ORDER BY embedding <=> %s::vector LIMIT %s")

    def __init__(self, dsn: str, table: str = "semantic_refs"):
        if not table.replace("_", "").isalnum():
            raise ValueError("table name must be letters, digits and underscores")
        self.dsn, self.table = dsn, table
        self._conn = None  # one connection, opened on first search and reused (a new login to Neon costs ~0.4 s)
        self._lock = threading.Lock()

    def init_schema(self, dim: int) -> None:
        import psycopg

        with psycopg.connect(self.dsn) as conn:
            conn.execute(self.SCHEMA.format(table=self.table, dim=dim))

    def load(self, refs: list[dict], vectors: np.ndarray) -> None:
        import psycopg

        with psycopg.connect(self.dsn) as conn:
            conn.execute(f"TRUNCATE {self.table}")
            with conn.cursor() as cur:
                cur.executemany(f"INSERT INTO {self.table} (label, form, embedding) VALUES (%s, %s, %s::vector)",
                                [(r["label"], r["form"], vector_literal(v)) for r, v in zip(refs, vectors)])

    def _connection(self):
        import psycopg

        if self._conn is None or self._conn.closed:
            self._conn = psycopg.connect(self.dsn, connect_timeout=5, autocommit=True)
        return self._conn

    def search(self, vec: np.ndarray, k: int = 5) -> list[tuple[str, float]]:
        import psycopg

        lit = vector_literal(vec)
        sql = self.SEARCH.format(table=self.table)
        with self._lock:
            for attempt in (1, 2):  # Neon closes idle connections: reconnect once, then give up
                try:
                    rows = self._connection().execute(sql, (lit, lit, k)).fetchall()
                    break
                except psycopg.OperationalError:
                    self.close()
                    if attempt == 2:
                        raise
        return [(label, float(sim)) for label, sim in rows]

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def drop(self) -> None:
        import psycopg

        with psycopg.connect(self.dsn) as conn:
            conn.execute(f"DROP TABLE IF EXISTS {self.table}")

    def to_memory(self) -> MemoryIndex:
        """Read every reference vector back into RAM (done once at start-up)."""
        import psycopg

        with psycopg.connect(self.dsn) as conn:
            rows = conn.execute(f"SELECT label, embedding::text FROM {self.table} ORDER BY id").fetchall()
        vectors = np.array([[float(x) for x in r[1].strip("[]").split(",")] for r in rows], dtype=np.float32)
        return MemoryIndex([r[0] for r in rows], vectors)


# --------------------------------------------------------------------------- detector
def vote(neighbours: list[tuple[str, float]]) -> tuple[str, float]:
    """Weighted k-nearest-neighbour vote -> (winning label, best similarity among its voters)."""
    scores: dict[str, float] = {}
    best: dict[str, float] = {}
    for label, sim in neighbours:
        scores[label] = scores.get(label, 0.0) + max(sim, 0.0)
        best[label] = max(best.get(label, -1.0), sim)
    winner = max(scores, key=scores.get)
    return winner, best[winner]


class SemanticDetector:
    def __init__(self, embedder: Embedder, index: Index, threshold: float = 0.80, k: int = 5):
        self.embedder, self.index, self.threshold, self.k = embedder, index, threshold, k

    def score(self, text: str, skip=()) -> list[tuple[Candidate, str, float]]:
        """For every suspicious run: (run, winning label, similarity). No threshold applied yet.

        `skip` = findings the exact detectors already made: runs overlapping them are not embedded (saves time).
        """
        cands = [c for c in find_candidates(text) if not any(c.start < f.end and f.start < c.end for f in skip)]
        if not cands:
            return []
        vecs = self.embedder.embed([c.text for c in cands])
        return [(c, *vote(self.index.search(v, self.k))) for c, v in zip(cands, vecs)]

    def find(self, text: str, skip=()) -> list[Finding]:
        return findings_from(text, self.score(text, skip), self.threshold)


def findings_from(text: str, scored, threshold: float) -> list[Finding]:
    out = []
    for cand, label, sim in scored:
        if label != NONE_LABEL and sim >= threshold:
            out.append(Finding(Kind(label), cand.start, cand.end, text[cand.start:cand.end]))
    return out
