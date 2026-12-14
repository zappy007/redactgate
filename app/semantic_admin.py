"""Manage the semantic layer's reference library in Postgres (Neon + pgvector).

    python -m app.semantic_admin --load            create the table and store the reference vectors (needs DATABASE_URL)
    python -m app.semantic_admin --count           how many references per label
    python -m app.semantic_admin --query "phone number nine eight seven"   show the 5 nearest references
"""
import argparse
import os

from evals.run_eval import load_refs
from firewall.embedder import FastEmbedder
from firewall.semantic import PgVectorIndex


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage semantic reference vectors.")
    parser.add_argument("--load", action="store_true")
    parser.add_argument("--count", action="store_true")
    parser.add_argument("--query")
    args = parser.parse_args()
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        raise SystemExit("DATABASE_URL is not set.")
    index = PgVectorIndex(dsn)
    if args.load:
        embedder = FastEmbedder()
        refs = load_refs()
        index.init_schema(embedder.dim)
        index.load(refs, embedder.embed([r["form"] for r in refs]))
        print(f"Loaded {len(refs)} reference vectors ({embedder.model_name}, {embedder.dim} numbers each).")
    if args.count:
        import psycopg

        with psycopg.connect(dsn) as conn:
            for label, n in conn.execute("SELECT label, count(*) FROM semantic_refs GROUP BY label ORDER BY label"):
                print(f"{label:<12} {n}")
    if args.query:
        embedder = FastEmbedder()
        for label, sim in index.search(embedder.embed([args.query])[0], 5):
            print(f"{sim:.3f}  {label}")


if __name__ == "__main__":
    main()
