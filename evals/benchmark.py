"""Latency benchmark: how long does the FIREWALL take per prompt? (No LLM, no HTTP: only check().)

Four configurations are timed, so you can see what each layer costs:
  regex            exact detectors only
  +normalise       plus the disguise-removal layer
  +semantic        plus embeddings, reference vectors held in RAM
  +semantic (pg)   plus embeddings, nearest-neighbour search done inside Postgres (a network round trip)

Method: warm-up calls first (not counted), then N timed calls cycling through the eval prompts, repeated
several times. Each run's p50 / p95 / p99 is computed with the nearest-rank method; the report shows the
MEDIAN of the repeated runs so one noisy moment does not decide the result.

Run:  python -m evals.benchmark                 (add --pg to include the Postgres backend)
"""
import argparse
import json
import math
import os
import platform
import random
import resource
import statistics
import subprocess
import time
from pathlib import Path

from evals.run_eval import DATASET, build_detector, git_commit, load_dataset
from firewall.pipeline import check

OUT = Path("results") / "benchmark.json"


def percentile(sorted_ms: list[float], p: float) -> float:
    """Nearest-rank percentile: the smallest value that at least p% of the values do not exceed."""
    k = max(1, math.ceil(p / 100 * len(sorted_ms)))
    return sorted_ms[k - 1]


def summarise(ms: list[float]) -> dict:
    s = sorted(ms)
    total_s = sum(s) / 1000
    return {"calls": len(s), "mean_ms": round(sum(s) / len(s), 4), "p50_ms": round(percentile(s, 50), 4),
            "p95_ms": round(percentile(s, 95), 4), "p99_ms": round(percentile(s, 99), 4),
            "max_ms": round(s[-1], 4), "calls_per_sec": round(len(s) / total_s) if total_s else None}


class CountingEmbedder:
    """Wraps an embedder and counts how often the model is actually used."""

    def __init__(self, inner):
        self.inner, self.calls = inner, 0
        self.dim = inner.dim

    def embed(self, texts):
        self.calls += 1
        return self.inner.embed(texts)


def time_calls(fn, texts: list[str], n_calls: int, warmup: int, counter=None):
    """Returns [(ms, used_embedder)] for n_calls timed calls."""
    for i in range(warmup):
        fn(texts[i % len(texts)])
    out = []
    for i in range(n_calls):
        text = texts[i % len(texts)]
        before = counter.calls if counter else 0
        t0 = time.perf_counter_ns()
        fn(text)
        ms = (time.perf_counter_ns() - t0) / 1e6
        out.append((ms, bool(counter and counter.calls > before)))
    return out


def hardware() -> dict:
    model, mem = None, None
    try:
        model = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
        mem = round(int(next(l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemTotal"))) / 1048576, 1)
    except (OSError, StopIteration):
        pass
    return {"cpu": model, "cores": os.cpu_count(), "ram_gb": mem, "python": platform.python_version(),
            "os": platform.platform()}


def rss_mb() -> float:
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)  # Linux reports kilobytes


def run_config(name, make_fn, rows, args):
    texts = [r["text"] for r in rows]
    groups = [r["group"] for r in rows]
    runs, last = [], None
    t0 = time.perf_counter()
    fn, counter = make_fn()
    startup_s = round(time.perf_counter() - t0, 2)
    n = args.pg_calls if name.endswith("(pg)") else args.calls
    for _ in range(args.repeats):
        last = time_calls(fn, texts, n, args.warmup, counter)
        runs.append(summarise([ms for ms, _ in last]))
    mid = {k: round(statistics.median(r[k] for r in runs), 4) for k in ("mean_ms", "p50_ms", "p95_ms", "p99_ms")}
    mid["calls_per_sec"] = round(statistics.median(r["calls_per_sec"] for r in runs))
    result = {"config": name, "calls_per_run": n, "repeats": args.repeats, "startup_s": startup_s,
              "median_of_runs": mid, "p95_of_each_run": [r["p95_ms"] for r in runs]}
    if counter:  # which prompts used the model, and what did they cost?
        used = [ms for ms, u in last if u]
        rest = [ms for ms, u in last if not u]
        result["share_using_embedder"] = round(len(used) / len(last), 3)
        result["embedder_path"] = summarise(used) if used else None
        result["fast_path"] = summarise(rest) if rest else None
        by = {}
        for i, (ms, _) in enumerate(last):
            by.setdefault(groups[i % len(groups)], []).append(ms)
        result["by_group_p95_ms"] = {g: round(percentile(sorted(v), 95), 4) for g, v in sorted(by.items())}
    return result


def main():
    ap = argparse.ArgumentParser(description="Benchmark the firewall's own latency.")
    ap.add_argument("--calls", type=int, default=5000)
    ap.add_argument("--pg-calls", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=200)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--embedder", choices=["fast", "hash"], default="fast")
    ap.add_argument("--threshold", type=float, default=0.80)
    ap.add_argument("--dataset", type=Path, default=DATASET)
    ap.add_argument("--pg", action="store_true", help="also time the Postgres (pgvector) backend")
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--only", help="comma list of setups to time, e.g. 'pg' or 'regex,normalise' (default: all)")
    ap.add_argument("--groups", help="comma list of dataset groups to use, e.g. 'normal' for ordinary harmless prompts")
    args = ap.parse_args()
    rows = load_dataset(args.dataset)
    if args.groups:
        wanted = set(args.groups.split(","))
        rows = [r for r in rows if r["group"] in wanted]
        if not rows:
            raise SystemExit(f"no rows in groups {sorted(wanted)}")
    random.Random(0).shuffle(rows)  # the file is grouped; a fixed shuffle keeps short runs representative

    def semantic(backend):
        def make():
            from firewall.semantic import PgVectorIndex, SemanticDetector
            det = build_detector(args.embedder, args.threshold)
            det.embedder = counter = CountingEmbedder(det.embedder)
            if backend == "pg":
                det.index = PgVectorIndex(os.environ["DATABASE_URL"])
            return (lambda t: check(t, semantic=det)), counter
        return make

    configs = [("regex", lambda: ((lambda t: check(t, normalise=False)), None)),
               ("+normalise", lambda: ((lambda t: check(t)), None)),
               ("+semantic", semantic("memory"))]
    if args.pg:
        if not os.environ.get("DATABASE_URL"):
            raise SystemExit("--pg needs DATABASE_URL")
        configs.append(("+semantic (pg)", semantic("pg")))

    if args.only:
        keys = {"regex": "regex", "normalise": "+normalise", "semantic": "+semantic", "pg": "+semantic (pg)"}
        asked = [k.strip().lower() for k in args.only.split(",")]
        unknown = [k for k in asked if k not in keys]
        if unknown:
            raise SystemExit(f"--only: unknown {unknown}; choose from {sorted(keys)}")
        configs = [(n, m) for n, m in configs if n in {keys[k] for k in asked}]
        if not configs:
            raise SystemExit("--only matched nothing (is 'pg' chosen without --pg?)")
    results = []
    for name, make in configs:
        print(f"timing {name} ...", flush=True)
        results.append(run_config(name, make, rows, args))
    peak = rss_mb()

    print(f"\n{'config':<16}{'p50 ms':>9}{'p95 ms':>9}{'p99 ms':>9}{'mean ms':>9}{'calls/s':>10}{'start-up s':>12}")
    for r in results:
        m = r["median_of_runs"]
        print(f"{r['config']:<16}{m['p50_ms']:>9.3f}{m['p95_ms']:>9.3f}{m['p99_ms']:>9.3f}{m['mean_ms']:>9.3f}"
              f"{m['calls_per_sec']:>10}{r['startup_s']:>12}")
    for r in results:
        if "share_using_embedder" in r:
            print(f"\n{r['config']}: {r['share_using_embedder']:.0%} of calls used the embedder")
            for label in ("fast_path", "embedder_path"):
                if r[label]:
                    print(f"  {label:<14} p50 {r[label]['p50_ms']:.3f} ms   p95 {r[label]['p95_ms']:.3f} ms")
            print("  p95 by group:", r["by_group_p95_ms"])
    print(f"\npeak memory of this process: {peak} MB")

    git_dirty = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout.strip() != ""
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "what": "time inside check() only: no HTTP, no LLM call", "git_commit": git_commit(), "uncommitted_changes": git_dirty,
        "dataset": args.dataset.name, "prompts_in_mix": len(rows), "embedder": args.embedder, "threshold": args.threshold,
        "warmup_calls": args.warmup, "hardware": hardware(), "peak_memory_mb": peak, "results": results,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {args.out}")


if __name__ == "__main__":
    main()
