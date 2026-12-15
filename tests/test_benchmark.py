from evals.benchmark import CountingEmbedder, percentile, summarise, time_calls
from firewall.embedder import HashingEmbedder


def test_percentile_uses_nearest_rank():
    values = list(range(1, 101))  # 1..100
    assert (percentile(values, 50), percentile(values, 95), percentile(values, 99)) == (50, 95, 99)
    assert percentile([7], 95) == 7
    assert percentile([1, 2, 3, 4], 95) == 4


def test_summarise_reports_the_slow_tail():
    s = summarise([1.0] * 95 + [50.0] * 5)
    assert s["p50_ms"] == 1.0 and s["p95_ms"] == 1.0 and s["p99_ms"] == 50.0 and s["max_ms"] == 50.0
    assert s["calls"] == 100


def test_time_calls_skips_warmup_and_counts_embedder_use():
    emb = CountingEmbedder(HashingEmbedder())
    seen = []

    def fn(text):
        seen.append(text)
        if text == "use model":
            emb.embed([text])

    out = time_calls(fn, ["plain", "use model"], n_calls=4, warmup=2, counter=emb)
    assert len(out) == 4 and len(seen) == 6          # 2 warm-up + 4 timed
    assert [used for _, used in out] == [False, True, False, True]
    assert all(ms >= 0 for ms, _ in out)


def test_only_and_groups_options(tmp_path, monkeypatch):
    import json
    import sys

    from evals import benchmark

    data = tmp_path / "d.jsonl"
    rows = [{"text": "hello there", "group": "normal"}, {"text": "call 9876543210 now", "group": "plain"}]
    data.write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "b.json"
    monkeypatch.setattr(sys, "argv", ["benchmark", "--dataset", str(data), "--out", str(out), "--calls", "20",
                                      "--warmup", "2", "--repeats", "1", "--only", "regex", "--groups", "normal"])
    benchmark.main()
    saved = json.loads(out.read_text())
    assert [r["config"] for r in saved["results"]] == ["regex"]
    assert saved["prompts_in_mix"] == 1
