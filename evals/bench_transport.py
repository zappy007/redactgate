"""Compare the two front doors on the same machine: HTTP (POST /v1/check) vs gRPC (Check).

Both servers run as separate processes with the semantic layer OFF, so the difference you see is
transport + framework overhead, not the firewall. One client at a time, one persistent connection each.
Each call is timed from "send" to "reply decoded".  Usage:  python -m evals.bench_transport
"""
import argparse
import http.client
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import grpc

from evals.benchmark import hardware, summarise
from evals.run_eval import git_commit
from grpc_api import redactgate_pb2, redactgate_pb2_grpc

# A fixed mix: harmless, personal data, a disguised number and a secret (built at run time).
PROMPTS = [
    "How do I sort a list of dictionaries by a key in Python?",
    "Email asha@example.com or call 98765 43210 about the invoice",
    "call me on nine eight seven six five four three two one zero",
    "my key is " + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
]
HTTP_PORT, GRPC_PORT = 8765, 50551


def wait_for(fn, what, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        try:
            fn()
            return
        except Exception:
            time.sleep(0.2)
    raise SystemExit(f"{what} did not start")


def time_http(calls, warmup):
    conn = http.client.HTTPConnection("127.0.0.1", HTTP_PORT)
    headers = {"content-type": "application/json"}
    bodies = [json.dumps({"prompt": p}) for p in PROMPTS]

    def one(i):
        conn.request("POST", "/v1/check", bodies[i % len(bodies)], headers)
        r = conn.getresponse()
        data = json.loads(r.read())
        return data["firewall_ms"]

    return run(one, calls, warmup)


def time_grpc(calls, warmup):
    channel = grpc.insecure_channel(f"127.0.0.1:{GRPC_PORT}")
    stub = redactgate_pb2_grpc.FirewallStub(channel)
    reqs = [redactgate_pb2.CheckRequest(prompt=p) for p in PROMPTS]

    def one(i):
        return stub.Check(reqs[i % len(reqs)]).firewall_ms

    out = run(one, calls, warmup)
    channel.close()
    return out


def run(one, calls, warmup):
    for i in range(warmup):
        one(i)
    total, inside = [], []
    for i in range(calls):
        t = time.perf_counter_ns()
        fw = one(i)
        total.append((time.perf_counter_ns() - t) / 1e6)
        inside.append(fw)
    return total, inside


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=3000)
    ap.add_argument("--warmup", type=int, default=300)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--out", default="results/transport.json")
    args = ap.parse_args()

    env = {**os.environ, "SEMANTIC": "0", "AUDIT": "off", "GRPC_ADDR": f"127.0.0.1:{GRPC_PORT}"}
    env.pop("DATABASE_URL", None)
    env.pop("REDIS_URL", None)
    procs = [
        subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(HTTP_PORT),
                          "--log-level", "warning"], env=env),
        subprocess.Popen([sys.executable, "-m", "grpc_api.server"], env=env, stderr=subprocess.DEVNULL),
    ]
    try:
        def http_up():
            c = http.client.HTTPConnection("127.0.0.1", HTTP_PORT)
            c.request("GET", "/ready")
            assert c.getresponse().status == 200

        def grpc_up():
            with grpc.insecure_channel(f"127.0.0.1:{GRPC_PORT}") as ch:
                grpc.channel_ready_future(ch).result(timeout=1)

        wait_for(http_up, "HTTP server")
        wait_for(grpc_up, "gRPC server")

        results = {}
        for name, fn in (("http", time_http), ("grpc", time_grpc)):
            runs = []
            for _ in range(args.repeats):
                total, inside = fn(args.calls, args.warmup)
                runs.append({"round_trip": summarise(total), "inside_firewall": summarise(inside)})
            runs.sort(key=lambda r: r["round_trip"]["p95_ms"])
            results[name] = runs[len(runs) // 2]  # the median run, judged by its p95
            rt = results[name]["round_trip"]
            print(f"{name:5s} p50 {rt['p50_ms']:.3f} ms   p95 {rt['p95_ms']:.3f} ms   p99 {rt['p99_ms']:.3f} ms")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=15)

    out = {"what": "client-side round trip to /v1/check (HTTP) vs Check (gRPC), semantic layer off, one client, "
                   "one persistent connection, both servers on the same machine",
           "git_commit": git_commit(), "calls_per_run": args.calls, "warmup_calls": args.warmup,
           "repeats": args.repeats, "hardware": hardware(), "prompts": len(PROMPTS), "results": results}
    Path(args.out).write_text(json.dumps(out, indent=2) + "\n")
    print("wrote", args.out)


if __name__ == "__main__":
    main()
