"""Load test for the RedactGate stack (run through Nginx).

Each simulated user sends prompts to POST /v1/chat. The prompts come from the 1,000-prompt eval set when
evals/dataset.jsonl exists (the same mix as the latency benchmark), otherwise from a small built-in list.

A request counts as SUCCESS when the answer is 200 (allowed or redacted) or 403 (a secret was blocked, which is
the correct answer for such a prompt). Everything else is a FAILURE: 429, 5xx, timeouts, refused connections.
The test also records which app version served each request, to prove traffic moved from v1 to v2.
"""
import collections
import json
import os
import random
from pathlib import Path

from locust import HttpUser, between, events, task

ROOT = Path(__file__).resolve().parent.parent
DATASET = Path(os.environ.get("LOADTEST_DATASET", ROOT / "evals" / "dataset.jsonl"))
VERSIONS: collections.Counter = collections.Counter()


def load_prompts() -> list[str]:
    if DATASET.exists():
        rows = [json.loads(line) for line in DATASET.read_text().splitlines() if line.strip()]
        return [r["text"] for r in rows]
    key = "ghp_" + "a" * 36  # built at run time so no key-shaped text sits in the repo
    return ["How do I sort a list in Python?", "Explain what a REST API is.", "Summarise the plot of Hamlet.",
            "Email me at asha@example.com", "Call me on 98765 43210", f"my token is {key}",
            "My PAN is ABCPE1234F", "Order id 4455 6677 8899 for the invoice"]


PROMPTS = load_prompts()


class Chatter(HttpUser):
    wait_time = between(0.05, 0.2)  # a short pause, like a fast typist

    @task
    def chat(self):
        with self.client.post("/v1/chat", json={"prompt": random.choice(PROMPTS)},
                              catch_response=True, name="/v1/chat") as r:
            VERSIONS[r.headers.get("x-app-version", "none")] += 1
            if r.status_code in (200, 403):
                r.success()
            else:
                r.failure(f"status {r.status_code}")


@events.test_stop.add_listener
def save_versions(environment, **kwargs):
    out = ROOT / "results" / "loadtest_versions.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"prompts_in_mix": len(PROMPTS), "served_by_version": dict(VERSIONS)}, indent=2))
