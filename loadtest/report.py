"""Print the load-test verdict from the files Locust and the locustfile wrote. Exit 1 if any request failed."""
import csv
import json
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parent.parent / "results"


def main() -> int:
    with open(RESULTS / "loadtest_stats.csv", newline="") as f:
        row = next(r for r in csv.DictReader(f) if r["Name"] == "Aggregated")
    versions = json.loads((RESULTS / "loadtest_versions.json").read_text())
    total, failed = int(row["Request Count"]), int(row["Failure Count"])
    rps = float(row["Requests/s"])
    print("=" * 60)
    print(f"requests sent        : {total}")
    print(f"failed requests      : {failed}")
    print(f"throughput           : {rps:.1f} requests/s  (= {rps * 3600:,.0f} per hour)")
    print(f"latency p50 / p95 / p99 : {row['50%']} / {row['95%']} / {row['99%']} ms (through Nginx, fake LLM)")
    print(f"served by version    : {versions['served_by_version']}")
    print(f"prompts in the mix   : {versions['prompts_in_mix']}")
    print("=" * 60)
    seen = [v for v in versions["served_by_version"] if v != "none"]
    if failed:
        print("RESULT: FAIL (some requests failed)")
        return 1
    if len(seen) < 2:
        print("RESULT: INCONCLUSIVE (only one version served traffic: the update did not happen under load)")
        return 1
    print("RESULT: PASS (zero failed requests while the replicas were updated)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
