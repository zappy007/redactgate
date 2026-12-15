#!/usr/bin/env bash
# Prove a rolling update drops no requests: send steady load, update both replicas in the middle, count failures.
#   scripts/zero_downtime_test.sh
# Settings (optional env): USERS=20 SPAWN=5 DURATION=150 UPDATE_AFTER=40
set -euo pipefail
cd "$(dirname "$0")/.."

USERS="${USERS:-20}"; SPAWN="${SPAWN:-5}"; DURATION="${DURATION:-150}"; UPDATE_AFTER="${UPDATE_AFTER:-40}"

# Load-test settings. They are set HERE (not as compose defaults) so the normal stack stays safe:
export LLM_BACKEND=fake                  # never call Groq from a load test
export AUDIT=off                         # no Neon write per request
export RATE_LIMIT_PER_MIN=1000000        # one load generator = one client address; do not rate limit it
export CACHE_TTL_SECONDS=0               # every request does the full firewall work
export APP_VERSION=v1

echo "== starting the stack (version v1)"
docker compose up -d --build --wait --wait-timeout 240
curl -fsS http://localhost:8080/ready; echo

mkdir -p results
echo "== load: $USERS users for ${DURATION}s; rolling update after ${UPDATE_AFTER}s"
locust -f loadtest/locustfile.py --host http://localhost:8080 --headless \
       -u "$USERS" -r "$SPAWN" -t "${DURATION}s" --csv results/loadtest --only-summary &
LOCUST_PID=$!

sleep "$UPDATE_AFTER"
scripts/rolling_update.sh v2

set +e
wait "$LOCUST_PID"
set -e
echo
python loadtest/report.py
