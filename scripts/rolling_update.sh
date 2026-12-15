#!/usr/bin/env bash
# Replace the app replicas ONE AT A TIME so the other one keeps serving.
#   scripts/rolling_update.sh [version-label]
# Rebuilds the image, then for each replica: stop old (it finishes its requests) -> start new -> wait until it is
# healthy -> only then move on. Nginx skips a replica that is down and sends the request to the other one.
# Safety: it refuses to stop a replica unless the OTHER one is healthy, and it stops if a new replica never gets
# healthy (the other replica, still on the old version, keeps serving).
set -euo pipefail
cd "$(dirname "$0")/.."

export APP_VERSION="${1:-$(date +%H%M%S)}"
echo "== rolling update to version: $APP_VERSION"

is_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q "$1")" 2>/dev/null || true)" = healthy ]
}

docker compose build app1

for svc in app1 app2; do
  [[ "$svc" == app1 ]] && other=app2 || other=app1
  if ! is_healthy "$other"; then
    echo "!! refusing to stop $svc: $other is not healthy, so nothing would be left serving" >&2
    exit 1
  fi
  echo "== updating $svc"
  if ! docker compose up -d --no-deps --force-recreate --wait --wait-timeout 180 "$svc"; then
    echo "!! $svc did not become healthy. STOPPING. $other is untouched. Last logs:" >&2
    docker compose logs --tail 30 "$svc" >&2 || true
    exit 1
  fi
  echo "== $svc is healthy"
done
echo "== update finished: both replicas run $APP_VERSION"
