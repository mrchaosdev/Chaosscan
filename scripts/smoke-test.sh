#!/usr/bin/env bash
# Brings up the full Docker Compose stack, waits for every health endpoint,
# submits one real passive scan through the API, and confirms it completes.
# Exits non-zero on any failure so it can gate a release.
#
# Usage: scripts/smoke-test.sh [--keep]
#   --keep   leave the stack running afterwards instead of tearing it down
#            (useful when a failure needs to be debugged interactively)

set -euo pipefail
cd "$(dirname "$0")/.."

KEEP_UP=0
if [[ "${1:-}" == "--keep" ]]; then
  KEEP_UP=1
fi

if [[ ! -f .env ]]; then
  echo "Missing .env — copy .env.example to .env and fill in real secrets first." >&2
  exit 1
fi

cleanup() {
  if [[ "$KEEP_UP" -eq 0 ]]; then
    echo "--- tearing down compose stack ---"
    docker compose down
  else
    echo "--- leaving compose stack running (--keep) ---"
  fi
}
trap cleanup EXIT

wait_for() {
  local name="$1" url="$2" attempts=30
  echo "waiting for $name at $url ..."
  for ((i = 1; i <= attempts; i++)); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      echo "$name is up"
      return 0
    fi
    sleep 2
  done
  echo "$name did not become healthy after $((attempts * 2))s" >&2
  docker compose logs --tail=100 || true
  exit 1
}

echo "--- building and starting compose stack ---"
docker compose up --build -d

wait_for backend "http://localhost:5177/health"
wait_for frontend "http://localhost:3000/api/health"

echo "--- submitting a passive scan against a safe target ---"
scan_response="$(curl -fsS -X POST "http://localhost:5177/api/scan-jobs" \
  -H "Content-Type: application/json" \
  -H "X-Rulescan-Internal-Token: $(grep '^RULESCAN_INTERNAL_TOKEN=' .env | cut -d= -f2-)" \
  -d '{"target":"https://example.com","maxPages":1,"activeChecks":false,"authorized":false}')"
scan_id="$(printf '%s' "$scan_response" | grep -o '"scanId":"[^"]*"' | cut -d'"' -f4)"
if [[ -z "$scan_id" ]]; then
  echo "did not get a scanId back from POST /api/scan-jobs. Response was:" >&2
  echo "$scan_response" >&2
  exit 1
fi
echo "queued scan $scan_id, polling for completion ..."

for ((i = 1; i <= 30; i++)); do
  status_response="$(curl -fsS "http://localhost:5177/api/scan-jobs/$scan_id" \
    -H "X-Rulescan-Internal-Token: $(grep '^RULESCAN_INTERNAL_TOKEN=' .env | cut -d= -f2-)")"
  status="$(printf '%s' "$status_response" | grep -o '"status":"[^"]*"' | head -1 | cut -d'"' -f4)"
  if [[ "$status" == "completed" ]]; then
    echo "scan completed successfully"
    exit 0
  fi
  if [[ "$status" == "failed" ]]; then
    echo "scan failed:" >&2
    echo "$status_response" >&2
    exit 1
  fi
  sleep 2
done

echo "scan did not complete within 60s (last status: ${status:-unknown})" >&2
exit 1
