#!/usr/bin/env bash
# Gradle wrapper with bounded retries for transient Maven/Gradle Plugin Portal
# failures (HTTP 429 / "Could not download" / plugin marker resolution).
# Real compile, test, lint or non-network failures are returned immediately.
set -euo pipefail
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
for attempt in 1 2 3 4 5; do
  set +e
  ./gradlew --console=plain --no-daemon "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  set -e
  if [ "$status" -eq 0 ]; then
    exit 0
  fi
  # Real test/lint failures must not be retried (even if their output mentions resolution).
  if grep -qE 'Task :app:testDebugUnitTest FAILED|Task :app:lintDebug FAILED|Task :app:lintAnalyzeDebug FAILED' "$log"; then
    exit "$status"
  fi
  if ! grep -qE 'Could not download|status code 429|Could not GET|Plugin \[id:|Could not resolve' "$log"; then
    exit "$status"
  fi
  echo "Transient dependency resolution failure (attempt $attempt); retrying..." >&2
  sleep $((attempt * 45))
done
exit 1
